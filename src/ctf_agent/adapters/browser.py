"""Scoped headless browser adapter powered by optional Playwright + Chromium.

Designed for modern JavaScript/SPA Web CTF challenges where static HTTP fetches
cannot observe rendered DOM, XHR/Fetch calls, cookies, localStorage, or form
interactions.

Safety invariants:

- ``playwright`` stays an optional dependency (``pyproject.toml`` extra
  ``[browser]``); core runtime only requires PyYAML.
- Both the initial URL, any ``goto`` action, and *every* in-browser network
  request (via ``context.route``) are validated against ``.scope.yaml``.
  Out-of-scope URLs and non-http(s) schemes such as ``file://`` are aborted
  and recorded in ``blocked_requests``.
- Uses the same short-lock allocate / lock-free run / short-lock commit pattern
  as :mod:`ctf_agent.runner`, commits actual request count and runtime to the
  budget ledger, redacts secrets, and writes full evidence under ``logs/`` and
  ``artifacts/browser/``.
- Flag-shaped text discovered in DOM/storage/network is reported strictly as
  ``flag_hints`` (never auto-marks solved).
"""
from __future__ import annotations

import json
import math
import os
import shutil
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import logindex
from ..errors import CTFError
from ..redaction import collect_secrets, redact_headers, redact_text
from ..runtime_lock import challenge_lock
from ..scope import ScopeStore
from ..state import StateStore
from ..util import allocate_log_id, atomic_write_text, detect_flag, sha256_bytes, utcnow
from .http import parse_html_summary, safe_tag_value

VALID_WAIT_UNTIL = frozenset({"load", "domcontentloaded", "networkidle", "commit"})
VALID_ACTION_KINDS = frozenset(
    {"goto", "click", "fill", "type", "press", "select", "wait_for", "wait_ms", "eval"}
)
ALLOWED_INLINE_SCHEMES = frozenset({"data", "blob", "about"})
MAX_NETWORK_ENTRIES = 100
MAX_RESPONSE_PREVIEW = 2000
MAX_TEXT_EXCERPT = 4000
MAX_CONSOLE_ENTRIES = 50
MAX_ERROR_ENTRIES = 30
INSTALL_HINT = (
    "Install or repair Playwright in the project venv with: "
    ".venv/bin/pip install --ignore-installed 'playwright>=1.45' "
    "and ensure chromium is installed (or run .venv/bin/playwright install chromium)."
)


def find_chromium() -> str | None:
    """Return the first system Chromium/Chrome executable found on PATH."""
    for name in ("chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def browser_status() -> dict[str, Any]:
    """Diagnose Playwright Python package, Node driver files, and Chromium."""
    chromium_path = find_chromium()
    try:
        import playwright  # noqa: F401
        from playwright._impl import _driver as pw_driver
    except Exception as exc:
        return {
            "ready": False,
            "playwright_installed": False,
            "driver_ok": False,
            "driver_node": None,
            "driver_cli": None,
            "chromium_path": chromium_path,
            "reason": f"playwright package not importable: {exc}",
            "install_hint": INSTALL_HINT,
        }

    driver_node: str | None = None
    driver_cli: str | None = None
    driver_ok = False
    reason: str | None = None
    try:
        computed = pw_driver.compute_driver_executable()
        if isinstance(computed, tuple) and len(computed) == 2:
            driver_node, driver_cli = str(computed[0]), str(computed[1])
        else:
            driver_node = str(computed)
        node_exists = bool(driver_node and Path(driver_node).is_file())
        cli_exists = bool(driver_cli and Path(driver_cli).is_file()) if driver_cli else True
        if node_exists and cli_exists:
            driver_ok = True
        else:
            missing = []
            if not node_exists:
                missing.append(f"node={driver_node}")
            if driver_cli and not cli_exists:
                missing.append(f"cli={driver_cli}")
            reason = f"playwright driver file(s) missing ({', '.join(missing)})"
    except Exception as exc:
        reason = f"failed to inspect playwright driver: {exc}"

    ready = driver_ok
    return {
        "ready": ready,
        "playwright_installed": True,
        "driver_ok": driver_ok,
        "driver_node": driver_node,
        "driver_cli": driver_cli,
        "chromium_path": chromium_path,
        "reason": reason,
        "install_hint": None if ready else INSTALL_HINT,
    }


def is_playwright_ready() -> bool:
    """Return True when Playwright and its driver executable are both present."""
    return bool(browser_status().get("ready"))


def _open_playwright() -> Any:
    """Module-level factory so tests can inject a fake Playwright context manager."""
    status = browser_status()
    if not status.get("ready"):
        detail = status.get("reason") or "Playwright is not ready."
        hint = status.get("install_hint") or INSTALL_HINT
        raise CTFError(f"Playwright browser backend unavailable: {detail}. {hint}")
    from playwright.sync_api import sync_playwright

    return sync_playwright()


def _validate_http_url(url: str) -> str:
    parsed = urlsplit(str(url).strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise CTFError(f"Browser adapter requires a full http:// or https:// URL: {url}")
    return str(url).strip()


def _validate_actions(actions: list[dict[str, Any]] | None, scope: ScopeStore) -> list[dict[str, Any]]:
    if not actions:
        return []
    validated: list[dict[str, Any]] = []
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            raise CTFError(f"Browser action #{index} must be a JSON object.")
        kind = str(action.get("kind") or action.get("action") or "").strip().lower()
        if kind not in VALID_ACTION_KINDS:
            raise CTFError(
                f"Unsupported browser action #{index}: {kind!r}. "
                f"Allowed: {', '.join(sorted(VALID_ACTION_KINDS))}"
            )
        normalized = dict(action)
        normalized["kind"] = kind
        if kind == "goto":
            target_url = _validate_http_url(str(action.get("url", "")))
            scope.check(target_url)
            normalized["url"] = target_url
        elif kind in {"click", "wait_for"} and not action.get("selector"):
            raise CTFError(f"Browser action {kind!r} (#{index}) requires 'selector'.")
        elif kind in {"fill", "type", "select"} and (
            not action.get("selector") or "value" not in action
        ):
            raise CTFError(f"Browser action {kind!r} (#{index}) requires 'selector' and 'value'.")
        elif kind == "press" and not action.get("key"):
            raise CTFError(f"Browser action 'press' (#{index}) requires 'key'.")
        elif kind == "eval" and not action.get("script"):
            raise CTFError(f"Browser action 'eval' (#{index}) requires 'script'.")
        validated.append(normalized)
    return validated


def _run_action(page: Any, action: dict[str, Any], timeout_ms: int) -> dict[str, Any]:
    kind = action["kind"]
    if kind == "goto":
        resp = page.goto(action["url"], wait_until=action.get("wait_until", "domcontentloaded"), timeout=timeout_ms)
        return {"kind": kind, "url": action["url"], "status": resp.status if resp else None}
    if kind == "click":
        page.click(str(action["selector"]), timeout=timeout_ms)
        return {"kind": kind, "selector": action["selector"]}
    if kind == "fill":
        page.fill(str(action["selector"]), str(action["value"]), timeout=timeout_ms)
        return {"kind": kind, "selector": action["selector"]}
    if kind == "type":
        page.type(str(action["selector"]), str(action["value"]), timeout=timeout_ms)
        return {"kind": kind, "selector": action["selector"]}
    if kind == "press":
        if action.get("selector"):
            page.press(str(action["selector"]), str(action["key"]), timeout=timeout_ms)
        else:
            page.keyboard.press(str(action["key"]))
        return {"kind": kind, "key": action["key"]}
    if kind == "select":
        page.select_option(str(action["selector"]), str(action["value"]), timeout=timeout_ms)
        return {"kind": kind, "selector": action["selector"], "value": action["value"]}
    if kind == "wait_for":
        page.wait_for_selector(str(action["selector"]), timeout=timeout_ms)
        return {"kind": kind, "selector": action["selector"]}
    if kind == "wait_ms":
        ms = max(0, min(int(action.get("ms", 500)), timeout_ms))
        page.wait_for_timeout(ms)
        return {"kind": kind, "ms": ms}
    if kind == "eval":
        value = page.evaluate(str(action["script"]))
        return {"kind": kind, "result": value}
    raise CTFError(f"Unhandled browser action: {kind}")


def _collect_flag_hints(sources: list[tuple[str, str]]) -> list[dict[str, str]]:
    hints: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for label, text in sources:
        if not text:
            continue
        match = detect_flag(text)
        if match and (label, match) not in seen:
            seen.add((label, match))
            hints.append({"source": label, "value": match})
    return hints


def _safe_jsonable(value: Any) -> Any:
    try:
        json.dumps(value, ensure_ascii=False)
        return value
    except (TypeError, ValueError):
        return repr(value)


def _launch_browser(pw: Any) -> Any:
    args = ["--no-sandbox", "--disable-dev-shm-usage"]
    try:
        return pw.chromium.launch(headless=True, args=args)
    except Exception:
        exe = find_chromium()
        if not exe:
            raise
        return pw.chromium.launch(headless=True, executable_path=exe, args=args)


def browse(
    challenge_dir: Path,
    url: str,
    actions: list[dict[str, Any]] | None = None,
    wait_until: str = "networkidle",
    wait_for: str | None = None,
    eval_js: str | None = None,
    headers: dict[str, str] | None = None,
    cookies: list[dict[str, Any]] | None = None,
    screenshot: bool = False,
    capture_network: bool = True,
    timeout: float = 30.0,
    tag: str | None = None,
) -> dict[str, Any]:
    """Visit *url* in headless Chromium with strict scope enforcement and logging."""
    challenge_dir = challenge_dir.resolve()
    clean_url = _validate_http_url(url)
    if wait_until not in VALID_WAIT_UNTIL:
        raise CTFError(
            f"Invalid wait_until {wait_until!r}. Choose from: {', '.join(sorted(VALID_WAIT_UNTIL))}"
        )
    if timeout <= 0:
        raise CTFError("timeout must be > 0")

    state = StateStore(challenge_dir)
    scope = ScopeStore(challenge_dir)
    log_dir = challenge_dir / "logs"
    out_dir = challenge_dir / "artifacts" / "browser"
    safe_tag = safe_tag_value(tag or f"browser-{urlsplit(clean_url).hostname or 'page'}")
    secrets = collect_secrets(os.environ)

    # --- Phase A: short lock (scope check, budget check, allocate id, reserve slot) ---
    with challenge_lock(challenge_dir, description=f"browser:start:{safe_tag}"):
        state.load()
        scope_result = scope.check(clean_url)
        validated_actions = _validate_actions(actions, scope)
        scope.check_usage({"requests": 1})
        log_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        scope.reserve_concurrent()
        try:
            log_id = allocate_log_id(log_dir)
            sequence = log_id.split("-")[1]
            base = f"{sequence}-{safe_tag}"
            metadata_path = log_dir / f"{base}.json"
            running_path = log_dir / f"{base}.running"
            started = utcnow()
            atomic_write_text(
                running_path,
                json.dumps(
                    {
                        "id": log_id,
                        "tag": safe_tag,
                        "status": "running",
                        "pid": os.getpid(),
                        "started_at": started,
                        "command": ["browser", redact_text(clean_url, secrets)],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )
        except BaseException:
            scope.release_concurrent()
            raise

    # --- Lock-free browser execution ---
    slot_released = False
    started_mono = time.monotonic()
    timeout_ms = int(timeout * 1000)
    network_log: list[dict[str, Any]] = []
    blocked_requests: list[dict[str, Any]] = []
    console_log: list[dict[str, Any]] = []
    page_errors: list[str] = []
    action_results: list[dict[str, Any]] = []
    eval_result: Any = None
    dom_html = ""
    text_excerpt = ""
    title = ""
    final_url = clean_url
    status_code: int | None = None
    cookie_records: list[dict[str, Any]] = []
    local_storage: dict[str, Any] = {}
    session_storage: dict[str, Any] = {}
    screenshot_rel: str | None = None
    request_count = 0
    error_message: str | None = None

    dom_path = out_dir / f"{base}-dom.html"
    result_path = out_dir / f"{base}-result.json"
    screenshot_path = out_dir / f"{base}-screenshot.png"
    stdout_path = log_dir / f"{base}.stdout"
    stderr_path = log_dir / f"{base}.stderr"

    try:
        try:
            with _open_playwright() as pw:
                browser = _launch_browser(pw)
                try:
                    context = browser.new_context(
                        ignore_https_errors=True,
                        extra_http_headers=dict(headers) if headers else None,
                    )
                    if cookies:
                        context.add_cookies(cookies)

                    def _scope_guard(route: Any) -> None:
                        nonlocal request_count
                        req = route.request
                        req_url = str(req.url)
                        scheme = urlsplit(req_url).scheme.lower()
                        if scheme in ALLOWED_INLINE_SCHEMES:
                            route.continue_()
                            return
                        if scheme not in {"http", "https"}:
                            blocked_requests.append(
                                {"url": redact_text(req_url, secrets), "reason": f"blocked scheme: {scheme}"}
                            )
                            route.abort("blockedbyclient")
                            return
                        try:
                            scope.check(req_url)
                        except CTFError as exc:
                            blocked_requests.append(
                                {"url": redact_text(req_url, secrets), "reason": str(exc)}
                            )
                            route.abort("blockedbyclient")
                            return
                        request_count += 1
                        route.continue_()

                    context.route("**/*", _scope_guard)
                    page = context.new_page()
                    page.set_default_timeout(timeout_ms)

                    page.on(
                        "console",
                        lambda msg: console_log.append(
                            {"type": getattr(msg, "type", "log"), "text": redact_text(str(getattr(msg, "text", "")), secrets)[:500]}
                        )
                        if len(console_log) < MAX_CONSOLE_ENTRIES
                        else None,
                    )
                    page.on(
                        "pageerror",
                        lambda err: page_errors.append(redact_text(str(err), secrets)[:500])
                        if len(page_errors) < MAX_ERROR_ENTRIES
                        else None,
                    )

                    if capture_network:
                        def _on_response(resp: Any) -> None:
                            if len(network_log) >= MAX_NETWORK_ENTRIES:
                                return
                            req = getattr(resp, "request", None)
                            res_type = str(getattr(req, "resource_type", "") or "")
                            if res_type and res_type not in {"document", "xhr", "fetch", "script"}:
                                return
                            entry: dict[str, Any] = {
                                "url": redact_text(str(getattr(resp, "url", "")), secrets),
                                "method": str(getattr(req, "method", "GET")),
                                "resource_type": res_type or "other",
                                "status": getattr(resp, "status", None),
                            }
                            try:
                                raw_headers = getattr(resp, "headers", None) or {}
                                if isinstance(raw_headers, dict):
                                    entry["headers"] = redact_headers(
                                        {str(k): str(v) for k, v in raw_headers.items()}
                                    )
                            except Exception:
                                pass
                            if res_type in {"xhr", "fetch"}:
                                try:
                                    body = resp.text()
                                    if isinstance(body, str):
                                        entry["body_preview"] = redact_text(body[:MAX_RESPONSE_PREVIEW], secrets)
                                except Exception:
                                    pass
                            network_log.append(entry)

                        page.on("response", _on_response)

                    response = page.goto(clean_url, wait_until=wait_until, timeout=timeout_ms)
                    status_code = response.status if response is not None else None
                    if wait_for:
                        page.wait_for_selector(wait_for, timeout=timeout_ms)
                    for action in validated_actions:
                        action_results.append(_run_action(page, action, timeout_ms))
                    if eval_js:
                        eval_result = _safe_jsonable(page.evaluate(eval_js))

                    final_url = str(page.url)
                    title = str(page.title() or "")
                    dom_html = str(page.content() or "")
                    try:
                        text_excerpt = str(page.inner_text("body") or "")[:MAX_TEXT_EXCERPT]
                    except Exception:
                        text_excerpt = ""
                    try:
                        cookie_records = [
                            {
                                "name": str(c.get("name", "")),
                                "value": redact_text(str(c.get("value", "")), secrets),
                                "domain": str(c.get("domain", "")),
                                "path": str(c.get("path", "")),
                                "httpOnly": bool(c.get("httpOnly", False)),
                                "secure": bool(c.get("secure", False)),
                            }
                            for c in (context.cookies() or [])
                            if isinstance(c, dict)
                        ]
                    except Exception:
                        cookie_records = []
                    try:
                        ls = page.evaluate(
                            "() => Object.fromEntries(Object.entries(window.localStorage))"
                        )
                        if isinstance(ls, dict):
                            local_storage = {
                                str(k): redact_text(str(v), secrets)[:500] for k, v in list(ls.items())[:50]
                            }
                    except Exception:
                        local_storage = {}
                    try:
                        ss = page.evaluate(
                            "() => Object.fromEntries(Object.entries(window.sessionStorage))"
                        )
                        if isinstance(ss, dict):
                            session_storage = {
                                str(k): redact_text(str(v), secrets)[:500] for k, v in list(ss.items())[:50]
                            }
                    except Exception:
                        session_storage = {}
                    if screenshot:
                        page.screenshot(path=str(screenshot_path), full_page=True)
                        screenshot_rel = str(screenshot_path.relative_to(challenge_dir))
                finally:
                    browser.close()
        except CTFError:
            raise
        except Exception as exc:
            error_message = redact_text(str(exc), secrets)

        duration_ms = int((time.monotonic() - started_mono) * 1000)
        ended = utcnow()
        dom_bytes = redact_text(dom_html, secrets).encode("utf-8", errors="replace")
        dom_path.write_bytes(dom_bytes)

        hint_sources: list[tuple[str, str]] = [
            ("dom", dom_html),
            ("text", text_excerpt),
            ("localStorage", json.dumps(local_storage, ensure_ascii=False)),
            ("sessionStorage", json.dumps(session_storage, ensure_ascii=False)),
            ("cookies", json.dumps(cookie_records, ensure_ascii=False)),
            ("network", json.dumps(network_log, ensure_ascii=False)),
        ]
        if eval_result is not None:
            hint_sources.append(("eval", json.dumps(eval_result, ensure_ascii=False)))

        result: dict[str, Any] = {
            "schema_version": 1,
            "tool": "playwright",
            "id": log_id,
            "url": redact_text(clean_url, secrets),
            "final_url": redact_text(final_url, secrets),
            "status": status_code,
            "title": title,
            "error": error_message,
            "html_summary": parse_html_summary(dom_bytes, final_url),
            "text_excerpt": redact_text(text_excerpt, secrets),
            "cookies": cookie_records,
            "local_storage": local_storage,
            "session_storage": session_storage,
            "network": network_log,
            "blocked_requests": blocked_requests,
            "console": console_log,
            "page_errors": page_errors,
            "action_results": action_results,
            "eval_result": eval_result,
            "flag_hints": _collect_flag_hints(hint_sources),
            "artifacts": {
                "dom": str(dom_path.relative_to(challenge_dir)),
                "result": str(result_path.relative_to(challenge_dir)),
                "screenshot": screenshot_rel,
            },
            "duration_ms": duration_ms,
        }
        result_bytes = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        result_path.write_bytes(result_bytes)
        stdout_path.write_bytes(result_bytes)
        stderr_bytes = (error_message or "").encode("utf-8")
        stderr_path.write_bytes(stderr_bytes)

        exit_code = 1 if error_message else 0
        metadata: dict[str, Any] = {
            "id": log_id,
            "tag": safe_tag,
            "class": "browser",
            "status": "completed",
            "command": ["browser", redact_text(clean_url, secrets)],
            "command_display": f"browser {redact_text(clean_url, secrets)}",
            "cwd": str(challenge_dir),
            "started_at": started,
            "ended_at": ended,
            "duration_ms": duration_ms,
            "exit_code": exit_code,
            "timed_out": False,
            "error": error_message,
            "stdout_file": str(stdout_path.relative_to(challenge_dir)),
            "stderr_file": str(stderr_path.relative_to(challenge_dir)),
            "stdout_size": len(result_bytes),
            "stderr_size": len(stderr_bytes),
            "stdout_sha256": sha256_bytes(result_bytes),
            "stderr_sha256": sha256_bytes(stderr_bytes),
            "scope_check": scope_result,
            "budget_error": None,
        }

        # --- Phase B: short lock (commit metadata, budget, index, event, release slot) ---
        with challenge_lock(challenge_dir, description=f"browser:commit:{safe_tag}"):
            scope.release_concurrent()
            slot_released = True
            try:
                billed_requests = max(1, request_count)
                scope.commit_usage(
                    {
                        "requests": billed_requests,
                        "runtime_seconds": max(1, math.ceil(duration_ms / 1000)),
                    }
                )
            except CTFError as exc:
                metadata["budget_error"] = str(exc)
            state_data = state.load()
            state_data.setdefault("scope", {})["checked_at"] = scope_result["checked_at"]
            state.save(state_data)
            atomic_write_text(
                metadata_path, json.dumps(metadata, ensure_ascii=False, indent=2) + "\n"
            )
            running_path.unlink(missing_ok=True)
            logindex.update(log_dir, metadata)
            state.event(
                "browser_visit",
                {
                    "log_id": log_id,
                    "url": result["url"],
                    "final_url": result["final_url"],
                    "status": status_code,
                    "requests": max(1, request_count),
                    "blocked_count": len(blocked_requests),
                    "flag_hint_count": len(result["flag_hints"]),
                    "artifact": result["artifacts"]["result"],
                },
            )
    finally:
        if not slot_released:
            running_path.unlink(missing_ok=True)
            scope.release_concurrent()

    if error_message:
        result["logs"] = {"browser": log_id}
        raise CTFError(f"Browser visit failed ({log_id}): {error_message}")
    result["logs"] = {"browser": log_id}
    return result

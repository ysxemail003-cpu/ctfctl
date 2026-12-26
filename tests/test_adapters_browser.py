"""Tests for the scoped optional Playwright browser adapter."""
from __future__ import annotations

import http.server
import json
import sys
import threading
import types
from pathlib import Path
from typing import Any

import pytest

from ctf_agent.adapters import browser as browser_adapter
from ctf_agent.challenge import init_challenge
from ctf_agent.cli import main as cli_main
from ctf_agent.errors import CTFError, ScopeError
from ctf_agent.scope import ScopeStore


class _FakeRoute:
    def __init__(self, url: str) -> None:
        self.request = types.SimpleNamespace(url=url)
        self.continued = False
        self.aborted_reason: str | None = None

    def continue_(self) -> None:
        self.continued = True

    def abort(self, reason: str = "failed") -> None:
        self.aborted_reason = reason


class _FakeResponse:
    def __init__(
        self,
        url: str,
        status: int = 200,
        method: str = "GET",
        resource_type: str = "document",
        headers: dict[str, str] | None = None,
        body: str = "",
    ) -> None:
        self.url = url
        self.status = status
        self.request = types.SimpleNamespace(url=url, method=method, resource_type=resource_type)
        self.headers = headers or {}
        self._body = body

    def text(self) -> str:
        return self._body


class _FakePage:
    def __init__(self, context: _FakeContext, subrequests: list[str] | None = None) -> None:
        self.context = context
        self.url = "about:blank"
        self.listeners: dict[str, list[Any]] = {}
        self.subrequests = subrequests or []
        self.actions_seen: list[tuple[str, Any]] = []
        self._html = "<html><title>SPA App</title><body><div id='app'>hello</div><form action='/api'><input name='q'></form></body></html>"
        self._text = "hello world"
        self.local_storage = {"token": "ls-token-123"}
        self.session_storage = {"hint": "flag{from_session}"}

    def set_default_timeout(self, timeout_ms: int) -> None:
        self.actions_seen.append(("timeout", timeout_ms))

    def on(self, event: str, fn: Any) -> None:
        self.listeners.setdefault(event, []).append(fn)

    def _emit(self, event: str, payload: Any) -> None:
        for fn in self.listeners.get(event, []):
            fn(payload)

    def goto(self, url: str, wait_until: str = "load", timeout: int = 30000) -> _FakeResponse:
        self.actions_seen.append(("goto", url))
        route = _FakeRoute(url)
        if self.context.route_handler:
            self.context.route_handler(route)
        if route.aborted_reason:
            raise RuntimeError(f"aborted: {route.aborted_reason}")
        self.url = url
        resp = _FakeResponse(url, status=200, resource_type="document", headers={"Content-Type": "text/html"})
        self._emit("response", resp)
        for sub in self.subrequests:
            s_route = _FakeRoute(sub)
            if self.context.route_handler:
                self.context.route_handler(s_route)
            if s_route.continued:
                self._emit(
                    "response",
                    _FakeResponse(
                        sub,
                        status=200,
                        resource_type="fetch",
                        headers={"Authorization": "Bearer supersecret"},
                        body='{"msg":"ok","flag":"flag{from_xhr}"}',
                    ),
                )
        self._emit("console", types.SimpleNamespace(type="log", text="app booted"))
        self._emit("pageerror", RuntimeError("minor warning"))
        return resp

    def wait_for_selector(self, selector: str, timeout: int = 30000) -> None:
        self.actions_seen.append(("wait_for", selector))

    def click(self, selector: str, timeout: int = 30000) -> None:
        self.actions_seen.append(("click", selector))

    def fill(self, selector: str, value: str, timeout: int = 30000) -> None:
        self.actions_seen.append(("fill", (selector, value)))

    def type(self, selector: str, value: str, timeout: int = 30000) -> None:
        self.actions_seen.append(("type", (selector, value)))

    def press(self, selector: str, key: str, timeout: int = 30000) -> None:
        self.actions_seen.append(("press", (selector, key)))

    def select_option(self, selector: str, value: str, timeout: int = 30000) -> None:
        self.actions_seen.append(("select", (selector, value)))

    def wait_for_timeout(self, ms: int) -> None:
        self.actions_seen.append(("wait_ms", ms))

    def evaluate(self, script: str) -> Any:
        if "localStorage" in script:
            return dict(self.local_storage)
        if "sessionStorage" in script:
            return dict(self.session_storage)
        self.actions_seen.append(("eval", script))
        return {"evaluated": script}

    def title(self) -> str:
        return "SPA App"

    def content(self) -> str:
        return self._html

    def inner_text(self, selector: str) -> str:
        return self._text

    def screenshot(self, path: str, full_page: bool = True) -> None:
        Path(path).write_bytes(b"\x89PNG\r\n\x1a\nFAKE")


class _FakeContext:
    def __init__(self, subrequests: list[str] | None = None) -> None:
        self.route_handler: Any = None
        self.page = _FakePage(self, subrequests=subrequests)
        self.cookies_list: list[dict[str, Any]] = [
            {"name": "sid", "value": "abc123", "domain": "127.0.0.1", "path": "/", "httpOnly": True, "secure": False}
        ]

    def add_cookies(self, cookies: list[dict[str, Any]]) -> None:
        self.cookies_list.extend(cookies)

    def route(self, pattern: str, handler: Any) -> None:
        self.route_handler = handler

    def new_page(self) -> _FakePage:
        return self.page

    def cookies(self) -> list[dict[str, Any]]:
        return list(self.cookies_list)


class _FakeBrowser:
    def __init__(self, subrequests: list[str] | None = None) -> None:
        self.subrequests = subrequests
        self.closed = False
        self.context: _FakeContext | None = None

    def new_context(self, **kwargs: Any) -> _FakeContext:
        self.context = _FakeContext(subrequests=self.subrequests)
        return self.context

    def close(self) -> None:
        self.closed = True


class _FakePWManager:
    def __init__(self, subrequests: list[str] | None = None) -> None:
        self.browser = _FakeBrowser(subrequests=subrequests)

    def __enter__(self) -> Any:
        return types.SimpleNamespace(
            chromium=types.SimpleNamespace(launch=lambda **kwargs: self.browser)
        )

    def __exit__(self, *args: Any) -> None:
        return None


def _challenge(tmp_path: Path, name: str = "browser-test", port: int = 8080) -> Path:
    return init_challenge(
        tmp_path,
        "demo",
        name,
        "web",
        "AI_NATIVE",
        target="127.0.0.1",
        ports=[port],
        confirm_authorization=True,
    )


def test_browse_blocks_out_of_scope_and_captures_spa_evidence(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, port=8080)
    monkeypatch.setenv("API_TOKEN", "top-secret-token-xyz")
    manager = _FakePWManager(
        subrequests=[
            "http://127.0.0.1:8080/api/data",
            "http://evil.example/leak",
            "file:///etc/passwd",
            "data:text/plain,inline-ok",
        ]
    )
    monkeypatch.setattr(browser_adapter, "_open_playwright", lambda: manager)

    result = browser_adapter.browse(
        challenge,
        "http://127.0.0.1:8080/",
        actions=[
            {"kind": "fill", "selector": "input[name=q]", "value": "test"},
            {"kind": "click", "selector": "button"},
            {"kind": "wait_for", "selector": "#app"},
            {"kind": "eval", "script": "1+1"},
        ],
        eval_js="window.location.href",
        screenshot=True,
        headers={"X-Custom": "1"},
        cookies=[{"name": "pre", "value": "1", "url": "http://127.0.0.1:8080/"}],
    )

    assert result["status"] == 200
    assert result["title"] == "SPA App"
    assert result["html_summary"]["forms"]
    assert len(result["action_results"]) == 4
    assert result["eval_result"] == {"evaluated": "window.location.href"}
    assert result["local_storage"]["token"] == "ls-token-123"
    assert result["session_storage"]["hint"] == "flag{from_session}"
    # Out-of-scope http and file:// requests must be aborted and recorded.
    blocked_urls = [item["url"] for item in result["blocked_requests"]]
    assert "http://evil.example/leak" in blocked_urls
    assert "file:///etc/passwd" in blocked_urls
    # Authorization header must be redacted in network capture.
    fetch_entry = next(item for item in result["network"] if item["resource_type"] == "fetch")
    assert "supersecret" not in json.dumps(fetch_entry)
    # Flag hints are captured without modifying state.flag.
    hint_values = {h["value"] for h in result["flag_hints"]}
    assert "flag{from_xhr}" in hint_values
    assert "flag{from_session}" in hint_values
    # Artifacts and logs exist, usage ledger charged, concurrent slot released.
    assert (challenge / result["artifacts"]["dom"]).is_file()
    assert (challenge / result["artifacts"]["result"]).is_file()
    assert (challenge / result["artifacts"]["screenshot"]).is_file()
    usage = ScopeStore(challenge).usage()
    assert usage["requests"] >= 2
    assert usage["concurrent_commands"] == 0
    assert list((challenge / "logs").glob("*.running")) == []
    assert manager.browser.closed is True


def test_browse_rejects_out_of_scope_start_and_bad_actions(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, name="browser-scope", port=8080)
    monkeypatch.setattr(browser_adapter, "_open_playwright", lambda: _FakePWManager())

    with pytest.raises(ScopeError):
        browser_adapter.browse(challenge, "http://outside.example/")

    with pytest.raises(CTFError):
        browser_adapter.browse(challenge, "file:///etc/passwd")

    with pytest.raises(CTFError):
        browser_adapter.browse(challenge, "http://127.0.0.1:8080/", wait_until="invalid")

    with pytest.raises(CTFError):
        browser_adapter.browse(
            challenge,
            "http://127.0.0.1:8080/",
            actions=[{"kind": "unknown"}],
        )

    with pytest.raises(ScopeError):
        browser_adapter.browse(
            challenge,
            "http://127.0.0.1:8080/",
            actions=[{"kind": "goto", "url": "http://outside.example/"}],
        )


def test_browser_status_reports_missing_driver_clearly(tmp_path: Path, monkeypatch):
    fake_driver = types.ModuleType("playwright._impl._driver")
    fake_driver.compute_driver_executable = lambda: (sys.executable, str(tmp_path / "missing-cli.js"))  # type: ignore[attr-defined]
    fake_impl = types.ModuleType("playwright._impl")
    fake_pw = types.ModuleType("playwright")
    monkeypatch.setitem(sys.modules, "playwright", fake_pw)
    monkeypatch.setitem(sys.modules, "playwright._impl", fake_impl)
    monkeypatch.setitem(sys.modules, "playwright._impl._driver", fake_driver)

    status = browser_adapter.browser_status()
    assert status["ready"] is False
    assert status["playwright_installed"] is True
    assert status["driver_ok"] is False
    assert "missing-cli.js" in (status["reason"] or "")
    assert status["install_hint"]


def test_browser_cli_command(tmp_path: Path, monkeypatch, capsys):
    challenge = _challenge(tmp_path, name="browser-cli", port=8080)
    monkeypatch.setattr(browser_adapter, "_open_playwright", lambda: _FakePWManager())

    rc = cli_main(
        [
            "-C",
            str(challenge),
            "tool",
            "browser",
            "http://127.0.0.1:8080/",
            "--actions",
            json.dumps([{"kind": "wait_ms", "ms": 10}]),
            "--eval",
            "document.title",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tool"] == "playwright"
    assert out["status"] == 200


def test_browse_remaining_actions_and_launch_fallback(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, name="browser-extra", port=8080)
    manager = _FakePWManager()
    monkeypatch.setattr(browser_adapter, "_open_playwright", lambda: manager)

    res = browser_adapter.browse(
        challenge,
        "http://127.0.0.1:8080/",
        actions=[
            {"kind": "type", "selector": "input", "value": "abc"},
            {"kind": "press", "selector": "input", "key": "Enter"},
            {"kind": "select", "selector": "select", "value": "1"},
            {"kind": "goto", "url": "http://127.0.0.1:8080/next"},
        ],
    )
    assert len(res["action_results"]) == 4

    # _launch_browser fallback to system chromium
    attempts: list[Any] = []

    class _FallbackChromium:
        def launch(self, **kwargs: Any) -> str:
            attempts.append(kwargs)
            if "executable_path" not in kwargs:
                raise RuntimeError("no default browser")
            return "launched-system-chromium"

    monkeypatch.setattr(browser_adapter, "find_chromium", lambda: "/usr/bin/chromium")
    launched = browser_adapter._launch_browser(types.SimpleNamespace(chromium=_FallbackChromium()))
    assert launched == "launched-system-chromium"
    assert len(attempts) == 2

    # Missing playwright module reports ready=False cleanly
    monkeypatch.setitem(sys.modules, "playwright", None)  # type: ignore[arg-type]
    status = browser_adapter.browser_status()
    assert status["ready"] is False
    assert status["playwright_installed"] is False


@pytest.mark.skipif(not browser_adapter.is_playwright_ready(), reason="Playwright runtime not ready")
def test_browse_real_spa_integration(tmp_path: Path):
    class _SPAHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/api/secret":
                body = b'{"ok":true,"flag":"flag{real_spa_xhr}"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = (
                b"<html><title>Real SPA</title><body>"
                b"<div id='out'>loading</div>"
                b"<button id='reveal' onclick=\"document.getElementById('clicked').textContent='revealed'\">Reveal</button>"
                b"<div id='clicked'>pending</div>"
                b"<script>"
                b"localStorage.setItem('stage','loaded');"
                b"fetch('/api/secret').then(r=>r.json()).then(d=>{document.getElementById('out').textContent='rendered-ok:'+d.ok;});"
                b"fetch('http://out-of-scope.invalid/leak').catch(()=>{});"
                b"</script>"
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "session=spa_cookie; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: N802
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SPAHandler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        challenge = _challenge(tmp_path, name="browser-real", port=port)
        result = browser_adapter.browse(
            challenge,
            f"http://127.0.0.1:{port}/",
            actions=[{"kind": "click", "selector": "#reveal"}],
            eval_js="document.getElementById('clicked').textContent",
            screenshot=True,
        )
        assert result["status"] == 200
        assert result["title"] == "Real SPA"
        assert "rendered-ok:true" in result["text_excerpt"]
        assert result["eval_result"] == "revealed"
        assert any(h["value"] == "flag{real_spa_xhr}" for h in result["flag_hints"])
        assert any(c["name"] == "session" and c["value"] == "spa_cookie" for c in result["cookies"])
        assert result["local_storage"].get("stage") == "loaded"
        assert any("out-of-scope.invalid" in item["url"] for item in result["blocked_requests"])
        shot = challenge / str(result["artifacts"]["screenshot"])
        assert shot.is_file()
        assert shot.read_bytes().startswith(b"\x89PNG")
        assert ScopeStore(challenge).usage()["concurrent_commands"] == 0
        assert list((challenge / "logs").glob("*.running")) == []
    finally:
        httpd.shutdown()
        httpd.server_close()

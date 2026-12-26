"""Round-0 Auto-Triage: zero-LLM parallel reconnaissance summary card.

Inspects immutable inputs under ``original/`` and authorized HTTP targets in
``.scope.yaml`` using the existing structured adapters (all logged, scoped,
cached, and lock-safe). Produces compact JSON and Markdown summary cards under
``artifacts/triage/`` so an agent starts round 1 with facts instead of burning
turns running basic ``file`` / ``strings`` / ``checksec`` / ``web-inventory``.

Flag-shaped strings discovered during triage are recorded only as
``flag_hints`` — triage never marks a challenge solved or mutates flag state.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .adapters import crypto as crypto_adapter
from .adapters import forensics as forensics_adapter
from .adapters import http as http_adapter
from .adapters import pwn as pwn_adapter
from .adapters import recon as recon_adapter
from .errors import CTFError
from .scope import ScopeStore
from .state import StateStore
from .util import atomic_write_text, detect_flag, utcnow

TRIAGE_SCHEMA_VERSION = 1
MAX_FILES = 20
MAX_TEXT_PREVIEW_BYTES = 64 * 1024
MAX_PREVIEW_LINES = 20

DANGEROUS_IMPORTS = frozenset(
    {
        "gets",
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
        "scanf",
        "sscanf",
        "system",
        "popen",
        "execve",
        "execl",
        "execvp",
        "mprotect",
        "mmap",
        "dlopen",
        "printf",
    }
)

WEB_COMMON_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8080, 8443})
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{128}$")


def _list_original_files(challenge_dir: Path, limit: int = MAX_FILES) -> list[Path]:
    original = challenge_dir / "original"
    if not original.is_dir():
        return []
    files = [path for path in sorted(original.rglob("*")) if path.is_file()]
    return files[:limit]


def _triage_fingerprint(
    challenge_dir: Path,
    category: str,
    files: list[Path],
    targets: list[dict[str, Any]],
) -> str:
    file_sig = []
    for path in files:
        try:
            st = path.stat()
            file_sig.append(
                [
                    path.relative_to(challenge_dir).as_posix(),
                    st.st_size,
                    st.st_mtime_ns,
                ]
            )
        except OSError:
            continue
    payload = json.dumps(
        {
            "version": TRIAGE_SCHEMA_VERSION,
            "category": category,
            "files": file_sig,
            "targets": targets,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _extract_flag_hints(text: str, source: str) -> list[dict[str, str]]:
    hints: list[dict[str, str]] = []
    value = detect_flag(text)
    if value:
        hints.append({"source": source, "value": value})
    return hints


def _safe_text_preview(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEXT_PREVIEW_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _triage_file(challenge_dir: Path, path: Path, timeout: float) -> dict[str, Any]:
    rel = path.relative_to(challenge_dir).as_posix()
    entry: dict[str, Any] = {
        "path": rel,
        "name": path.name,
        "size": path.stat().st_size if path.is_file() else 0,
        "status": "ok",
        "kind": "file",
        "logs": {},
        "flag_hints": [],
    }
    try:
        recon = recon_adapter.file_recon(challenge_dir, path, timeout=timeout)
    except Exception as exc:
        entry["status"] = "error"
        entry["error"] = str(exc)
        return entry

    kind = str(recon.get("kind", "file"))
    entry.update(
        {
            "kind": kind,
            "sha256": recon.get("sha256"),
            "file": recon.get("file"),
            "logs": dict(recon.get("logs") or {}),
            "interesting_strings": (recon.get("interesting_strings") or [])[:40],
            "suggested_next_action": recon.get("suggested_next_action"),
        }
    )

    if recon.get("interesting_strings"):
        joined = "\n".join(str(line) for line in recon["interesting_strings"])
        entry["flag_hints"].extend(_extract_flag_hints(joined, f"{rel}:strings"))

    if kind == "elf":
        elf_info = recon.get("elf") or {}
        if isinstance(elf_info, dict):
            entry["elf"] = {
                "checksec": elf_info.get("checksec"),
                "logs": elf_info.get("logs"),
            }
        if shutil.which("readelf"):
            try:
                imp = pwn_adapter.dyn_imports(challenge_dir, path, timeout=timeout)
                names = [str(item.get("name", "")) for item in imp.get("imports") or []]
                dangerous = [name for name in names if name in DANGEROUS_IMPORTS]
                entry["imports"] = {
                    "count": imp.get("import_count", len(names)),
                    "dangerous": dangerous,
                    "sample": names[:30],
                }
                entry["logs"].update(imp.get("logs") or {})
            except CTFError as exc:
                entry["imports_error"] = str(exc)
    elif kind == "image" and shutil.which("binwalk"):
        try:
            bw = forensics_adapter.binwalk_scan(challenge_dir, path, extract=False, timeout=timeout)
            entry["binwalk"] = bw.get("entries") or []
            entry["logs"].update(bw.get("logs") or {})
        except CTFError as exc:
            entry["binwalk_error"] = str(exc)
    elif kind == "pcap" and shutil.which("tshark") and shutil.which("capinfos"):
        try:
            ps = forensics_adapter.pcap_summary(challenge_dir, path, timeout=timeout)
            entry["pcap"] = {
                "packet_count": ps.get("packet_count"),
                "capture_duration": ps.get("capture_duration"),
                "protocols": (ps.get("protocols") or [])[:20],
            }
            entry["logs"].update(ps.get("logs") or {})
        except CTFError as exc:
            entry["pcap_error"] = str(exc)
    elif kind == "archive" and recon.get("archive_listing"):
        entry["archive_listing_preview"] = str(recon["archive_listing"])[:1200]
    elif kind == "file":
        text = _safe_text_preview(path)
        if text is not None:
            lines = text.splitlines()
            entry["text_preview"] = "\n".join(lines[:MAX_PREVIEW_LINES])[:1500]
            entry["flag_hints"].extend(_extract_flag_hints(text, f"{rel}:text"))
            stripped = text.strip()
            if _HEX_HASH_RE.match(stripped):
                try:
                    entry["hash_id"] = crypto_adapter.identify_hash(
                        challenge_dir, stripped, timeout=timeout
                    )
                    entry["logs"].update(entry["hash_id"].get("logs") or {})
                except CTFError as exc:
                    entry["hash_id_error"] = str(exc)

    return entry


def _candidate_web_urls(scope_data: dict[str, Any], category: str) -> list[str]:
    auth = scope_data.get("authorization") or {}
    mode = str(auth.get("mode", "")).upper()
    if mode == "HUMAN_ONLY" or not auth.get("confirmed", False):
        return []
    rules = auth.get("rules") or {}
    if mode == "AI_ASSISTED" and not rules.get("allow_automation", False):
        return []

    urls: list[str] = []
    seen: set[str] = set()
    is_web = category.upper() == "WEB"
    for item in scope_data.get("targets") or []:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host", "")).strip()
        if not host:
            continue
        ports = [int(p) for p in (item.get("ports") or []) if isinstance(p, int)]
        if not ports:
            if is_web:
                url = f"http://{host}/"
                if url not in seen:
                    seen.add(url)
                    urls.append(url)
            continue
        for port in ports:
            if port in WEB_COMMON_PORTS or is_web:
                scheme = "https" if port in (443, 8443) else "http"
                default_port = 443 if scheme == "https" else 80
                netloc = host if port == default_port else f"{host}:{port}"
                url = f"{scheme}://{netloc}/"
                if url not in seen:
                    seen.add(url)
                    urls.append(url)
    return urls


def _triage_web(challenge_dir: Path, url: str, timeout: float) -> dict[str, Any]:
    try:
        inv = http_adapter.inventory(challenge_dir, url, timeout=min(timeout, 8.0))
        return {
            "url": url,
            "status": "ok",
            "inventory": inv,
        }
    except Exception as exc:
        return {
            "url": url,
            "status": "error",
            "error": str(exc),
        }


def _recommend_next_steps(
    category: str,
    files: list[dict[str, Any]],
    web_targets: list[dict[str, Any]],
    flag_hints: list[dict[str, str]],
) -> list[str]:
    steps: list[str] = []
    if flag_hints:
        steps.append("Verify flag_hints found during triage before declaring any solve.")
    kinds = {str(item.get("kind")) for item in files if item.get("status") == "ok"}
    if "elf" in kinds:
        steps.append("ELF detected: copy to work/, inspect imports/protections, and run targeted disassembly or Ghidra.")
    if any(item.get("hash_id") for item in files):
        steps.append("Raw hash detected: confirm algorithm and try `ctfctl tool crack` with a local wordlist.")
    if "image" in kinds:
        steps.append("Image detected: inspect exiftool tags, binwalk signatures, and zsteg if PNG/BMP.")
    if "pcap" in kinds:
        steps.append("PCAP detected: inspect protocol hierarchy, conversations, and HTTP/TCP streams with tshark.")
    if "archive" in kinds:
        steps.append("Archive detected: extract into work/ and inspect extracted files.")
    if web_targets:
        steps.append("Web target(s) inventoried: diff baseline requests with `tool http`, or use `tool browser` for JS/SPA flows.")
    if not steps:
        steps.append(f"Category {category}: inspect inputs directly and form one testable hypothesis.")
    return steps


def format_triage_markdown(report: dict[str, Any]) -> str:
    """Render a compact Markdown triage card for agents and operators."""
    lines = [
        "# Auto-Triage Summary",
        "",
        f"- Category: `{report.get('category', 'MISC')}`",
        f"- Generated: {report.get('generated_at', '')}",
        f"- Cache hit: `{bool(report.get('cache_hit', False))}`",
        f"- Files scanned: {len(report.get('files') or [])}",
        f"- Web targets scanned: {len(report.get('web_targets') or [])}",
    ]
    hints = report.get("flag_hints") or []
    if hints:
        lines += ["", "## Flag Hints (UNVERIFIED — do not trust blindly)"]
        for hint in hints:
            lines.append(f"- `{hint.get('value')}` (from `{hint.get('source')}`)")

    files = report.get("files") or []
    if files:
        lines += ["", "## Files"]
        for item in files:
            status = item.get("status")
            if status != "ok":
                lines.append(f"- `{item.get('path')}` — ERROR: {item.get('error')}")
                continue
            lines.append(
                f"- `{item.get('path')}` ({item.get('kind')}, {item.get('size')} bytes) "
                f"— {item.get('file') or ''}"
            )
            imp = item.get("imports")
            if isinstance(imp, dict) and imp.get("dangerous"):
                lines.append(f"  - Dangerous imports: {', '.join(imp['dangerous'])}")
            bw = item.get("binwalk")
            if isinstance(bw, list) and bw:
                lines.append(f"  - Binwalk signatures: {len(bw)}")
            hid = item.get("hash_id")
            if isinstance(hid, dict):
                lines.append(f"  - Hash guess: {hid.get('suggested') or hid.get('shape')}")
            if item.get("text_preview"):
                first = str(item["text_preview"]).splitlines()[0][:120]
                lines.append(f"  - First line: `{first}`")

    web_targets = report.get("web_targets") or []
    if web_targets:
        lines += ["", "## Web Targets"]
        for wt in web_targets:
            if wt.get("status") != "ok":
                lines.append(f"- `{wt.get('url')}` — ERROR: {wt.get('error')}")
                continue
            inv = wt.get("inventory") or {}
            root = (inv.get("root") or {}) if isinstance(inv, dict) else {}
            status_code = root.get("status") if isinstance(root, dict) else None
            lines.append(f"- `{wt.get('url')}` — OK (root status={status_code})")

    steps = report.get("recommended_next_steps") or []
    if steps:
        lines += ["", "## Recommended Next Steps"]
        for step in steps:
            lines.append(f"- {step}")
    return "\n".join(lines) + "\n"


def triage_challenge(
    challenge_dir: Path,
    timeout: float = 10.0,
    force: bool = False,
    max_workers: int = 4,
) -> dict[str, Any]:
    """Run zero-LLM parallel triage on a challenge workspace and cache the card."""
    challenge_dir = challenge_dir.resolve()
    state_store = StateStore(challenge_dir)
    state_data = state_store.load()
    scope_data = ScopeStore(challenge_dir).load()
    category = str((state_data.get("challenge") or {}).get("category", "MISC")).upper()
    files = _list_original_files(challenge_dir)
    targets = list(scope_data.get("targets") or [])
    fingerprint = _triage_fingerprint(challenge_dir, category, files, targets)

    out_dir = challenge_dir / "artifacts" / "triage"
    summary_path = out_dir / "summary.json"
    md_path = out_dir / "SUMMARY.md"

    if not force and summary_path.is_file():
        try:
            cached = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cached = None
        if isinstance(cached, dict) and cached.get("fingerprint") == fingerprint:
            cached["cache_hit"] = True
            return cached

    web_urls = _candidate_web_urls(scope_data, category)
    file_results: list[dict[str, Any]] = []
    web_results: list[dict[str, Any]] = []

    workers = max(1, min(int(max_workers), max(1, len(files) + len(web_urls))))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        file_futures = [pool.submit(_triage_file, challenge_dir, path, timeout) for path in files]
        web_futures = [pool.submit(_triage_web, challenge_dir, url, timeout) for url in web_urls]
        file_results = [fut.result() for fut in file_futures]
        web_results = [fut.result() for fut in web_futures]

    flag_hints: list[dict[str, str]] = []
    seen_hints: set[tuple[str, str]] = set()
    for item in file_results:
        for hint in item.get("flag_hints") or []:
            key = (str(hint.get("source", "")), str(hint.get("value", "")))
            if key not in seen_hints and key[1]:
                seen_hints.add(key)
                flag_hints.append({"source": key[0], "value": key[1]})

    report: dict[str, Any] = {
        "schema_version": TRIAGE_SCHEMA_VERSION,
        "fingerprint": fingerprint,
        "cache_hit": False,
        "generated_at": utcnow(),
        "category": category,
        "files": file_results,
        "web_targets": web_results,
        "flag_hints": flag_hints,
        "recommended_next_steps": _recommend_next_steps(category, file_results, web_results, flag_hints),
        "artifacts": {
            "json": "artifacts/triage/summary.json",
            "markdown": "artifacts/triage/SUMMARY.md",
        },
    }
    atomic_write_text(summary_path, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    atomic_write_text(md_path, format_triage_markdown(report))
    state_store.event(
        "triage_completed",
        {
            "category": category,
            "files_scanned": len(file_results),
            "web_targets_scanned": len(web_results),
            "flag_hint_count": len(flag_hints),
            "artifact": report["artifacts"]["json"],
        },
    )
    return report

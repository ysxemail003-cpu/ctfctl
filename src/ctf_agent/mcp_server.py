"""Zero-dependency stdio MCP (Model Context Protocol) server for ctfctl.

Implements newline-delimited JSON-RPC 2.0 over stdin/stdout using only the
Python standard library so the core runtime remains PyYAML-only and starts
fast for Claude Code, Codex, Gemini CLI, or any MCP-capable host.

All stdout traffic is strictly reserved for JSON-RPC frames; tool execution
runs inside ``contextlib.redirect_stdout(sys.stderr)`` so no accidental print
can corrupt the protocol stream.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, TextIO

from . import __version__
from .adapters import browser as browser_adapter
from .adapters import crypto as crypto_adapter
from .adapters import elf as elf_adapter
from .adapters import forensics as forensics_adapter
from .adapters import ghidra as ghidra_adapter
from .adapters import http as http_adapter
from .adapters import nmap as nmap_adapter
from .adapters import pwn as pwn_adapter
from .adapters import recon as recon_adapter
from .adapters import rev as rev_adapter
from .adapters import web as web_adapter
from .challenge import find_challenge_dir
from .context import build_context
from .errors import CTFError
from .evidence import EvidenceLedger
from .flag import candidate as flag_candidate_api
from .flag import verify_replay as flag_verify_replay_api
from .policy import PolicyError, ensure_not_original, resolve_inside
from .pty_session import PTYSessionManager
from .runner import run_command
from .state import StateStore
from .triage import triage_challenge
from .util import atomic_write_text, detect_flag, sha256_bytes

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_WRITE_BYTES = 65_536
ALLOWED_WRITE_ROOTS = frozenset({"work", "scripts"})
DEFAULT_SLICE_LINES = 120
MAX_SLICE_LINES = 400
HEAD_PREVIEW_CHARS = 800
TAIL_PREVIEW_CHARS = 2200

_CHALLENGE_DIR_PROP: dict[str, Any] = {
    "type": "string",
    "description": "Optional challenge workspace directory containing state.yaml.",
}


def _preview_text(text: str, head: int = HEAD_PREVIEW_CHARS, tail: int = TAIL_PREVIEW_CHARS) -> str:
    limit = head + tail
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    return f"{text[:head]}\n... [omitted {omitted} chars; use ctf_read_slice for full file] ...\n{text[-tail:]}"


def _read_text_file(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _tool_spec(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {"challenge_dir": _CHALLENGE_DIR_PROP, **properties},
    }
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


TOOL_SPECS: list[dict[str, Any]] = [
    _tool_spec(
        "ctf_status",
        "Return compact challenge status, facts, hypotheses, inputs, scope, and next action.",
        {"max_logs": {"type": "integer", "default": 12}},
    ),
    _tool_spec(
        "ctf_triage",
        "Run Round-0 zero-LLM parallel triage on original/ files and authorized web targets.",
        {
            "timeout": {"type": "number", "default": 10.0},
            "force": {"type": "boolean", "default": False},
        },
    ),
    _tool_spec(
        "ctf_run",
        "Run a logged, scoped command via ctfctl runner (lock-split, quiet, head+tail preview).",
        {
            "tag": {"type": "string"},
            "command": {"type": "array", "items": {"type": "string"}},
            "classification": {"type": "string", "default": "general"},
            "network": {"type": "boolean", "default": False},
            "target": {"type": "string"},
            "port": {"type": "integer"},
            "timeout": {"type": "number"},
            "force": {"type": "boolean", "default": False},
            "cwd_subdir": {"type": "string"},
            "sandbox": {"type": "string", "enum": ["none", "auto", "bwrap", "docker"], "default": "none"},
            "input_file": {"type": "string"},
            "env_vars": {"type": "object"},
        },
        required=["tag", "command"],
    ),
    _tool_spec(
        "ctf_write_file",
        "Atomically write a script or working file inside work/ or scripts/ (max 64 KB).",
        {
            "path": {"type": "string", "description": "Relative path under work/ or scripts/."},
            "content": {"type": "string"},
            "executable": {"type": "boolean", "default": False},
        },
        required=["path", "content"],
    ),
    _tool_spec(
        "ctf_read_slice",
        "Read a bounded line slice (or regex-filtered lines) from a file inside the challenge workspace.",
        {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "max_lines": {"type": "integer", "default": DEFAULT_SLICE_LINES},
            "grep": {"type": "string", "description": "Optional regex filter."},
        },
        required=["path"],
    ),
    _tool_spec(
        "ctf_tool",
        "Invoke a structured ctfctl tool adapter (file/elf/http/web-inventory/nmap/ghidra/hashid/crack/crypto-env/exif/binwalk/archive/zsteg/pcap/pcap-streams/volatility/ffuf/sqlmap/rop/imports/cyclic/seccomp/one-gadget/pwn-template/browser/rev).",
        {
            "tool": {"type": "string"},
            "args": {"type": "object", "default": {}},
        },
        required=["tool"],
    ),
    _tool_spec(
        "ctf_browser",
        "Render a scoped HTTP(S) URL with Playwright + Chromium (DOM, XHR/Fetch, cookies, storage, actions, screenshot).",
        {
            "url": {"type": "string"},
            "actions": {"type": "array", "items": {"type": "object"}},
            "wait_until": {"type": "string", "default": "networkidle"},
            "wait_for": {"type": "string"},
            "eval_js": {"type": "string"},
            "headers": {"type": "object"},
            "cookies": {"type": "array", "items": {"type": "object"}},
            "screenshot": {"type": "boolean", "default": False},
            "capture_network": {"type": "boolean", "default": True},
            "timeout": {"type": "number", "default": 30.0},
            "tag": {"type": "string"},
        },
        required=["url"],
    ),
    _tool_spec(
        "ctf_memory_update",
        "Persist durable working memory (fact, hypothesis, hypothesis_update, technique, next, evidence).",
        {
            "kind": {
                "type": "string",
                "enum": ["fact", "hypothesis", "hypothesis_update", "technique", "next", "evidence"],
            },
            "payload": {"type": "object"},
        },
        required=["kind", "payload"],
    ),
    _tool_spec(
        "ctf_flag_candidate",
        "Record a candidate flag with its evidence source (does not submit or mark SOLVED).",
        {
            "value": {"type": "string"},
            "source": {"type": "string"},
            "command": {"type": "string"},
            "pattern": {"type": "string"},
        },
        required=["value", "source"],
    ),
    _tool_spec(
        "ctf_flag_verify",
        "Verify a candidate flag by replaying a solver command at least twice.",
        {
            "replay": {"type": "string"},
            "runs": {"type": "integer", "default": 2},
            "expected": {"type": "string"},
            "pattern": {"type": "string"},
            "timeout": {"type": "number"},
            "network": {"type": "boolean", "default": False},
            "target": {"type": "string"},
            "port": {"type": "integer"},
        },
        required=["replay"],
    ),
    _tool_spec(
        "ctf_pty_open",
        "Open a persistent interactive PTY session (gdb/pwndbg, nc, sage, python3 -i) with transcript logging.",
        {
            "tag": {"type": "string"},
            "command": {"type": "array", "items": {"type": "string"}},
            "classification": {"type": "string", "default": "interactive"},
            "network": {"type": "boolean", "default": False},
            "target": {"type": "string"},
            "port": {"type": "integer"},
            "cwd_subdir": {"type": "string"},
            "env_vars": {"type": "object"},
            "wait_for": {"type": "string"},
            "wait_timeout": {"type": "number", "default": 1.5},
            "idle_ms": {"type": "integer", "default": 150},
            "strip_ansi": {"type": "boolean", "default": True},
        },
        required=["tag", "command"],
    ),
    _tool_spec(
        "ctf_pty_send",
        "Send input to an open PTY session and wait for prompt/idle/exit, returning incremental output.",
        {
            "session_id": {"type": "string"},
            "data": {"type": "string"},
            "newline": {"type": "boolean", "default": True},
            "wait_for": {"type": "string"},
            "wait_timeout": {"type": "number", "default": 3.0},
            "idle_ms": {"type": "integer", "default": 150},
            "strip_ansi": {"type": "boolean", "default": True},
        },
        required=["session_id", "data"],
    ),
    _tool_spec(
        "ctf_pty_read",
        "Read unread incremental output from an open PTY session.",
        {
            "session_id": {"type": "string"},
            "wait_for": {"type": "string"},
            "wait_timeout": {"type": "number", "default": 1.0},
            "idle_ms": {"type": "integer", "default": 150},
            "strip_ansi": {"type": "boolean", "default": True},
        },
        required=["session_id"],
    ),
    _tool_spec(
        "ctf_pty_interrupt",
        "Send INT (Ctrl-C), TERM, or KILL to a PTY session process group.",
        {
            "session_id": {"type": "string"},
            "sig": {"type": "string", "default": "INT"},
            "wait_timeout": {"type": "number", "default": 1.0},
            "strip_ansi": {"type": "boolean", "default": True},
        },
        required=["session_id"],
    ),
    _tool_spec(
        "ctf_pty_close",
        "Close a PTY session idempotently and finalize its LOG-* metadata and transcript.",
        {"session_id": {"type": "string"}},
        required=["session_id"],
    ),
    _tool_spec(
        "ctf_pty_list",
        "List active PTY sessions (optionally filtered to one challenge directory).",
        {},
    ),
    _tool_spec(
        "ctf_rev",
        "On-demand reverse engineering query (functions/disasm/decompile/xrefs/strings) via r2/objdump/nm/Ghidra.",
        {
            "action": {"type": "string", "enum": ["functions", "disasm", "decompile", "xrefs", "strings"]},
            "binary": {"type": "string"},
            "target": {"type": "string"},
            "pattern": {"type": "string"},
            "backend": {"type": "string", "default": "auto"},
            "limit": {"type": "integer", "default": 100},
            "max_lines": {"type": "integer", "default": 200},
            "min_len": {"type": "integer", "default": 4},
            "with_xrefs": {"type": "boolean", "default": False},
            "timeout": {"type": "number", "default": 120.0},
        },
        required=["action", "binary"],
    ),
]


def _dispatch_tool_adapter(challenge_dir: Path, tool_name: str, args: dict[str, Any]) -> Any:
    name = str(tool_name).strip().lower()
    if name == "file":
        return recon_adapter.file_recon(challenge_dir, Path(str(args["path"])), float(args.get("timeout", 60.0)))
    if name == "elf":
        return elf_adapter.recon(challenge_dir, Path(str(args["binary"])), float(args.get("timeout", 30.0)))
    if name == "http":
        return http_adapter.request(
            challenge_dir,
            url=str(args["url"]),
            method=str(args.get("method", "GET")),
            headers=dict(args.get("headers") or {}),
            data=args.get("data"),
            timeout=float(args.get("timeout", 15.0)),
            tag=args.get("tag"),
            session=args.get("session"),
        )
    if name == "http-session":
        action = str(args.get("action", "show")).lower()
        session = str(args["session"])
        if action == "show":
            return http_adapter.session_info(challenge_dir, session)
        return http_adapter.replay_session(challenge_dir, session)
    if name == "web-inventory":
        return http_adapter.inventory(challenge_dir, str(args["url"]), float(args.get("timeout", 15.0)))
    if name == "nmap":
        return nmap_adapter.scan(
            challenge_dir,
            str(args["target"]),
            [int(p) for p in args["ports"]],
            bool(args.get("service_detection", True)),
            float(args.get("timeout", 180.0)),
        )
    if name == "ghidra":
        return ghidra_adapter.export(
            challenge_dir,
            Path(str(args["binary"])),
            bool(args.get("force", False)),
            float(args.get("timeout", 600.0)),
        )
    if name == "hashid":
        return crypto_adapter.identify_hash(challenge_dir, str(args["value"]), float(args.get("timeout", 30.0)))
    if name == "crack":
        hash_file = Path(str(args["hash_file"])) if args.get("hash_file") else None
        return crypto_adapter.crack_hash(
            challenge_dir,
            value=args.get("value"),
            hash_file=hash_file,
            wordlist=Path(str(args["wordlist"])),
            tool=str(args.get("tool", "john")),
            timeout=float(args.get("timeout", 600.0)),
            format_hint=args.get("format_hint"),
            mode=args.get("mode"),
        )
    if name == "exif":
        return forensics_adapter.exif(challenge_dir, Path(str(args["path"])), float(args.get("timeout", 60.0)))
    if name == "binwalk":
        return forensics_adapter.binwalk_scan(
            challenge_dir,
            Path(str(args["path"])),
            bool(args.get("extract", False)),
            float(args.get("timeout", 120.0)),
        )
    if name == "archive":
        return forensics_adapter.archive_list(challenge_dir, Path(str(args["path"])), float(args.get("timeout", 60.0)))
    if name == "zsteg":
        return forensics_adapter.zsteg_detect(challenge_dir, Path(str(args["path"])), float(args.get("timeout", 120.0)))
    if name == "pcap":
        return forensics_adapter.pcap_summary(challenge_dir, Path(str(args["path"])), float(args.get("timeout", 120.0)))
    if name == "ffuf":
        return web_adapter.ffuf_scan(
            challenge_dir,
            str(args["url"]),
            str(args["wordlist"]),
            method=str(args.get("method", "GET")),
            data=args.get("data"),
            match_codes=str(args.get("match_codes", "200,204,301,302,307,401,403")),
            rate=int(args.get("rate", 50)),
            timeout=float(args.get("timeout", 120.0)),
        )
    if name == "sqlmap":
        return web_adapter.sqlmap_audit(
            challenge_dir,
            str(args["url"]),
            evidence_ref=args.get("evidence"),
            level=int(args.get("level", 1)),
            risk=int(args.get("risk", 1)),
            timeout=float(args.get("timeout", 600.0)),
            force=bool(args.get("force", False)),
        )
    if name == "rop":
        return pwn_adapter.rop_gadgets(
            challenge_dir,
            Path(str(args["binary"])),
            only=args.get("only"),
            depth=int(args.get("depth", 8)),
            max_gadgets=int(args.get("max_gadgets", 300)),
            timeout=float(args.get("timeout", 120.0)),
        )
    if name == "imports":
        return pwn_adapter.dyn_imports(challenge_dir, Path(str(args["binary"])), float(args.get("timeout", 60.0)))
    if name == "cyclic":
        return pwn_adapter.cyclic_pattern(
            challenge_dir,
            length=int(args["length"]) if args.get("length") is not None else None,
            lookup=str(args["lookup"]) if args.get("lookup") is not None else None,
            n=int(args.get("n", 4)),
        )
    if name == "seccomp":
        return pwn_adapter.seccomp_dump(challenge_dir, Path(str(args["binary"])), float(args.get("timeout", 30.0)))
    if name == "one-gadget":
        return pwn_adapter.one_gadgets(
            challenge_dir,
            Path(str(args["libc"])),
            level=int(args.get("level", 0)),
            timeout=float(args.get("timeout", 60.0)),
        )
    if name == "pwn-template":
        return pwn_adapter.pwn_template(
            challenge_dir,
            Path(str(args["binary"])),
            target=args.get("target"),
            port=int(args["port"]) if args.get("port") is not None else None,
            output=str(args.get("output", "work/exploit.py")),
        )
    if name == "crypto-env":
        return crypto_adapter.crypto_env()
    if name == "pcap-streams":
        return forensics_adapter.pcap_streams(
            challenge_dir,
            Path(str(args["path"])),
            protocol=str(args.get("protocol", "tcp")),
            stream_index=int(args.get("stream", 0)),
            export_http=bool(args.get("export_http", False)),
            timeout=float(args.get("timeout", 120.0)),
        )
    if name == "volatility":
        return forensics_adapter.volatility_triage(
            challenge_dir,
            Path(str(args["image"])),
            plugins=list(args["plugins"]) if args.get("plugins") else None,
            timeout=float(args.get("timeout", 180.0)),
        )
    if name == "browser":
        return browser_adapter.browse(
            challenge_dir,
            url=str(args["url"]),
            actions=args.get("actions"),
            wait_until=str(args.get("wait_until", "networkidle")),
            wait_for=args.get("wait_for"),
            eval_js=args.get("eval_js"),
            headers=args.get("headers"),
            cookies=args.get("cookies"),
            screenshot=bool(args.get("screenshot", False)),
            capture_network=bool(args.get("capture_network", True)),
            timeout=float(args.get("timeout", 30.0)),
            tag=args.get("tag"),
        )
    if name == "rev":
        return _dispatch_rev(challenge_dir, args)
    raise CTFError(f"Unknown tool adapter: {tool_name}")


def _dispatch_rev(challenge_dir: Path, args: dict[str, Any]) -> Any:
    action = str(args["action"]).strip().lower()
    binary = Path(str(args["binary"]))
    backend = str(args.get("backend", "auto"))
    timeout = float(args.get("timeout", 120.0))
    if action == "functions":
        return rev_adapter.rev_functions(
            challenge_dir,
            binary,
            pattern=args.get("pattern"),
            limit=int(args.get("limit", 100)),
            backend=backend,
            timeout=timeout,
        )
    if action == "disasm":
        return rev_adapter.rev_disasm(
            challenge_dir,
            binary,
            target=str(args["target"]),
            backend=backend,
            max_lines=int(args.get("max_lines", 200)),
            timeout=timeout,
        )
    if action == "decompile":
        return rev_adapter.rev_decompile(
            challenge_dir,
            binary,
            target=str(args["target"]),
            backend=backend,
            timeout=timeout,
        )
    if action == "xrefs":
        return rev_adapter.rev_xrefs(
            challenge_dir,
            binary,
            target=str(args["target"]),
            backend=backend,
            limit=int(args.get("limit", 100)),
            timeout=timeout,
        )
    if action == "strings":
        return rev_adapter.rev_strings(
            challenge_dir,
            binary,
            pattern=args.get("pattern"),
            min_len=int(args.get("min_len", 4)),
            limit=int(args.get("limit", 100)),
            with_xrefs=bool(args.get("with_xrefs", False)),
            backend=backend,
            timeout=timeout,
        )
    raise CTFError(f"Unsupported rev action: {action!r}")


def _write_challenge_file(challenge_dir: Path, rel_path: str, content: str, executable: bool = False) -> dict[str, Any]:
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_WRITE_BYTES:
        raise CTFError(f"File exceeds {MAX_WRITE_BYTES} byte limit ({len(raw_bytes)} bytes).")
    candidate = Path(str(rel_path))
    if candidate.is_absolute():
        raise CTFError("ctf_write_file requires a relative path under work/ or scripts/.")
    try:
        resolved = resolve_inside(challenge_dir, candidate)
        ensure_not_original(challenge_dir, resolved)
    except PolicyError as exc:
        raise CTFError(str(exc)) from exc
    rel = resolved.relative_to(challenge_dir)
    if not rel.parts or rel.parts[0] not in ALLOWED_WRITE_ROOTS:
        raise CTFError("ctf_write_file is restricted to paths under work/ or scripts/.")
    atomic_write_text(resolved, content)
    if executable:
        os.chmod(resolved, 0o755)
    sha = sha256_bytes(raw_bytes)
    StateStore(challenge_dir).event(
        "file_written",
        {
            "path": rel.as_posix(),
            "bytes": len(raw_bytes),
            "sha256": sha,
            "executable": executable,
        },
    )
    return {"path": rel.as_posix(), "bytes": len(raw_bytes), "sha256": sha}


def _read_file_slice(
    challenge_dir: Path,
    rel_path: str,
    start_line: int = 1,
    max_lines: int = DEFAULT_SLICE_LINES,
    grep: str | None = None,
) -> dict[str, Any]:
    try:
        resolved = resolve_inside(challenge_dir, rel_path)
    except PolicyError as exc:
        raise CTFError(str(exc)) from exc
    if not resolved.is_file():
        raise CTFError(f"File not found: {rel_path}")
    text = resolved.read_text(encoding="utf-8", errors="replace")
    all_lines = text.splitlines()
    total_lines = len(all_lines)
    start = max(1, int(start_line))
    limit = max(1, min(int(max_lines), MAX_SLICE_LINES))

    if grep:
        try:
            pattern = re.compile(grep)
        except re.error as exc:
            raise CTFError(f"Invalid grep regex: {exc}") from exc
        matched = [
            f"{idx}: {line}"
            for idx, line in enumerate(all_lines, start=1)
            if pattern.search(line)
        ]
        slice_lines = matched[start - 1 : start - 1 + limit]
        end = start - 1 + len(slice_lines)
        return {
            "path": resolved.relative_to(challenge_dir).as_posix(),
            "total_lines": total_lines,
            "matched_lines": len(matched),
            "start_line": start,
            "end_line": end,
            "truncated": start - 1 + limit < len(matched),
            "content": "\n".join(slice_lines),
        }

    slice_lines = all_lines[start - 1 : start - 1 + limit]
    end = start - 1 + len(slice_lines)
    return {
        "path": resolved.relative_to(challenge_dir).as_posix(),
        "total_lines": total_lines,
        "start_line": start,
        "end_line": end,
        "truncated": end < total_lines,
        "content": "\n".join(slice_lines),
    }


def _memory_update(challenge_dir: Path, kind: str, payload: dict[str, Any]) -> Any:
    store = StateStore(challenge_dir)
    action = str(kind).strip().lower()
    if action == "fact":
        return store.add_fact(
            statement=str(payload["statement"]),
            evidence=list(payload.get("evidence") or []),
            confidence=str(payload.get("confidence", "HIGH")),
            classification=str(payload.get("classification", "FACT")),
        )
    if action == "hypothesis":
        return store.add_hypothesis(
            statement=str(payload["statement"]),
            test=str(payload["test"]),
            expected=str(payload["expected"]),
            confidence=str(payload.get("confidence", "MEDIUM")),
            evidence=list(payload.get("evidence") or []),
        )
    if action == "hypothesis_update":
        return store.update_hypothesis(
            hypothesis_id=str(payload["id"]),
            status=str(payload["status"]),
            result=str(payload["result"]),
        )
    if action == "technique":
        return store.add_technique(
            technique=str(payload["technique"]),
            outcome=str(payload["outcome"]),
            evidence=list(payload.get("evidence") or []),
            classification=payload.get("classification"),
        )
    if action == "next":
        return store.set_next(
            next_action=str(payload["next_action"]),
            objective=payload.get("objective"),
        )
    if action == "evidence":
        return EvidenceLedger(challenge_dir).add(
            source=str(payload["source"]),
            observation=str(payload["observation"]),
            meaning=str(payload["meaning"]),
            confidence=str(payload.get("confidence", "HIGH")),
            classification=str(payload.get("classification", "FACT")),
        )
    raise CTFError(f"Unsupported memory update kind: {kind!r}")


class MCPServer:
    """Minimal spec-compliant MCP JSON-RPC 2.0 server over line-delimited stdio."""

    def __init__(self, default_challenge_dir: Path | None = None) -> None:
        self.default_challenge_dir = Path(default_challenge_dir).resolve() if default_challenge_dir else None
        self.pty_manager = PTYSessionManager()
        self._handlers: dict[str, Callable[[Path, dict[str, Any]], Any]] = {
            "ctf_status": self._call_status,
            "ctf_triage": self._call_triage,
            "ctf_run": self._call_run,
            "ctf_write_file": self._call_write_file,
            "ctf_read_slice": self._call_read_slice,
            "ctf_tool": self._call_tool,
            "ctf_browser": self._call_browser,
            "ctf_memory_update": self._call_memory_update,
            "ctf_flag_candidate": self._call_flag_candidate,
            "ctf_flag_verify": self._call_flag_verify,
            "ctf_pty_open": self._call_pty_open,
            "ctf_pty_send": self._call_pty_send,
            "ctf_pty_read": self._call_pty_read,
            "ctf_pty_interrupt": self._call_pty_interrupt,
            "ctf_pty_close": self._call_pty_close,
            "ctf_pty_list": self._call_pty_list,
            "ctf_rev": self._call_rev,
        }

    def _resolve_challenge(self, arguments: dict[str, Any]) -> Path:
        raw = arguments.get("challenge_dir")
        if raw:
            return find_challenge_dir(str(raw))
        if self.default_challenge_dir is not None:
            return find_challenge_dir(str(self.default_challenge_dir))
        return find_challenge_dir(None)

    def _call_status(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return build_context(challenge_dir, max_logs=int(args.get("max_logs", 12)))

    def _call_triage(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return triage_challenge(
            challenge_dir,
            timeout=float(args.get("timeout", 10.0)),
            force=bool(args.get("force", False)),
        )

    def _call_run(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        command = [str(item) for item in (args.get("command") or [])]
        if not command:
            raise CTFError("ctf_run requires a non-empty 'command' list.")
        input_file = Path(str(args["input_file"])) if args.get("input_file") else None
        env_vars = {str(k): str(v) for k, v in (args.get("env_vars") or {}).items()} if args.get("env_vars") else None
        meta = run_command(
            challenge_dir,
            command,
            tag=str(args["tag"]),
            classification=str(args.get("classification", "general")),
            network=bool(args.get("network", False)),
            target=args.get("target"),
            port=int(args["port"]) if args.get("port") is not None else None,
            timeout=float(args["timeout"]) if args.get("timeout") is not None else None,
            force=bool(args.get("force", False)),
            quiet=True,
            input_file=input_file,
            env_vars=env_vars,
            cwd_subdir=args.get("cwd_subdir"),
            sandbox=str(args.get("sandbox", "none")),
        )
        stdout_text = _read_text_file(challenge_dir / str(meta.get("stdout_file", "")))
        stderr_text = _read_text_file(challenge_dir / str(meta.get("stderr_file", "")))
        flag_hints: list[dict[str, str]] = []
        for label, content in (("stdout", stdout_text), ("stderr", stderr_text)):
            found = detect_flag(content)
            if found:
                flag_hints.append({"source": label, "value": found})
        return {
            "id": meta.get("id"),
            "exit_code": meta.get("exit_code"),
            "duration_ms": meta.get("duration_ms"),
            "timed_out": meta.get("timed_out", False),
            "error": meta.get("error"),
            "cache_hit": bool(meta.get("cache_hit", False)),
            "stdout_file": meta.get("stdout_file"),
            "stderr_file": meta.get("stderr_file"),
            "stdout_preview": _preview_text(stdout_text),
            "stderr_preview": _preview_text(stderr_text),
            "flag_hints": flag_hints,
        }

    def _call_write_file(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return _write_challenge_file(
            challenge_dir,
            str(args["path"]),
            str(args["content"]),
            executable=bool(args.get("executable", False)),
        )

    def _call_read_slice(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return _read_file_slice(
            challenge_dir,
            str(args["path"]),
            start_line=int(args.get("start_line", 1)),
            max_lines=int(args.get("max_lines", DEFAULT_SLICE_LINES)),
            grep=args.get("grep"),
        )

    def _call_tool(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return _dispatch_tool_adapter(challenge_dir, str(args["tool"]), dict(args.get("args") or {}))

    def _call_browser(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return _dispatch_tool_adapter(challenge_dir, "browser", args)

    def _call_memory_update(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return _memory_update(challenge_dir, str(args["kind"]), dict(args.get("payload") or {}))

    def _call_flag_candidate(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return flag_candidate_api(
            challenge_dir,
            value=str(args["value"]),
            source=str(args["source"]),
            command=args.get("command"),
            pattern=args.get("pattern"),
        )

    def _call_flag_verify(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return flag_verify_replay_api(
            challenge_dir,
            replay=str(args["replay"]),
            runs=int(args.get("runs", 2)),
            expected=args.get("expected"),
            pattern=args.get("pattern"),
            timeout=float(args["timeout"]) if args.get("timeout") is not None else None,
            network=bool(args.get("network", False)),
            target=args.get("target"),
            port=int(args["port"]) if args.get("port") is not None else None,
        )

    def _call_pty_open(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        command = [str(item) for item in (args.get("command") or [])]
        env_vars = {str(k): str(v) for k, v in (args.get("env_vars") or {}).items()} if args.get("env_vars") else None
        return self.pty_manager.open_session(
            challenge_dir,
            command,
            tag=str(args["tag"]),
            classification=str(args.get("classification", "interactive")),
            network=bool(args.get("network", False)),
            target=args.get("target"),
            port=int(args["port"]) if args.get("port") is not None else None,
            cwd_subdir=args.get("cwd_subdir"),
            env_vars=env_vars,
            wait_for=args.get("wait_for"),
            wait_timeout=float(args.get("wait_timeout", 1.5)),
            idle_ms=int(args.get("idle_ms", 150)),
            strip_ansi=bool(args.get("strip_ansi", True)),
        )

    def _call_pty_send(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return self.pty_manager.send(
            str(args["session_id"]),
            str(args["data"]),
            newline=bool(args.get("newline", True)),
            wait_for=args.get("wait_for"),
            wait_timeout=float(args.get("wait_timeout", 3.0)),
            idle_ms=int(args.get("idle_ms", 150)),
            strip_ansi=bool(args.get("strip_ansi", True)),
        )

    def _call_pty_read(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return self.pty_manager.read(
            str(args["session_id"]),
            wait_for=args.get("wait_for"),
            wait_timeout=float(args.get("wait_timeout", 1.0)),
            idle_ms=int(args.get("idle_ms", 150)),
            strip_ansi=bool(args.get("strip_ansi", True)),
        )

    def _call_pty_interrupt(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return self.pty_manager.interrupt(
            str(args["session_id"]),
            sig=str(args.get("sig", "INT")),
            wait_timeout=float(args.get("wait_timeout", 1.0)),
            strip_ansi=bool(args.get("strip_ansi", True)),
        )

    def _call_pty_close(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return self.pty_manager.close(str(args["session_id"]))

    def _call_pty_list(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return {"sessions": self.pty_manager.list_sessions(challenge_dir=challenge_dir)}

    def _call_rev(self, challenge_dir: Path, args: dict[str, Any]) -> Any:
        return _dispatch_rev(challenge_dir, args)

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC message; return response dict or None for notifications."""
        if not isinstance(message, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        has_id = "id" in message
        msg_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        if not has_id:
            # Notifications (e.g. notifications/initialized) never receive a response.
            return None
        if method == "initialize":
            requested_version = str(params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": requested_version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ctfctl-mcp", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOL_SPECS}}
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            handler = self._handlers.get(tool_name)
            if handler is None:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {tool_name}"})}],
                        "isError": True,
                    },
                }
            if not isinstance(arguments, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": "Tool arguments must be an object."})}],
                        "isError": True,
                    },
                }
            try:
                with contextlib.redirect_stdout(sys.stderr):
                    challenge_dir = self._resolve_challenge(arguments)
                    payload = handler(challenge_dir, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        try:
            for raw_line in in_stream:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError as exc:
                    err = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    }
                    out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                    out_stream.flush()
                    continue
                response = self.handle_message(message)
                if response is not None:
                    out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                    out_stream.flush()
        finally:
            self.pty_manager.close_all()
        return 0


def serve_stdio(default_challenge_dir: Path | None = None) -> int:
    """Start the zero-dependency stdio MCP server."""
    return MCPServer(default_challenge_dir=default_challenge_dir).serve()

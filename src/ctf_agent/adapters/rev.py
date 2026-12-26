"""Unified on-demand reverse engineering adapter (r2 / objdump / nm / strings / Ghidra).

Provides fast, targeted queries so agents do not have to dump an entire binary
or wait for a full Ghidra headless export before inspecting a single function:

- ``rev_functions``: list functions (optional regex filter)
- ``rev_disasm``: disassemble a single function or address window
- ``rev_decompile``: decompile via Ghidra (persistent project) or fast r2 ``pdc``/``objdump``
- ``rev_xrefs``: incoming/outgoing cross-references for a symbol or address
- ``rev_strings``: fast ``strings`` search, or ``with_xrefs=True`` via ``r2`` / Ghidra

Every ``target`` passed into radare2 commands is strictly validated against
``_SAFE_TARGET_RE`` to prevent r2 command injection.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

from ..errors import CTFError
from ..runner import run_command
from ..util import detect_flag
from . import ghidra as ghidra_adapter

_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9_.@$+-]{1,128}$")
_STRINGS_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s+(.*)$")
_NM_LINE_RE = re.compile(r"^([0-9a-fA-F]+)(?:\s+([0-9a-fA-F]+))?\s+([TtWw])\s+(.+)$")


def _resolve_binary(challenge_dir: Path, binary: Path) -> Path:
    binary = binary.expanduser()
    if not binary.is_absolute():
        binary = challenge_dir / binary
    binary = binary.resolve()
    if not binary.is_file():
        raise CTFError(f"Binary not found: {binary}")
    return binary


def _validate_target(target: str) -> str:
    clean = str(target).strip()
    if not _SAFE_TARGET_RE.match(clean):
        raise CTFError(
            f"Unsafe or invalid target identifier {target!r}. "
            "Allowed characters: A-Za-z0-9_.@$+- (max 128)."
        )
    return clean


def _compile_pattern(pattern: str | None) -> re.Pattern[str] | None:
    if not pattern:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise CTFError(f"Invalid regex pattern {pattern!r}: {exc}") from exc


def _stdout(challenge_dir: Path, metadata: dict[str, Any]) -> str:
    path = challenge_dir / str(metadata.get("stdout_file", ""))
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _parse_json_output(text: str) -> Any:
    stripped = text.strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        for start_char in ("[", "{"):
            idx = stripped.find(start_char)
            if idx != -1:
                try:
                    return json.loads(stripped[idx:])
                except json.JSONDecodeError:
                    continue
    return None


def _r2_run(challenge_dir: Path, binary: Path, script: str, tag: str, timeout: float) -> tuple[str, str]:
    argv = ["r2", "-q", "-e", "scr.color=0", "-e", "bin.relocs.apply=true", "-c", script, str(binary)]
    meta = run_command(challenge_dir, argv, tag, "reverse-engineering", timeout=timeout, quiet=True)
    return _stdout(challenge_dir, meta), meta["id"]


def _has_ghidra_export(challenge_dir: Path, binary: Path) -> bool:
    analysis_path = challenge_dir / "artifacts" / "ghidra" / "analysis.json"
    if not analysis_path.is_file():
        return False
    try:
        data = json.loads(analysis_path.read_text(encoding="utf-8"))
        return str(data.get("binary", "")) == str(binary)
    except (OSError, json.JSONDecodeError):
        return False


def _has_ghidra_binary() -> bool:
    try:
        ghidra_adapter.find_analyze_headless()
        return True
    except CTFError:
        return False


def rev_functions(
    challenge_dir: Path,
    binary: Path,
    pattern: str | None = None,
    limit: int = 100,
    backend: str = "auto",
    timeout: float = 60.0,
) -> dict[str, Any]:
    """List functions with optional regex filtering (r2 -> nm/objdump, or ghidra)."""
    challenge_dir = challenge_dir.resolve()
    source = _resolve_binary(challenge_dir, binary)
    regex = _compile_pattern(pattern)
    choice = str(backend).strip().lower()
    if choice not in {"auto", "r2", "objdump", "ghidra"}:
        raise CTFError(f"Unsupported backend: {backend!r}. Choose auto, r2, objdump, or ghidra.")

    if choice == "ghidra":
        res = ghidra_adapter.list_functions(challenge_dir, source, pattern=pattern, limit=limit, timeout=timeout)
        return {"schema_version": 1, "engine": "ghidra", **res}

    if choice in {"auto", "r2"} and shutil.which("r2"):
        raw, log_id = _r2_run(challenge_dir, source, "aaa; aflj", f"rev-funcs-r2-{source.stem}", timeout)
        parsed = _parse_json_output(raw)
        funcs: list[dict[str, Any]] = []
        if isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name", ""))
                if regex and not regex.search(name):
                    continue
                addr = item.get("addr", item.get("offset"))
                funcs.append(
                    {
                        "address": hex(int(addr)) if isinstance(addr, int) else str(addr),
                        "name": name,
                        "size": item.get("size"),
                        "signature": item.get("signature"),
                    }
                )
        return {
            "schema_version": 1,
            "engine": "r2",
            "binary": str(source),
            "count": len(funcs),
            "functions": funcs[:limit],
            "logs": {"r2": log_id},
        }

    if choice == "r2":
        raise CTFError("r2 is not installed or not in PATH.")

    nm_bin = shutil.which("nm")
    if nm_bin:
        meta = run_command(
            challenge_dir,
            [nm_bin, "-C", "--defined-only", "-S", str(source)],
            f"rev-funcs-nm-{source.stem}",
            "reverse-engineering",
            timeout=timeout,
            quiet=True,
        )
        funcs = []
        for line in _stdout(challenge_dir, meta).splitlines():
            match = _NM_LINE_RE.match(line.strip())
            if not match:
                continue
            name = match.group(4).strip()
            if regex and not regex.search(name):
                continue
            funcs.append(
                {
                    "address": f"0x{match.group(1)}",
                    "size": int(match.group(2), 16) if match.group(2) else None,
                    "name": name,
                }
            )
        return {
            "schema_version": 1,
            "engine": "nm",
            "binary": str(source),
            "count": len(funcs),
            "functions": funcs[:limit],
            "logs": {"nm": meta["id"]},
        }

    objdump_bin = shutil.which("objdump")
    if not objdump_bin:
        raise CTFError("No reverse-engineering backend available (install r2, nm, or objdump).")
    meta = run_command(
        challenge_dir,
        [objdump_bin, "-t", str(source)],
        f"rev-funcs-objdump-{source.stem}",
        "reverse-engineering",
        timeout=timeout,
        quiet=True,
    )
    funcs = []
    for line in _stdout(challenge_dir, meta).splitlines():
        if " F " not in line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[-1]
        if regex and not regex.search(name):
            continue
        funcs.append({"address": f"0x{parts[0]}", "name": name})
    return {
        "schema_version": 1,
        "engine": "objdump",
        "binary": str(source),
        "count": len(funcs),
        "functions": funcs[:limit],
        "logs": {"objdump": meta["id"]},
    }


def rev_disasm(
    challenge_dir: Path,
    binary: Path,
    target: str,
    backend: str = "auto",
    max_lines: int = 200,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Disassemble a single function or address window."""
    challenge_dir = challenge_dir.resolve()
    source = _resolve_binary(challenge_dir, binary)
    safe_target = _validate_target(target)
    choice = str(backend).strip().lower()
    if choice not in {"auto", "r2", "objdump"}:
        raise CTFError(f"Unsupported disasm backend: {backend!r}. Choose auto, r2, or objdump.")

    if choice in {"auto", "r2"} and shutil.which("r2"):
        raw, log_id = _r2_run(
            challenge_dir,
            source,
            f"aaa; s {safe_target}; pdf",
            f"rev-disasm-r2-{source.stem}",
            timeout,
        )
        logs = {"r2": log_id}
        if not raw.strip():
            raw, pd_log = _r2_run(
                challenge_dir,
                source,
                f"aaa; s {safe_target}; pd {int(max_lines)}",
                f"rev-disasm-pd-r2-{source.stem}",
                timeout,
            )
            logs["r2_pd"] = pd_log
        lines = raw.splitlines()
        return {
            "schema_version": 1,
            "engine": "r2",
            "mode": "disassembly",
            "binary": str(source),
            "target": safe_target,
            "truncated": len(lines) > max_lines,
            "disasm": "\n".join(lines[:max_lines]),
            "logs": logs,
        }

    if choice == "r2":
        raise CTFError("r2 is not installed or not in PATH.")

    objdump_bin = shutil.which("objdump")
    if not objdump_bin:
        raise CTFError("Neither r2 nor objdump is available.")
    if safe_target.lower().startswith("0x"):
        start_addr = int(safe_target, 16)
        stop_addr = start_addr + max(64, int(max_lines) * 8)
        argv = [
            objdump_bin,
            "-d",
            "-M",
            "intel",
            f"--start-address={hex(start_addr)}",
            f"--stop-address={hex(stop_addr)}",
            str(source),
        ]
    else:
        argv = [objdump_bin, "-d", "-M", "intel", f"--disassemble={safe_target}", str(source)]
    meta = run_command(challenge_dir, argv, f"rev-disasm-objdump-{source.stem}", "reverse-engineering", timeout=timeout, quiet=True)
    lines = _stdout(challenge_dir, meta).splitlines()
    return {
        "schema_version": 1,
        "engine": "objdump",
        "mode": "disassembly",
        "binary": str(source),
        "target": safe_target,
        "truncated": len(lines) > max_lines,
        "disasm": "\n".join(lines[:max_lines]),
        "logs": {"objdump": meta["id"]},
    }


def rev_decompile(
    challenge_dir: Path,
    binary: Path,
    target: str,
    backend: str = "auto",
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Decompile one function (Ghidra persistent project -> r2 pseudo-C -> objdump)."""
    challenge_dir = challenge_dir.resolve()
    source = _resolve_binary(challenge_dir, binary)
    safe_target = _validate_target(target)
    choice = str(backend).strip().lower()
    if choice not in {"auto", "ghidra", "r2", "objdump"}:
        raise CTFError(f"Unsupported decompile backend: {backend!r}. Choose auto, ghidra, r2, or objdump.")

    if choice == "ghidra" or (choice == "auto" and (_has_ghidra_export(challenge_dir, source) or _has_ghidra_binary())):
        res = ghidra_adapter.decompile(challenge_dir, source, safe_target, timeout=timeout)
        return {
            "schema_version": 1,
            "engine": "ghidra",
            "mode": "decompiled",
            "binary": str(source),
            "target": safe_target,
            **res,
        }

    if choice in {"auto", "r2"} and shutil.which("r2"):
        raw, log_id = _r2_run(
            challenge_dir,
            source,
            f"aaa; s {safe_target}; pdc",
            f"rev-pdc-r2-{source.stem}",
            timeout,
        )
        return {
            "schema_version": 1,
            "engine": "r2",
            "mode": "pseudo_c",
            "binary": str(source),
            "target": safe_target,
            "decompiled_c": raw,
            "logs": {"r2": log_id},
        }

    if choice == "r2":
        raise CTFError("r2 is not installed or not in PATH.")

    fallback = rev_disasm(challenge_dir, source, safe_target, backend="objdump", timeout=timeout)
    return {**fallback, "mode": "disassembly"}


def rev_xrefs(
    challenge_dir: Path,
    binary: Path,
    target: str,
    backend: str = "auto",
    limit: int = 100,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Query incoming and outgoing cross-references for a symbol or address."""
    challenge_dir = challenge_dir.resolve()
    source = _resolve_binary(challenge_dir, binary)
    safe_target = _validate_target(target)
    choice = str(backend).strip().lower()
    if choice not in {"auto", "r2", "ghidra"}:
        raise CTFError(f"Unsupported xrefs backend: {backend!r}. Choose auto, r2, or ghidra.")

    if choice == "ghidra":
        res = ghidra_adapter.xrefs(challenge_dir, source, safe_target, limit=limit, timeout=timeout)
        return {"schema_version": 1, "engine": "ghidra", "binary": str(source), **res}

    if not shutil.which("r2"):
        if choice == "auto" and _has_ghidra_binary():
            res = ghidra_adapter.xrefs(challenge_dir, source, safe_target, limit=limit, timeout=timeout)
            return {"schema_version": 1, "engine": "ghidra", "binary": str(source), **res}
        raise CTFError("r2 is not installed (and no Ghidra fallback available for xrefs).")

    to_raw, to_log = _r2_run(challenge_dir, source, f"aaa; axtj @ {safe_target}", f"rev-axtj-{source.stem}", timeout)
    from_raw, from_log = _r2_run(challenge_dir, source, f"aaa; axfj @ {safe_target}", f"rev-axfj-{source.stem}", timeout)
    to_refs = _parse_json_output(to_raw)
    from_refs = _parse_json_output(from_raw)
    return {
        "schema_version": 1,
        "engine": "r2",
        "binary": str(source),
        "target": safe_target,
        "to_refs": to_refs[:limit] if isinstance(to_refs, list) else [],
        "from_refs": from_refs[:limit] if isinstance(from_refs, list) else [],
        "logs": {"axtj": to_log, "axfj": from_log},
    }


def rev_strings(
    challenge_dir: Path,
    binary: Path,
    pattern: str | None = None,
    min_len: int = 4,
    limit: int = 100,
    with_xrefs: bool = False,
    backend: str = "auto",
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Search binary strings, optionally enriched with cross-referencing functions."""
    challenge_dir = challenge_dir.resolve()
    source = _resolve_binary(challenge_dir, binary)
    regex = _compile_pattern(pattern)
    choice = str(backend).strip().lower()
    if choice not in {"auto", "r2", "ghidra"}:
        raise CTFError(f"Unsupported strings backend: {backend!r}. Choose auto, r2, or ghidra.")

    if choice == "ghidra":
        res = ghidra_adapter.strings_search(challenge_dir, source, pattern=pattern, limit=limit, timeout=timeout)
        return {"schema_version": 1, "engine": "ghidra", "binary": str(source), **res}

    if with_xrefs or choice == "r2":
        if not shutil.which("r2"):
            raise CTFError("r2 is required for with_xrefs=True / backend='r2'.")
        raw, log_id = _r2_run(challenge_dir, source, "izzj", f"rev-strings-r2-{source.stem}", timeout)
        parsed = _parse_json_output(raw)
        matches: list[dict[str, Any]] = []
        hints: list[dict[str, str]] = []
        if isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                val = str(item.get("string", ""))
                if len(val) < min_len:
                    continue
                if regex and not regex.search(val):
                    continue
                vaddr = item.get("vaddr")
                entry: dict[str, Any] = {
                    "address": hex(int(vaddr)) if isinstance(vaddr, int) else str(vaddr),
                    "section": item.get("section"),
                    "value": val,
                }
                found_flag = detect_flag(val)
                if found_flag:
                    hints.append({"source": f"string:{entry['address']}", "value": found_flag})
                matches.append(entry)
                if len(matches) >= limit:
                    break
        logs = {"izzj": log_id}
        if with_xrefs and matches:
            # Single r2 invocation for all matched string xrefs to avoid repeated aaa overhead.
            parts = ["aaa"]
            for idx, entry in enumerate(matches[:25]):
                addr_str = str(entry["address"])
                if _SAFE_TARGET_RE.match(addr_str):
                    parts.append(f"?e __XREF_{idx}__; axtj @ {addr_str}")
            xref_raw, xref_log = _r2_run(
                challenge_dir,
                source,
                "; ".join(parts),
                f"rev-strxrefs-r2-{source.stem}",
                timeout,
            )
            logs["axtj"] = xref_log
            sections = re.split(r"__XREF_(\d+)__\s*", xref_raw)
            for pos in range(1, len(sections) - 1, 2):
                idx = int(sections[pos])
                if idx < len(matches):
                    xref_list = _parse_json_output(sections[pos + 1])
                    matches[idx]["xrefs"] = xref_list[:20] if isinstance(xref_list, list) else []
        return {
            "schema_version": 1,
            "engine": "r2",
            "binary": str(source),
            "count": len(matches),
            "strings": matches,
            "flag_hints": hints,
            "logs": logs,
        }

    strings_bin = shutil.which("strings")
    if not strings_bin:
        raise CTFError("strings utility is not installed.")
    meta = run_command(
        challenge_dir,
        [strings_bin, "-t", "x", "-n", str(max(1, int(min_len))), str(source)],
        f"rev-strings-{source.stem}",
        "reverse-engineering",
        timeout=timeout,
        quiet=True,
    )
    matches = []
    hints = []
    for line in _stdout(challenge_dir, meta).splitlines():
        m = _STRINGS_LINE_RE.match(line)
        if not m:
            continue
        offset_hex, val = m.group(1), m.group(2)
        if regex and not regex.search(val):
            continue
        entry = {"offset": f"0x{offset_hex}", "value": val}
        found_flag = detect_flag(val)
        if found_flag:
            hints.append({"source": f"string:0x{offset_hex}", "value": found_flag})
        matches.append(entry)
        if len(matches) >= limit:
            break
    return {
        "schema_version": 1,
        "engine": "strings",
        "binary": str(source),
        "count": len(matches),
        "strings": matches,
        "flag_hints": hints,
        "logs": {"strings": meta["id"]},
    }

"""Structured pwn/rev helper adapters: ROP gadgets and dynamic imports.

Phase A4 helpers. These are read-only analysis commands:

- ``rop_gadgets``: ROPgadget output parsed into structured gadgets.
- ``dyn_imports``: imported (UND) symbols from ``readelf --dyn-syms``, useful
  for libc/plt planning before writing an exploit.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from ..errors import CTFError
from ..policy import PolicyError, ensure_not_original, resolve_inside
from ..runner import run_command
from ..state import StateStore
from ..util import atomic_write_text, sha256_bytes

_GADGET_LINE = re.compile(r"^0x([0-9a-fA-F]+)\s+:\s+(.*)$")
_UND_SYMBOL = re.compile(r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\S+\s+\S+\s+\S+\s+UND\s+(\S+?)(?:\s+\(\d+\))?\s*$")
_ONE_GADGET_OFFSET_RE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(.*)$")
_SECCOMP_ACTION_RE = re.compile(r"\breturn\s+(ALLOW|KILL|KILL_PROCESS|ERRNO\(\d+\)|TRAP|TRACE\(\d+\)|LOG)\b")
_SECCOMP_SYSCALL_RE = re.compile(r"\b(ALLOW|KILL|KILL_PROCESS|ERRNO|TRAP)\b.*?\b([a-z0-9_]+)\b")
_MAX_CYCLIC_LEN = 65_536
_CYCLIC_ALPHA = b"abcdefghijklmnopqrstuvwxyz"
_ALLOWED_TEMPLATE_ROOTS = frozenset({"work", "scripts"})


def _require_tool(name: str) -> None:
    if not shutil.which(name):
        raise CTFError(f"{name} is not installed or not in PATH.")


def _stdout(challenge_dir: Path, metadata: dict[str, Any]) -> str:
    path = challenge_dir / str(metadata.get("stdout_file", ""))
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _resolve_binary(challenge_dir: Path, binary: Path) -> Path:
    binary = binary.expanduser()
    if not binary.is_absolute():
        binary = challenge_dir / binary
    binary = binary.resolve()
    if not binary.is_file():
        raise CTFError(f"Binary file not found: {binary}")
    return binary


def rop_gadgets(
    challenge_dir: Path,
    binary: Path,
    only: str | None = None,
    depth: int = 8,
    max_gadgets: int = 300,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """List ROP gadgets for an ELF, optionally filtered by instruction keywords.

    Output is capped at ``max_gadgets`` entries; the full transcript stays in
    the LOG stdout file for offline review. ``only`` and ``depth`` are passed
    straight to ROPgadget and are the agent's responsibility to tune.
    """
    challenge_dir = challenge_dir.resolve()
    _require_tool("ROPgadget")
    source = _resolve_binary(challenge_dir, binary)
    argv = ["ROPgadget", "--binary", str(source), "--depth", str(int(depth))]
    if only:
        argv += ["--only", only]

    metadata = run_command(
        challenge_dir,
        argv,
        f"rop-{source.stem}",
        "pwn-recon",
        timeout=timeout,
        quiet=True,
    )
    gadgets: list[dict[str, Any]] = []
    for line in _stdout(challenge_dir, metadata).splitlines():
        match = _GADGET_LINE.match(line.strip())
        if match:
            gadgets.append({"address": int(match.group(1), 16), "gadget": match.group(2).strip()})
            if len(gadgets) >= max_gadgets:
                break

    return {
        "schema_version": 1,
        "tool": "ROPgadget",
        "source": source.name,
        "only": only,
        "depth": int(depth),
        "gadget_count": len(gadgets),
        "gadgets": gadgets,
        "logs": {"ropgadget": metadata["id"]},
    }


def dyn_imports(challenge_dir: Path, binary: Path, timeout: float = 60.0) -> dict[str, Any]:
    """List dynamically imported (undefined) symbols via readelf --dyn-syms."""
    challenge_dir = challenge_dir.resolve()
    _require_tool("readelf")
    source = _resolve_binary(challenge_dir, binary)
    metadata = run_command(
        challenge_dir,
        ["readelf", "--dyn-syms", "-W", str(source)],
        f"dynsyms-{source.stem}",
        "pwn-recon",
        timeout=timeout,
        quiet=True,
    )
    imports: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in _stdout(challenge_dir, metadata).splitlines():
        match = _UND_SYMBOL.match(line.strip())
        if not match:
            continue
        symbol = match.group(1)
        name, _, version = symbol.partition("@")
        if name in seen or not name:
            continue
        seen.add(name)
        imports.append({"name": name, "version": version or None})
    imports.sort(key=lambda item: item["name"])
    return {
        "schema_version": 1,
        "tool": "readelf",
        "source": source.name,
        "import_count": len(imports),
        "imports": imports,
        "logs": {"readelf": metadata["id"]},
    }


def _de_bruijn(alphabet: bytes, n: int) -> bytes:
    """Generate a De Bruijn sequence over *alphabet* with subsequence width *n*."""
    k = len(alphabet)
    a = [0] * (k * n)
    sequence: list[int] = []

    def _db(t: int, p: int) -> None:
        if t > n:
            if n % p == 0:
                sequence.extend(a[1 : p + 1])
        else:
            a[t] = a[t - p]
            _db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                _db(t + 1, t)

    _db(1, 1)
    return bytes(alphabet[i] for i in sequence)


def cyclic_pattern(
    challenge_dir: Path,
    *,
    length: int | None = None,
    lookup: str | None = None,
    n: int = 4,
) -> dict[str, Any]:
    """Generate a De Bruijn cyclic pattern or look up an offset (ASCII or 0x hex)."""
    _ = challenge_dir
    if n < 2 or n > 8:
        raise CTFError("cyclic width n must be between 2 and 8.")
    if (length is None and lookup is None) or (length is not None and lookup is not None):
        raise CTFError("Provide exactly one of length or lookup.")

    seq = _de_bruijn(_CYCLIC_ALPHA, min(n, 4))
    if length is not None:
        if length < 1 or length > _MAX_CYCLIC_LEN:
            raise CTFError(f"cyclic length must be between 1 and {_MAX_CYCLIC_LEN}.")
        if len(seq) < length:
            seq = (seq * ((length // len(seq)) + 1))[:length]
        else:
            seq = seq[:length]
        return {
            "schema_version": 1,
            "tool": "cyclic",
            "mode": "generate",
            "n": n,
            "length": length,
            "pattern": seq.decode("ascii"),
        }

    assert lookup is not None
    raw_query = str(lookup).strip()
    if raw_query.lower().startswith("0x"):
        try:
            int_val = int(raw_query, 16)
        except ValueError as exc:
            raise CTFError(f"Invalid hex value for cyclic lookup: {lookup!r}") from exc
        byte_len = max(n, (int_val.bit_length() + 7) // 8 or 1)
        needle = int_val.to_bytes(byte_len, "little")[:n]
    else:
        needle = raw_query.encode("ascii", errors="ignore")[:n]
    if not needle:
        raise CTFError(f"Invalid lookup value: {lookup!r}")
    # Wrap once to handle boundary lookups cleanly.
    haystack = seq + seq[:n]
    offset = haystack.find(needle)
    return {
        "schema_version": 1,
        "tool": "cyclic",
        "mode": "lookup",
        "n": n,
        "lookup": raw_query,
        "needle_ascii": needle.decode("ascii", errors="replace"),
        "offset": offset if offset >= 0 else None,
        "found": offset >= 0,
    }


def seccomp_dump(challenge_dir: Path, binary: Path, timeout: float = 30.0) -> dict[str, Any]:
    """Dump and summarize seccomp BPF rules using ``seccomp-tools``."""
    challenge_dir = challenge_dir.resolve()
    _require_tool("seccomp-tools")
    source = _resolve_binary(challenge_dir, binary)
    metadata = run_command(
        challenge_dir,
        ["seccomp-tools", "dump", str(source)],
        f"seccomp-{source.stem}",
        "pwn-recon",
        timeout=timeout,
        quiet=True,
    )
    raw = _stdout(challenge_dir, metadata)
    actions = sorted(set(_SECCOMP_ACTION_RE.findall(raw)))
    rules = [line.strip() for line in raw.splitlines() if line.strip()][:120]
    return {
        "schema_version": 1,
        "tool": "seccomp-tools",
        "source": source.name,
        "exit_code": metadata.get("exit_code"),
        "actions": actions,
        "rule_count": len(rules),
        "rules": rules,
        "logs": {"seccomp": metadata["id"]},
    }


def one_gadgets(
    challenge_dir: Path,
    libc: Path,
    level: int = 0,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Find execve one-gadgets in a libc binary via ``one_gadget``."""
    challenge_dir = challenge_dir.resolve()
    _require_tool("one_gadget")
    source = _resolve_binary(challenge_dir, libc)
    argv = ["one_gadget", "-l", str(max(0, int(level))), str(source)]
    metadata = run_command(
        challenge_dir,
        argv,
        f"onegadget-{source.stem}",
        "pwn-recon",
        timeout=timeout,
        quiet=True,
    )
    raw = _stdout(challenge_dir, metadata)
    gadgets: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = _ONE_GADGET_OFFSET_RE.match(stripped)
        if match:
            current = {
                "offset": match.group(1),
                "instruction": match.group(2).strip(),
                "constraints": [],
            }
            gadgets.append(current)
        elif current is not None and not stripped.startswith("constraints:"):
            current["constraints"].append(stripped)
    return {
        "schema_version": 1,
        "tool": "one_gadget",
        "source": source.name,
        "level": max(0, int(level)),
        "gadget_count": len(gadgets),
        "gadgets": gadgets[:40],
        "logs": {"one_gadget": metadata["id"]},
    }


def pwn_template(
    challenge_dir: Path,
    binary: Path,
    *,
    target: str | None = None,
    port: int | None = None,
    output: str = "work/exploit.py",
) -> dict[str, Any]:
    """Generate an executable pwntools exploit scaffold under ``work/`` or ``scripts/``."""
    challenge_dir = challenge_dir.resolve()
    source = _resolve_binary(challenge_dir, binary)
    out_candidate = Path(str(output))
    if out_candidate.is_absolute():
        raise CTFError("pwn_template output must be a relative path under work/ or scripts/.")
    try:
        resolved_out = resolve_inside(challenge_dir, out_candidate)
        ensure_not_original(challenge_dir, resolved_out)
    except PolicyError as exc:
        raise CTFError(str(exc)) from exc
    rel_out = resolved_out.relative_to(challenge_dir)
    if not rel_out.parts or rel_out.parts[0] not in _ALLOWED_TEMPLATE_ROOTS:
        raise CTFError("pwn_template output must stay under work/ or scripts/.")

    host_literal = json.dumps(target or "127.0.0.1")
    port_literal = int(port) if port is not None else 1337
    bin_rel = str(source.relative_to(challenge_dir)) if challenge_dir in source.parents else str(source)
    script = f'''#!/usr/bin/env python3
from pwn import *

BINARY = {json.dumps(bin_rel)}
HOST = {host_literal}
PORT = {port_literal}

context.binary = elf = ELF(BINARY, checksec=False)
context.log_level = "info"


def start():
    if args.REMOTE:
        return remote(HOST, PORT)
    if args.GDB:
        return gdb.debug([BINARY], gdbscript="b main\\nc\\n")
    return process([BINARY])


def main():
    io = start()
    # TODO: build payload and interact
    io.interactive()


if __name__ == "__main__":
    main()
'''
    atomic_write_text(resolved_out, script)
    os.chmod(resolved_out, 0o755)
    raw_bytes = script.encode("utf-8")
    sha = sha256_bytes(raw_bytes)
    StateStore(challenge_dir).event(
        "file_written",
        {"path": rel_out.as_posix(), "bytes": len(raw_bytes), "sha256": sha, "executable": True, "kind": "pwn_template"},
    )
    return {
        "schema_version": 1,
        "tool": "pwn-template",
        "binary": bin_rel,
        "output": rel_out.as_posix(),
        "bytes": len(raw_bytes),
        "sha256": sha,
    }

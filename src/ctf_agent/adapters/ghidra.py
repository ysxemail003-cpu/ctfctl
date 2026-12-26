from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any

from ..errors import CTFError
from ..runner import run_command
from ..state import StateStore
from ..util import sha256_file


def find_analyze_headless() -> str:
    path = shutil.which("analyzeHeadless")
    if path:
        return path
    candidates = [
        Path("/usr/share/ghidra/support/analyzeHeadless"),
        Path("/usr/local/share/ghidra/support/analyzeHeadless"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise CTFError("analyzeHeadless not found. Install Ghidra or add it to PATH.")


def _read_functions(functions_csv: Path) -> list[dict[str, str]]:
    functions: list[dict[str, str]] = []
    with functions_csv.open(encoding="utf-8", errors="replace") as handle:
        header = handle.readline().rstrip("\n").split(",")
        for line in handle:
            values = line.rstrip("\n").split(",", len(header) - 1)
            functions.append(dict(zip(header, values)))
    return functions


def _interesting_functions(functions: list[dict[str, str]] | Path) -> list[dict[str, str]]:
    if isinstance(functions, Path):
        functions = _read_functions(functions)
    interesting_names = (
        "main",
        "check",
        "validate",
        "verify",
        "login",
        "auth",
        "flag",
        "key",
        "crypt",
        "decode",
        "encode",
        "parse",
        "win",
        "secret",
        "admin",
    )
    return [
        item
        for item in functions
        if any(name in item.get("name", "").lower() for name in interesting_names)
    ][:100]


def export(
    challenge_dir: Path,
    binary: Path,
    force: bool = False,
    timeout: float = 600.0,
) -> dict[str, Any]:
    challenge_dir = challenge_dir.resolve()
    binary = binary.expanduser()
    if not binary.is_absolute():
        binary = challenge_dir / binary
    binary = binary.resolve()
    if not binary.is_file():
        raise CTFError(f"Binary not found: {binary}")

    output_dir = challenge_dir / "artifacts" / "ghidra"
    analysis_path = output_dir / "analysis.json"
    functions_csv = output_dir / "functions.csv"

    if analysis_path.is_file() and not force:
        result = json.loads(analysis_path.read_text(encoding="utf-8"))
        result.pop("functions", None)
        if "interesting_functions" not in result and functions_csv.is_file():
            result["interesting_functions"] = _interesting_functions(functions_csv)
            analysis_path.write_text(
                json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        result["cache_hit"] = True
        return result

    output_dir.mkdir(parents=True, exist_ok=True)
    for path in output_dir.iterdir():
        if path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)

    root = Path(__file__).resolve().parents[3]
    script_path = root / "tools" / "ghidra" / "ExportCTFAgent.java"
    if not script_path.is_file():
        raise CTFError(f"Ghidra export script missing: {script_path}")
    project_dir = challenge_dir / "work" / "ghidra-project"
    project_dir.mkdir(parents=True, exist_ok=True)
    headless = find_analyze_headless()
    command = [
        headless,
        str(project_dir),
        "CTFAgent",
        "-import",
        str(binary),
        "-scriptPath",
        str(script_path.parent),
        "-postScript",
        "ExportCTFAgent.java",
        str(output_dir),
        "-deleteProject",
    ]
    metadata = run_command(
        challenge_dir,
        command,
        "ghidra-export",
        "reverse-engineering",
        timeout=timeout,
        force=True,
        quiet=True,
    )
    if not functions_csv.is_file():
        stderr = (challenge_dir / metadata["stderr_file"]).read_text(encoding="utf-8", errors="replace")
        raise CTFError(f"Ghidra export did not create functions.csv. Stderr tail:\n{stderr[-2000:]}")

    functions = _read_functions(functions_csv)
    result = {
        "binary": str(binary),
        "function_count": len(functions),
        "functions_file": str(functions_csv.relative_to(challenge_dir)),
        "decompiled_dir": str((output_dir / "decompiled").relative_to(challenge_dir)),
        "interesting_functions": _interesting_functions(functions),
        "log": metadata["id"],
        "exit_code": metadata["exit_code"],
    }
    analysis_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    StateStore(challenge_dir).event("ghidra_export", result)
    return result


def _resolve_binary(challenge_dir: Path, binary: Path) -> Path:
    binary = binary.expanduser()
    if not binary.is_absolute():
        binary = challenge_dir / binary
    binary = binary.resolve()
    if not binary.is_file():
        raise CTFError(f"Binary not found: {binary}")
    return binary


def _project_paths(challenge_dir: Path, binary: Path) -> tuple[str, Path, Path]:
    digest = sha256_file(binary)[:12]
    project_dir = challenge_dir / "work" / ".ghidra_proj" / digest
    gpr_path = project_dir / "CTFAgent.gpr"
    return digest, project_dir, gpr_path


def _query_cache_path(challenge_dir: Path, digest: str, action: str, query: str, limit: int) -> Path:
    qhash = hashlib.sha256(f"{action}:{query}:{limit}".encode("utf-8")).hexdigest()[:12]
    return challenge_dir / "artifacts" / "ghidra" / "queries" / f"{digest}-{action}-{qhash}.json"


def _shortcut_from_export(
    challenge_dir: Path,
    binary: Path,
    action: str,
    query: str,
    limit: int,
) -> dict[str, Any] | None:
    """Zero-JVM fast path when a matching full ``export()`` already exists."""
    output_dir = challenge_dir / "artifacts" / "ghidra"
    analysis_path = output_dir / "analysis.json"
    functions_csv = output_dir / "functions.csv"
    if not analysis_path.is_file() or not functions_csv.is_file():
        return None
    try:
        analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if str(analysis.get("binary", "")) != str(binary):
        return None

    functions = _read_functions(functions_csv)
    if action == "list_functions":
        regex = re.compile(query, re.IGNORECASE) if query else None
        matched = [
            item
            for item in functions
            if regex is None or regex.search(item.get("name", ""))
        ]
        return {
            "action": "list_functions",
            "binary": str(binary),
            "count": len(matched),
            "functions": matched[:limit],
            "cache_hit": True,
            "source": "ghidra-export",
        }
    if action == "decompile":
        clean = query.strip()
        target_norm = clean.lower().removeprefix("0x")
        for item in functions:
            name = item.get("name", "")
            addr = item.get("address", "").lower().removeprefix("0x")
            if name == clean or name.lower() == clean.lower() or (target_norm and addr == target_norm):
                rel = item.get("decompiled_file", "")
                c_path = output_dir / rel
                if c_path.is_file():
                    return {
                        "action": "decompile",
                        "address": item.get("address"),
                        "name": name,
                        "decompiled_c": c_path.read_text(encoding="utf-8", errors="replace"),
                        "cache_hit": True,
                        "source": "ghidra-export",
                    }
    return None


def _run_query(
    challenge_dir: Path,
    binary: Path,
    action: str,
    query: str = "",
    limit: int = 100,
    force: bool = False,
    timeout: float = 300.0,
) -> dict[str, Any]:
    challenge_dir = challenge_dir.resolve()
    resolved_bin = _resolve_binary(challenge_dir, binary)
    digest, project_dir, gpr_path = _project_paths(challenge_dir, resolved_bin)
    cache_path = _query_cache_path(challenge_dir, digest, action, query, limit)

    if not force:
        if cache_path.is_file():
            try:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(cached, dict):
                    cached["cache_hit"] = True
                    return cached
            except (OSError, json.JSONDecodeError):
                pass
        shortcut = _shortcut_from_export(challenge_dir, resolved_bin, action, query, limit)
        if shortcut is not None:
            return shortcut

    root = Path(__file__).resolve().parents[3]
    script_path = root / "tools" / "ghidra" / "QueryCTFAgent.java"
    if not script_path.is_file():
        raise CTFError(f"Ghidra query script missing: {script_path}")

    project_dir.mkdir(parents=True, exist_ok=True)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    headless = find_analyze_headless()
    if gpr_path.is_file():
        command = [
            headless,
            str(project_dir),
            "CTFAgent",
            "-process",
            resolved_bin.name,
            "-noanalysis",
            "-scriptPath",
            str(script_path.parent),
            "-postScript",
            "QueryCTFAgent.java",
            action,
            str(cache_path),
            query,
            str(int(limit)),
        ]
        reused_project = True
    else:
        command = [
            headless,
            str(project_dir),
            "CTFAgent",
            "-import",
            str(resolved_bin),
            "-scriptPath",
            str(script_path.parent),
            "-postScript",
            "QueryCTFAgent.java",
            action,
            str(cache_path),
            query,
            str(int(limit)),
        ]
        reused_project = False

    metadata = run_command(
        challenge_dir,
        command,
        f"ghidra-{action}",
        "reverse-engineering",
        timeout=timeout,
        force=True,
        quiet=True,
    )
    if not cache_path.is_file():
        stderr = (challenge_dir / metadata["stderr_file"]).read_text(encoding="utf-8", errors="replace")
        raise CTFError(f"Ghidra query {action} failed to produce output. Stderr tail:\n{stderr[-2000:]}")
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CTFError(f"Invalid JSON from Ghidra query {action}: {exc}") from exc
    if isinstance(payload, dict) and payload.get("error"):
        raise CTFError(str(payload["error"]))
    payload["reused_project"] = reused_project
    payload["cache_hit"] = False
    payload["logs"] = {"ghidra": metadata["id"]}
    payload["exit_code"] = metadata["exit_code"]
    cache_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def list_functions(
    challenge_dir: Path,
    binary: Path,
    pattern: str | None = None,
    limit: int = 100,
    force: bool = False,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """List functions from a persistent Ghidra project (or cached export)."""
    if pattern:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CTFError(f"Invalid function pattern regex: {exc}") from exc
    return _run_query(challenge_dir, binary, "list_functions", query=pattern or "", limit=limit, force=force, timeout=timeout)


def decompile(
    challenge_dir: Path,
    binary: Path,
    target: str,
    force: bool = False,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Decompile a single function by name or address using a persistent Ghidra project."""
    if not str(target).strip():
        raise CTFError("decompile requires a function name or address.")
    return _run_query(challenge_dir, binary, "decompile", query=str(target).strip(), limit=1, force=force, timeout=timeout)


def xrefs(
    challenge_dir: Path,
    binary: Path,
    target: str,
    limit: int = 100,
    force: bool = False,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Query cross-references to/from a symbol or address via Ghidra."""
    if not str(target).strip():
        raise CTFError("xrefs requires a symbol name or address.")
    return _run_query(challenge_dir, binary, "xrefs", query=str(target).strip(), limit=limit, force=force, timeout=timeout)


def strings_search(
    challenge_dir: Path,
    binary: Path,
    pattern: str | None = None,
    limit: int = 100,
    force: bool = False,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Search defined strings and their referencing functions via Ghidra."""
    if pattern:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CTFError(f"Invalid strings pattern regex: {exc}") from exc
    return _run_query(challenge_dir, binary, "strings_search", query=pattern or "", limit=limit, force=force, timeout=timeout)

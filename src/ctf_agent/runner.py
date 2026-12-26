from __future__ import annotations

import json
import math
import os
import re
import shlex
import signal
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from .errors import CTFError
from . import logindex
from .policy import PolicyError, resolve_inside
from .redaction import collect_secrets, redact_text
from .runtime_lock import challenge_lock
from .sandbox import resolve_sandbox_mode, wrap_command
from .scope import ScopeStore, ensure_network_command_safe, validate_network_command
from .state import StateStore
from .util import allocate_log_id, atomic_write_text, display_bytes, sha256_bytes, sha256_file, utcnow

SAFE_TAG_RE = re.compile(r"[^a-z0-9._-]+")

#: Seconds to wait after SIGTERM before escalating to SIGKILL.
TERM_GRACE_SECONDS = 5

#: Default cap for persisted stdout/stderr when the scope does not define one.
DEFAULT_MAX_OUTPUT_BYTES = 5_000_000

#: Environment keys/prefixes that can materially affect command execution.
CACHE_ENV_KEYS = frozenset({"PATH", "PYTHONPATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ"})
CACHE_ENV_PREFIXES = ("LD_", "PYTHON", "CTF_")


def safe_tag(tag: str) -> str:
    cleaned = SAFE_TAG_RE.sub("-", tag.strip().lower()).strip("-.")
    if not cleaned:
        raise CTFError("Tag must contain at least one alphanumeric character.")
    return cleaned[:80]


VOLATILE_ENV_KEYS = {"PWD", "OLDPWD", "SHLVL", "_"}


def _cache_relevant_env(env_vars: dict[str, str] | None = None) -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in VOLATILE_ENV_KEYS
        and (key in CACHE_ENV_KEYS or key.startswith(CACHE_ENV_PREFIXES))
    }
    if env_vars:
        environment.update(env_vars)
    return environment


def _resolve_cwd(challenge_dir: Path, cwd_subdir: str | None) -> str:
    if not cwd_subdir:
        return str(challenge_dir)
    try:
        resolved = resolve_inside(challenge_dir, cwd_subdir)
    except PolicyError as exc:
        raise CTFError(f"Refusing cwd outside challenge directory: {exc}") from exc
    if not resolved.is_dir():
        raise CTFError(f"Working directory does not exist: {cwd_subdir}")
    return str(resolved)


def referenced_file_hashes(command: list[str], cwd: str) -> dict[str, str]:
    """Hash challenge-local files referenced directly by the command."""
    root = Path(cwd).resolve()
    result: dict[str, str] = {}
    for argument in command:
        candidate = Path(argument).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            candidate = candidate.resolve()
            if root not in candidate.parents or not candidate.is_file():
                continue
            result[argument] = sha256_file(candidate)
        except OSError:
            continue
    return result


def command_hash(
    command: list[str],
    cwd: str,
    env_vars: dict[str, str] | None = None,
    input_file: Path | None = None,
    network: bool = False,
    target: str | None = None,
    port: int | None = None,
    timeout: float | None = None,
    sandbox: str = "none",
) -> str:
    """Hash everything that can change a command's observable result.

    Only cache-relevant environment keys (whitelist/prefixes plus explicit
    ``env_vars``), input-file contents, and challenge-local files named by the
    command are hashed, never logged. Network target/port, timeout, and sandbox
    mode are part of the identity so a cached local result can never be
    presented as the result for a different remote target, changed exploit
    script, or different isolation level.
    """
    import hashlib

    environment = _cache_relevant_env(env_vars)
    payload = json.dumps(
        {
            "command": command,
            "cwd": cwd,
            "environment": environment,
            "input_file": str(input_file) if input_file else None,
            "input_file_sha256": sha256_file(input_file) if input_file else None,
            "referenced_files": referenced_file_hashes(command, cwd),
            "network": network,
            "target": target,
            "port": port,
            "timeout": timeout,
            "sandbox": sandbox,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def existing_metadata(log_dir: Path, wanted_hash: str) -> dict[str, Any] | None:
    """Find a previously logged command by hash using the query index."""
    return logindex.lookup_by_hash(log_dir, wanted_hash)


def _max_output_bytes(challenge_dir: Path) -> int:
    """Output cap from `.scope.yaml` limits, falling back to the default."""
    scope_path = challenge_dir / ".scope.yaml"
    if not scope_path.is_file():
        return DEFAULT_MAX_OUTPUT_BYTES
    try:
        limits = ScopeStore(challenge_dir).load().get("limits") or {}
    except CTFError:
        return DEFAULT_MAX_OUTPUT_BYTES
    try:
        return int(limits.get("max_output_bytes") or DEFAULT_MAX_OUTPUT_BYTES)
    except (TypeError, ValueError):
        return DEFAULT_MAX_OUTPUT_BYTES


def _trim(data: bytes, limit: int) -> tuple[bytes, bool]:
    if limit <= 0 or len(data) <= limit:
        return data, False
    return data[:limit], True


def _terminate_process_group(proc: subprocess.Popen) -> str:
    """Terminate *proc*'s process group, escalating to SIGKILL after a grace period.

    Children are started with ``start_new_session=True`` so the command is a
    session/process-group leader; killing the group also reaps grandchildren.
    Returns the signal name used for the final kill.
    """
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=TERM_GRACE_SECONDS)
        return "SIGTERM"
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        return "SIGKILL"


def _duration_ms(started_at: str, ended_at: str) -> int:
    start = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    end = datetime.fromisoformat(ended_at.replace("Z", "+00:00"))
    return int((end - start).total_seconds() * 1000)


def run_command(
    challenge_dir: Path,
    command: list[str],
    tag: str,
    classification: str = "general",
    network: bool = False,
    target: str | None = None,
    port: int | None = None,
    timeout: float | None = None,
    force: bool = False,
    quiet: bool = False,
    print_limit: int = 20000,
    input_file: Path | None = None,
    env_vars: dict[str, str] | None = None,
    cwd_subdir: str | None = None,
    sandbox: str = "none",
    cancel_event: Any | None = None,
) -> dict[str, Any]:
    """Run a command with complete logging using three-phase lock splitting.

    Phase A (short lock): validate scope/input/cwd, check cache, reserve a
    concurrent execution slot, allocate ``LOG-*`` via ``logs/.seq``, and write
    a ``.running`` placeholder. Execution runs lock-free so slow tools do not
    block fast commands. Phase B (short lock): release the concurrent slot,
    commit runtime usage, persist final metadata, drop the placeholder, update
    the query index, and append the event.
    """
    challenge_dir = challenge_dir.resolve()
    cwd = _resolve_cwd(challenge_dir, cwd_subdir)
    log_dir = challenge_dir / "logs"
    state = StateStore(challenge_dir)
    scope = ScopeStore(challenge_dir)

    # --- Phase A: short lock (validate, cache lookup, reserve slot & LOG id) ---
    with challenge_lock(challenge_dir, description=f"run_command:start:{tag}"):
        state.load()
        if input_file is not None:
            if not input_file.is_file():
                raise CTFError(f"Input file not found: {input_file}")
            try:
                resolve_inside(challenge_dir, input_file)
            except PolicyError as exc:
                raise CTFError(f"Refusing external input file: {exc}") from exc
        ensure_network_command_safe(command, network, target)
        scope_result = None
        if network and target:
            scope_result = scope.check(target, port)
            validate_network_command(command, target, port, scope.check)
            state_data = state.load()
            state_data.setdefault("scope", {})["checked_at"] = scope_result["checked_at"]
            state.save(state_data)

        log_dir.mkdir(parents=True, exist_ok=True)
        tag = safe_tag(tag)
        resolved_sandbox = resolve_sandbox_mode(sandbox)
        hash_value = command_hash(
            command,
            cwd,
            env_vars,
            input_file,
            network=network,
            target=target,
            port=port,
            timeout=timeout,
            sandbox=resolved_sandbox,
        )
        if not force:
            previous = existing_metadata(log_dir, hash_value)
            if previous:
                previous["cache_hit"] = True
                if not quiet:
                    print(
                        f"[skip] identical command already logged as {previous['id']} "
                        f"(use --force to rerun)",
                        flush=True,
                    )
                return previous

        max_output_bytes = _max_output_bytes(challenge_dir)
        try:
            scope.check_usage()
        except CTFError as exc:
            raise CTFError(f"Execution budget exhausted; refusing to run: {exc}") from exc

        env = os.environ.copy()
        if env_vars:
            env.update(env_vars)
        secrets = collect_secrets(env)
        redacted_command = [redact_text(item, secrets) for item in command]
        stdin_data = input_file.read_bytes() if input_file is not None else None

        scope.reserve_concurrent()
        try:
            log_id = allocate_log_id(log_dir)
            sequence = log_id.split("-")[1]
            base = f"{sequence}-{tag}"
            metadata_path = log_dir / f"{base}.json"
            running_path = log_dir / f"{base}.running"
            stdout_path = log_dir / f"{base}.stdout"
            stderr_path = log_dir / f"{base}.stderr"
            started = utcnow()
            atomic_write_text(
                running_path,
                json.dumps(
                    {
                        "id": log_id,
                        "tag": tag,
                        "status": "running",
                        "sandbox": resolved_sandbox,
                        "pid": os.getpid(),
                        "started_at": started,
                        "command": redacted_command,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )
        except BaseException:
            scope.release_concurrent()
            raise

    # --- Lock-free execution phase ---
    slot_released = False
    timed_out = False
    cancelled = False
    terminated: str | None = None
    error: str | None = None
    stdout = b""
    stderr = b""
    returncode = 1
    exec_command, resolved_sandbox = wrap_command(
        command,
        mode=resolved_sandbox,
        challenge_dir=challenge_dir,
        cwd=cwd,
        network=network,
    )
    try:
        try:
            proc = subprocess.Popen(
                exec_command,
                cwd=cwd,
                stdin=subprocess.PIPE if stdin_data is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            done_event = threading.Event()
            cancel_state: dict[str, Any] = {"cancelled": False, "signal": None}
            watcher: threading.Thread | None = None
            if cancel_event is not None:
                def _watch_cancel() -> None:
                    while not done_event.is_set():
                        if cancel_event.is_set():
                            cancel_state["cancelled"] = True
                            cancel_state["signal"] = _terminate_process_group(proc)
                            return
                        done_event.wait(0.1)

                watcher = threading.Thread(target=_watch_cancel, daemon=True)
                watcher.start()
            try:
                stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout)
                returncode = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                terminated = _terminate_process_group(proc)
                stdout = proc.stdout.read() if proc.stdout else b""
                stderr = proc.stderr.read() if proc.stderr else b""
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
                returncode = 124
                error = (
                    f"timeout after {timeout} seconds; "
                    f"process group terminated ({terminated})"
                )
            finally:
                done_event.set()
                if watcher is not None:
                    watcher.join(timeout=1.0)
            if cancel_state["cancelled"]:
                cancelled = True
                terminated = str(cancel_state["signal"] or "SIGTERM")
                returncode = 130
                error = f"cancelled by stop_event; process group terminated ({terminated})"
        except FileNotFoundError as exc:
            stdout = b""
            stderr = str(exc).encode("utf-8")
            returncode = 127
            error = "command not found"
        except PermissionError as exc:
            stdout = b""
            stderr = str(exc).encode("utf-8")
            returncode = 126
            error = "permission denied"

        if stdout is None:
            stdout = b""
        if stderr is None:
            stderr = b""
        stdout_full_size = len(stdout)
        stderr_full_size = len(stderr)
        stdout, stdout_truncated = _trim(stdout, max_output_bytes)
        stderr, stderr_truncated = _trim(stderr, max_output_bytes)

        stdout_path.write_bytes(stdout)
        stderr_path.write_bytes(stderr)
        ended = utcnow()
        metadata: dict[str, Any] = {
            "id": log_id,
            "tag": tag,
            "class": classification,
            "status": "completed",
            "sandbox": resolved_sandbox,
            "command": redacted_command,
            "command_display": shlex.join(redacted_command),
            "command_hash": hash_value,
            "cwd": cwd,
            "input_file": str(input_file) if input_file else None,
            "started_at": started,
            "ended_at": ended,
            "duration_ms": _duration_ms(started, ended),
            "exit_code": returncode,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "terminated": terminated,
            "error": error,
            "stdout_file": str(stdout_path.relative_to(challenge_dir)),
            "stderr_file": str(stderr_path.relative_to(challenge_dir)),
            "stdout_size": len(stdout),
            "stderr_size": len(stderr),
            "stdout_full_size": stdout_full_size,
            "stderr_full_size": stderr_full_size,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "stdout_sha256": sha256_bytes(stdout),
            "stderr_sha256": sha256_bytes(stderr),
            "scope_check": scope_result,
            "budget_error": None,
        }

        # --- Phase B: short lock (commit metadata, index, event, release slot) ---
        with challenge_lock(challenge_dir, description=f"run_command:commit:{tag}"):
            scope.release_concurrent()
            slot_released = True
            try:
                scope.commit_usage(
                    {"runtime_seconds": max(1, math.ceil(metadata["duration_ms"] / 1000))}
                )
            except CTFError as exc:
                metadata["budget_error"] = str(exc)
            atomic_write_text(
                metadata_path, json.dumps(metadata, ensure_ascii=False, indent=2) + "\n"
            )
            running_path.unlink(missing_ok=True)
            logindex.update(log_dir, metadata)
            state.event(
                "command_executed",
                {
                    "log_id": log_id,
                    "tag": tag,
                    "class": classification,
                    "command": redacted_command,
                    "exit_code": returncode,
                    "stdout_file": metadata["stdout_file"],
                    "stderr_file": metadata["stderr_file"],
                    "scope_check": scope_result,
                },
            )
    finally:
        if not slot_released:
            running_path.unlink(missing_ok=True)
            scope.release_concurrent()

    if not quiet:
        if stdout:
            print(
                display_bytes(stdout, print_limit),
                end="" if stdout.endswith(b"\n") else "\n",
            )
        if stderr:
            import sys

            print(
                display_bytes(stderr, print_limit),
                file=sys.stderr,
                end="" if stderr.endswith(b"\n") else "\n",
            )
        print(
            json.dumps(
                {
                    "id": log_id,
                    "exit_code": returncode,
                    "stdout_file": metadata["stdout_file"],
                    "stderr_file": metadata["stderr_file"],
                },
                ensure_ascii=False,
            )
        )
    return metadata


def run_tty(
    challenge_dir: Path,
    command: list[str],
    tag: str,
    classification: str = "interactive",
    network: bool = False,
    target: str | None = None,
    port: int | None = None,
    timeout: float | None = None,
    cwd_subdir: str | None = None,
) -> dict[str, Any]:
    """Run an interactive command under script(1), preserving a transcript."""
    challenge_dir = challenge_dir.resolve()
    cwd = _resolve_cwd(challenge_dir, cwd_subdir)
    state = StateStore(challenge_dir)
    scope = ScopeStore(challenge_dir)
    log_dir = challenge_dir / "logs"

    # --- Phase A: short lock ---
    with challenge_lock(challenge_dir, description=f"run_tty:start:{tag}"):
        ensure_network_command_safe(command, network, target)
        scope_result = None
        if network and target:
            scope_result = scope.check(target, port)
            validate_network_command(command, target, port, scope.check)
            state_data = state.load()
            state_data.setdefault("scope", {})["checked_at"] = scope_result["checked_at"]
            state.save(state_data)
        log_dir.mkdir(parents=True, exist_ok=True)
        tag = safe_tag(tag)
        try:
            scope.check_usage()
        except CTFError as exc:
            raise CTFError(f"Execution budget exhausted; refusing to run: {exc}") from exc
        scope.reserve_concurrent()
        try:
            log_id = allocate_log_id(log_dir)
            sequence = log_id.split("-")[1]
            base = f"{sequence}-{tag}"
            transcript = log_dir / f"{base}.transcript"
            metadata_path = log_dir / f"{base}.json"
            running_path = log_dir / f"{base}.running"
            started = utcnow()
            atomic_write_text(
                running_path,
                json.dumps(
                    {
                        "id": log_id,
                        "tag": tag,
                        "status": "running",
                        "interactive": True,
                        "pid": os.getpid(),
                        "started_at": started,
                        "command": command,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )
        except BaseException:
            scope.release_concurrent()
            raise

    # --- Lock-free interactive execution ---
    slot_released = False
    wrapped = ["script", "-qef", str(transcript), "-c", shlex.join(command)]
    timed_out = False
    terminated: str | None = None
    error: str | None = None
    try:
        try:
            proc = subprocess.Popen(
                wrapped,
                cwd=cwd,
                start_new_session=True,
            )
            try:
                returncode = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                terminated = _terminate_process_group(proc)
                returncode = 124
                error = (
                    f"timeout after {timeout} seconds; "
                    f"process group terminated ({terminated})"
                )
        except FileNotFoundError:
            returncode = 127
            error = "command not found"
        except PermissionError:
            returncode = 126
            error = "permission denied"

        stdout_size = transcript.stat().st_size if transcript.exists() else 0
        ended = utcnow()
        metadata: dict[str, Any] = {
            "id": log_id,
            "tag": tag,
            "class": classification,
            "status": "completed",
            "command": command,
            "command_display": shlex.join(command),
            "interactive": True,
            "cwd": cwd,
            "started_at": started,
            "ended_at": ended,
            "duration_ms": _duration_ms(started, ended),
            "exit_code": returncode,
            "timed_out": timed_out,
            "cancelled": False,
            "terminated": terminated,
            "error": error,
            "transcript_file": (
                str(transcript.relative_to(challenge_dir)) if transcript.exists() else None
            ),
            "transcript_size": stdout_size,
            "scope_check": scope_result,
            "budget_error": None,
        }

        # --- Phase B: short lock ---
        with challenge_lock(challenge_dir, description=f"run_tty:commit:{tag}"):
            scope.release_concurrent()
            slot_released = True
            try:
                scope.commit_usage(
                    {"runtime_seconds": max(1, math.ceil(metadata["duration_ms"] / 1000))}
                )
            except CTFError as exc:
                metadata["budget_error"] = str(exc)
            atomic_write_text(
                metadata_path,
                json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
            )
            running_path.unlink(missing_ok=True)
            logindex.update(log_dir, metadata)
            state.event("command_executed", metadata)
    finally:
        if not slot_released:
            running_path.unlink(missing_ok=True)
            scope.release_concurrent()
    return metadata

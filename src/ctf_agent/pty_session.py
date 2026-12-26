"""Persistent interactive PTY session manager for deep CTF work.

Supports interactive tools such as ``gdb``/``pwndbg``, ``nc``, ``sage``, and
``python3 -i`` over a real Linux pseudo-terminal without blocking other
commands on ``challenge_lock``.

Lifecycle & locking (matches :mod:`ctf_agent.runner`):

- ``open_session`` Phase A (short lock): validate ``cwd_subdir`` and scope,
  check budget, reserve a concurrent slot, allocate ``LOG-*`` via ``logs/.seq``,
  and write ``logs/<seq>-<tag>.running``.
- Active session (lock-free): a daemon reader thread pumps PTY bytes via
  ``selectors`` into both the raw ``.transcript`` file (flushed per chunk) and
  an in-memory incremental cursor buffer.
- ``close`` Phase B (short lock, idempotent): reap the process group, close
  the PTY, release the concurrent slot, commit runtime usage, persist final
  ``LOG-*`` JSON metadata, remove ``.running``, update ``logindex``, and emit
  a ``pty_session_closed`` event.

Incremental outputs returned to agents strip ANSI escapes by default, redact
environment secrets, truncate with a head+tail preview, and scan for
``flag_hints`` (never auto-marks solved).
"""
from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import pty
import re
import selectors
import shlex
import signal
import struct
import subprocess
import termios
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import logindex
from .errors import CTFError
from .redaction import collect_secrets, redact_text
from .runner import TERM_GRACE_SECONDS, _duration_ms, _resolve_cwd, safe_tag
from .runtime_lock import challenge_lock
from .scope import ScopeStore, ensure_network_command_safe, validate_network_command
from .state import StateStore
from .util import allocate_log_id, atomic_write_text, detect_flag, sha256_file, utcnow

ANSI_RE = re.compile(r"\x1B(?:\][^\x07\x1B]*(?:\x07|\x1B\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
HEAD_PREVIEW_CHARS = 1200
TAIL_PREVIEW_CHARS = 2800
MAX_BUFFER_BYTES = 2 * 1024 * 1024
READ_CHUNK_BYTES = 8192


def strip_ansi_escapes(text: str) -> str:
    """Remove ANSI/VT100 terminal escape sequences (colors, cursor moves, OSC)."""
    return ANSI_RE.sub("", text)


def _preview_text(text: str, head: int = HEAD_PREVIEW_CHARS, tail: int = TAIL_PREVIEW_CHARS) -> str:
    limit = head + tail
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    return f"{text[:head]}\n... [omitted {omitted} chars; inspect transcript file] ...\n{text[-tail:]}"


def _set_winsize(fd: int, cols: int, rows: int) -> None:
    try:
        packed = struct.pack("HHHH", max(10, int(rows)), max(20, int(cols)), 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, packed)
    except OSError:
        pass


def _make_ctty_preexec(slave_fd: int):
    def _setup() -> None:
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    return _setup


def _terminate_pg(proc: subprocess.Popen[bytes], grace: float = TERM_GRACE_SECONDS) -> str:
    if proc.poll() is not None:
        return "EXITED"
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return "EXITED"
    try:
        proc.wait(timeout=grace)
        return "SIGTERM"
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        return "SIGKILL"


@dataclass
class _PTYSession:
    session_id: str
    challenge_dir: Path
    log_id: str
    tag: str
    classification: str
    command: list[str]
    redacted_command: list[str]
    cwd: str
    scope_result: dict[str, Any] | None
    secrets: list[str]
    started_at: str
    started_mono: float
    transcript_path: Path
    metadata_path: Path
    running_path: Path
    master_fd: int
    proc: subprocess.Popen[bytes]
    stop_event: threading.Event = field(default_factory=threading.Event)
    cond: threading.Condition = field(default_factory=threading.Condition)
    buffer: bytearray = field(default_factory=bytearray)
    read_offset: int = 0
    closed: bool = False
    reader_done: bool = False
    reader_thread: threading.Thread | None = None
    transcript_fp: Any = None
    close_result: dict[str, Any] | None = None


class PTYSessionManager:
    """Thread-safe manager for persistent interactive PTY sessions."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._sessions: dict[str, _PTYSession] = {}

    def _get(self, session_id: str) -> _PTYSession:
        with self._guard:
            session = self._sessions.get(session_id)
        if session is None:
            raise CTFError(f"Unknown PTY session: {session_id}")
        return session

    def _reader_loop(self, session: _PTYSession) -> None:
        selector = selectors.DefaultSelector()
        try:
            selector.register(session.master_fd, selectors.EVENT_READ)
            while not session.stop_event.is_set():
                try:
                    events = selector.select(timeout=0.05)
                except (OSError, ValueError):
                    break
                if not events:
                    if session.proc.poll() is not None:
                        # Drain any remaining bytes once after exit.
                        try:
                            chunk = os.read(session.master_fd, READ_CHUNK_BYTES)
                        except OSError:
                            break
                        if not chunk:
                            break
                        self._append_chunk(session, chunk)
                    continue
                for _key, _mask in events:
                    try:
                        chunk = os.read(session.master_fd, READ_CHUNK_BYTES)
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            continue
                        if exc.errno == errno.EIO:
                            return
                        return
                    if not chunk:
                        return
                    self._append_chunk(session, chunk)
        finally:
            try:
                selector.close()
            except Exception:
                pass
            with session.cond:
                session.reader_done = True
                session.cond.notify_all()

    @staticmethod
    def _append_chunk(session: _PTYSession, chunk: bytes) -> None:
        if session.transcript_fp is not None:
            try:
                session.transcript_fp.write(chunk)
                session.transcript_fp.flush()
            except OSError:
                pass
        with session.cond:
            session.buffer.extend(chunk)
            if session.read_offset > MAX_BUFFER_BYTES // 2 and len(session.buffer) > MAX_BUFFER_BYTES:
                del session.buffer[: session.read_offset]
                session.read_offset = 0
            session.cond.notify_all()

    @staticmethod
    def _format_output(session: _PTYSession, raw: bytes, strip_ansi: bool) -> tuple[str, list[dict[str, str]]]:
        text = raw.decode("utf-8", errors="replace")
        if strip_ansi:
            text = strip_ansi_escapes(text)
        text = redact_text(text, session.secrets)
        hints: list[dict[str, str]] = []
        found = detect_flag(text)
        if found:
            hints.append({"source": f"pty:{session.log_id}", "value": found})
        return _preview_text(text), hints

    def _wait_and_consume(
        self,
        session: _PTYSession,
        *,
        wait_for: str | None,
        wait_timeout: float,
        idle_ms: int,
        strip_ansi: bool,
    ) -> tuple[str, bool, list[dict[str, str]]]:
        pattern: re.Pattern[str] | None = None
        if wait_for:
            try:
                pattern = re.compile(wait_for)
            except re.error as exc:
                raise CTFError(f"Invalid wait_for regex: {exc}") from exc

        deadline = time.monotonic() + max(0.0, float(wait_timeout))
        idle_s = max(0.02, float(idle_ms) / 1000.0)
        matched = False
        last_len = -1
        last_change = time.monotonic()

        with session.cond:
            while True:
                raw_unread = bytes(session.buffer[session.read_offset :])
                cur_len = len(raw_unread)
                now = time.monotonic()
                if cur_len != last_len:
                    last_len = cur_len
                    last_change = now

                if pattern is not None and raw_unread:
                    candidate = raw_unread.decode("utf-8", errors="replace")
                    if strip_ansi:
                        candidate = strip_ansi_escapes(candidate)
                    if pattern.search(candidate):
                        matched = True
                        break

                if pattern is None and cur_len > 0 and (now - last_change) >= idle_s:
                    break

                if session.reader_done or (session.proc.poll() is not None and (now - last_change) >= 0.08):
                    break

                remaining = deadline - now
                if remaining <= 0:
                    break
                wait_slice = min(remaining, 0.05)
                session.cond.wait(timeout=wait_slice)

            consumed = bytes(session.buffer[session.read_offset :])
            session.read_offset = len(session.buffer)

        output, hints = self._format_output(session, consumed, strip_ansi)
        return output, matched, hints

    def open_session(
        self,
        challenge_dir: Path,
        command: list[str],
        tag: str,
        *,
        classification: str = "interactive",
        network: bool = False,
        target: str | None = None,
        port: int | None = None,
        cwd_subdir: str | None = None,
        env_vars: dict[str, str] | None = None,
        wait_for: str | None = None,
        wait_timeout: float = 1.5,
        idle_ms: int = 150,
        strip_ansi: bool = True,
        cols: int = 120,
        rows: int = 40,
    ) -> dict[str, Any]:
        if not command:
            raise CTFError("PTY session requires a non-empty command.")
        challenge_dir = challenge_dir.resolve()
        cwd = _resolve_cwd(challenge_dir, cwd_subdir)
        state = StateStore(challenge_dir)
        scope = ScopeStore(challenge_dir)
        log_dir = challenge_dir / "logs"

        # --- Phase A: short lock ---
        with challenge_lock(challenge_dir, description=f"pty:open:{tag}"):
            state.load()
            ensure_network_command_safe(command, network, target)
            scope_result = None
            if network and target:
                scope_result = scope.check(target, port)
                validate_network_command(command, target, port, scope.check)
                state_data = state.load()
                state_data.setdefault("scope", {})["checked_at"] = scope_result["checked_at"]
                state.save(state_data)
            try:
                scope.check_usage()
            except CTFError as exc:
                raise CTFError(f"Execution budget exhausted; refusing to open PTY: {exc}") from exc

            env = os.environ.copy()
            env.setdefault("TERM", "xterm-256color")
            if env_vars:
                env.update(env_vars)
            secrets = collect_secrets(env)
            redacted_command = [redact_text(str(item), secrets) for item in command]
            cleaned_tag = safe_tag(tag)
            log_dir.mkdir(parents=True, exist_ok=True)
            scope.reserve_concurrent()
            try:
                log_id = allocate_log_id(log_dir)
                sequence = log_id.split("-")[1]
                base = f"{sequence}-{cleaned_tag}"
                transcript_path = log_dir / f"{base}.transcript"
                metadata_path = log_dir / f"{base}.json"
                running_path = log_dir / f"{base}.running"
                started_at = utcnow()
                atomic_write_text(
                    running_path,
                    json.dumps(
                        {
                            "id": log_id,
                            "tag": cleaned_tag,
                            "status": "running",
                            "interactive": True,
                            "pid": os.getpid(),
                            "started_at": started_at,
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

        # --- Lock-free spawn ---
        master_fd = -1
        slave_fd = -1
        transcript_fp: Any = None
        proc: subprocess.Popen[bytes] | None = None
        try:
            transcript_fp = transcript_path.open("ab")
            master_fd, slave_fd = pty.openpty()
            _set_winsize(slave_fd, cols, rows)
            os.set_blocking(master_fd, False)
            proc = subprocess.Popen(
                command,
                cwd=cwd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                start_new_session=True,
                close_fds=True,
                preexec_fn=_make_ctty_preexec(slave_fd),
            )
            os.close(slave_fd)
            slave_fd = -1
        except BaseException:
            if slave_fd >= 0:
                os.close(slave_fd)
            if master_fd >= 0:
                os.close(master_fd)
            if transcript_fp is not None:
                transcript_fp.close()
            running_path.unlink(missing_ok=True)
            scope.release_concurrent()
            raise

        session_id = f"pty-{uuid.uuid4().hex[:8]}"
        session = _PTYSession(
            session_id=session_id,
            challenge_dir=challenge_dir,
            log_id=log_id,
            tag=cleaned_tag,
            classification=classification,
            command=list(command),
            redacted_command=redacted_command,
            cwd=cwd,
            scope_result=scope_result,
            secrets=secrets,
            started_at=started_at,
            started_mono=time.monotonic(),
            transcript_path=transcript_path,
            metadata_path=metadata_path,
            running_path=running_path,
            master_fd=master_fd,
            proc=proc,
            transcript_fp=transcript_fp,
        )
        reader = threading.Thread(target=self._reader_loop, args=(session,), daemon=True, name=f"pty-reader-{session_id}")
        session.reader_thread = reader
        with self._guard:
            self._sessions[session_id] = session
        reader.start()

        output, matched, flag_hints = self._wait_and_consume(
            session,
            wait_for=wait_for,
            wait_timeout=wait_timeout,
            idle_ms=idle_ms,
            strip_ansi=strip_ansi,
        )
        exit_code = session.proc.poll()
        return {
            "session_id": session_id,
            "log_id": log_id,
            "pid": session.proc.pid,
            "alive": exit_code is None,
            "exit_code": exit_code,
            "matched": matched,
            "output": output,
            "flag_hints": flag_hints,
            "transcript_file": str(transcript_path.relative_to(challenge_dir)),
        }

    def send(
        self,
        session_id: str,
        data: str,
        *,
        newline: bool = True,
        wait_for: str | None = None,
        wait_timeout: float = 3.0,
        idle_ms: int = 150,
        strip_ansi: bool = True,
    ) -> dict[str, Any]:
        session = self._get(session_id)
        if session.closed:
            raise CTFError(f"PTY session is already closed: {session_id}")
        if session.proc.poll() is not None:
            raise CTFError(f"PTY session process has exited (rc={session.proc.returncode}): {session_id}")
        payload = str(data)
        if newline and not payload.endswith("\n"):
            payload += "\n"
        try:
            os.write(session.master_fd, payload.encode("utf-8"))
        except OSError as exc:
            raise CTFError(f"Failed to write to PTY session {session_id}: {exc}") from exc
        output, matched, flag_hints = self._wait_and_consume(
            session,
            wait_for=wait_for,
            wait_timeout=wait_timeout,
            idle_ms=idle_ms,
            strip_ansi=strip_ansi,
        )
        exit_code = session.proc.poll()
        return {
            "session_id": session_id,
            "log_id": session.log_id,
            "alive": exit_code is None,
            "exit_code": exit_code,
            "matched": matched,
            "output": output,
            "flag_hints": flag_hints,
        }

    def read(
        self,
        session_id: str,
        *,
        wait_for: str | None = None,
        wait_timeout: float = 1.0,
        idle_ms: int = 150,
        strip_ansi: bool = True,
    ) -> dict[str, Any]:
        session = self._get(session_id)
        if session.closed:
            raise CTFError(f"PTY session is already closed: {session_id}")
        output, matched, flag_hints = self._wait_and_consume(
            session,
            wait_for=wait_for,
            wait_timeout=wait_timeout,
            idle_ms=idle_ms,
            strip_ansi=strip_ansi,
        )
        exit_code = session.proc.poll()
        return {
            "session_id": session_id,
            "log_id": session.log_id,
            "alive": exit_code is None,
            "exit_code": exit_code,
            "matched": matched,
            "output": output,
            "flag_hints": flag_hints,
        }

    def interrupt(
        self,
        session_id: str,
        *,
        sig: str = "INT",
        wait_timeout: float = 1.0,
        strip_ansi: bool = True,
    ) -> dict[str, Any]:
        session = self._get(session_id)
        if session.closed:
            raise CTFError(f"PTY session is already closed: {session_id}")
        sig_name = str(sig).strip().upper()
        if sig_name.startswith("SIG"):
            sig_name = sig_name[3:]
        if sig_name not in {"INT", "TERM", "KILL"}:
            raise CTFError(f"Unsupported PTY signal: {sig!r}. Choose INT, TERM, or KILL.")
        if session.proc.poll() is None:
            if sig_name == "INT":
                try:
                    os.write(session.master_fd, b"\x03")
                except OSError:
                    pass
                try:
                    os.killpg(session.proc.pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
            elif sig_name == "TERM":
                try:
                    os.killpg(session.proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            else:
                try:
                    os.killpg(session.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        output, matched, flag_hints = self._wait_and_consume(
            session,
            wait_for=None,
            wait_timeout=wait_timeout,
            idle_ms=150,
            strip_ansi=strip_ansi,
        )
        exit_code = session.proc.poll()
        return {
            "session_id": session_id,
            "log_id": session.log_id,
            "signal": sig_name,
            "alive": exit_code is None,
            "exit_code": exit_code,
            "matched": matched,
            "output": output,
            "flag_hints": flag_hints,
        }

    def close(self, session_id: str) -> dict[str, Any]:
        session = self._get(session_id)
        with self._guard:
            if session.closed and session.close_result is not None:
                return dict(session.close_result)
            session.closed = True

        terminated = _terminate_pg(session.proc)
        exit_code = session.proc.returncode if session.proc.returncode is not None else -1
        session.stop_event.set()
        if session.reader_thread is not None and session.reader_thread.is_alive():
            session.reader_thread.join(timeout=2.0)
        try:
            os.close(session.master_fd)
        except OSError:
            pass
        if session.transcript_fp is not None:
            try:
                session.transcript_fp.flush()
                session.transcript_fp.close()
            except OSError:
                pass
            session.transcript_fp = None

        ended_at = utcnow()
        duration_ms = _duration_ms(session.started_at, ended_at)
        transcript_size = session.transcript_path.stat().st_size if session.transcript_path.is_file() else 0
        transcript_rel = (
            str(session.transcript_path.relative_to(session.challenge_dir))
            if session.transcript_path.is_file()
            else None
        )
        transcript_sha = sha256_file(session.transcript_path) if session.transcript_path.is_file() else None
        metadata: dict[str, Any] = {
            "id": session.log_id,
            "tag": session.tag,
            "class": session.classification,
            "status": "completed",
            "command": session.redacted_command,
            "command_display": shlex.join(session.redacted_command),
            "interactive": True,
            "cwd": session.cwd,
            "started_at": session.started_at,
            "ended_at": ended_at,
            "duration_ms": duration_ms,
            "exit_code": exit_code,
            "timed_out": False,
            "terminated": terminated if terminated != "EXITED" else None,
            "error": None,
            "transcript_file": transcript_rel,
            "transcript_size": transcript_size,
            "transcript_sha256": transcript_sha,
            "scope_check": session.scope_result,
            "budget_error": None,
        }

        state = StateStore(session.challenge_dir)
        scope = ScopeStore(session.challenge_dir)
        log_dir = session.challenge_dir / "logs"

        # --- Phase B: short lock ---
        with challenge_lock(session.challenge_dir, description=f"pty:close:{session.tag}"):
            scope.release_concurrent()
            try:
                scope.commit_usage({"runtime_seconds": max(1, math.ceil(duration_ms / 1000))})
            except CTFError as exc:
                metadata["budget_error"] = str(exc)
            atomic_write_text(
                session.metadata_path,
                json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
            )
            session.running_path.unlink(missing_ok=True)
            logindex.update(log_dir, metadata)
            state.event(
                "pty_session_closed",
                {
                    "session_id": session.session_id,
                    "log_id": session.log_id,
                    "tag": session.tag,
                    "exit_code": exit_code,
                    "duration_ms": duration_ms,
                    "transcript_file": transcript_rel,
                    "transcript_size": transcript_size,
                },
            )

        summary = {
            "session_id": session.session_id,
            "log_id": session.log_id,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "terminated": metadata["terminated"],
            "transcript_file": transcript_rel,
            "transcript_size": transcript_size,
            "metadata_file": str(session.metadata_path.relative_to(session.challenge_dir)),
        }
        session.close_result = summary
        return dict(summary)

    def list_sessions(self, challenge_dir: Path | None = None) -> list[dict[str, Any]]:
        target_dir = challenge_dir.resolve() if challenge_dir is not None else None
        with self._guard:
            items = list(self._sessions.values())
        result: list[dict[str, Any]] = []
        for session in items:
            if session.closed:
                continue
            if target_dir is not None and session.challenge_dir != target_dir:
                continue
            exit_code = session.proc.poll()
            result.append(
                {
                    "session_id": session.session_id,
                    "log_id": session.log_id,
                    "tag": session.tag,
                    "pid": session.proc.pid,
                    "alive": exit_code is None,
                    "exit_code": exit_code,
                    "challenge_dir": str(session.challenge_dir),
                    "transcript_file": str(session.transcript_path.relative_to(session.challenge_dir)),
                }
            )
        return result

    def close_all(self) -> None:
        with self._guard:
            ids = [sid for sid, sess in self._sessions.items() if not sess.closed]
        for sid in ids:
            try:
                self.close(sid)
            except Exception:
                pass

    def run_script(
        self,
        challenge_dir: Path,
        command: list[str],
        tag: str,
        steps: list[dict[str, Any]],
        *,
        classification: str = "interactive",
        network: bool = False,
        target: str | None = None,
        port: int | None = None,
        cwd_subdir: str | None = None,
        wait_for: str | None = None,
        wait_timeout: float = 5.0,
        strip_ansi: bool = True,
    ) -> dict[str, Any]:
        """Run a deterministic open -> steps -> close PTY interaction."""
        opened = self.open_session(
            challenge_dir,
            command,
            tag,
            classification=classification,
            network=network,
            target=target,
            port=port,
            cwd_subdir=cwd_subdir,
            wait_for=wait_for,
            wait_timeout=wait_timeout,
            strip_ansi=strip_ansi,
        )
        sid = opened["session_id"]
        step_results: list[dict[str, Any]] = []
        try:
            for index, step in enumerate(steps):
                if not isinstance(step, dict):
                    raise CTFError(f"PTY step #{index} must be a JSON object.")
                action = str(step.get("action") or step.get("kind") or "send").strip().lower()
                if action == "send":
                    res = self.send(
                        sid,
                        str(step.get("data", "")),
                        newline=bool(step.get("newline", True)),
                        wait_for=step.get("wait_for"),
                        wait_timeout=float(step.get("wait_timeout", wait_timeout)),
                        idle_ms=int(step.get("idle_ms", 150)),
                        strip_ansi=strip_ansi,
                    )
                elif action == "read":
                    res = self.read(
                        sid,
                        wait_for=step.get("wait_for"),
                        wait_timeout=float(step.get("wait_timeout", wait_timeout)),
                        idle_ms=int(step.get("idle_ms", 150)),
                        strip_ansi=strip_ansi,
                    )
                elif action == "interrupt":
                    res = self.interrupt(
                        sid,
                        sig=str(step.get("sig", "INT")),
                        wait_timeout=float(step.get("wait_timeout", wait_timeout)),
                        strip_ansi=strip_ansi,
                    )
                else:
                    raise CTFError(f"Unsupported PTY step action #{index}: {action!r}")
                step_results.append(res)
        finally:
            closed = self.close(sid)
        return {"open": opened, "steps": step_results, "close": closed}

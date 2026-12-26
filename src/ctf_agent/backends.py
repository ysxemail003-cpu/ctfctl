"""Model backend abstraction for the solver loop (docs/CAPABILITY_PLAN.md Phase B1).

A backend is a thin wrapper around a model CLI that turns a prompt into plain
text. The solver asks for a strict JSON action object inside that text, so
backends only need to return the model's final message.

Supported CLIs (detected on PATH):

- ``codex``: ``codex exec -o <file> <prompt>`` (the ``-o`` file receives the
  final message; avoids depending on JSONL event schemas).
- ``claude``: ``claude -p <prompt>`` (print mode).
- ``gemini``: ``gemini -p <prompt>`` (best effort; same print convention).

Availability is detected per call so a missing CLI is reported clearly instead
of failing mid-solve. Live model calls are the operator's explicit choice; the
solver loop itself is tested with a scripted/fake backend.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .errors import CTFError


class Backend(Protocol):
    name: str

    def available(self) -> bool:
        ...

    def complete(self, prompt: str, timeout: float) -> str:
        ...


class ToolCallingBackend(Protocol):
    """Forward-looking interface for native tool-calling / persistent LLM APIs."""

    name: str

    def available(self) -> bool:
        ...

    def complete_turn(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        timeout: float = 300.0,
    ) -> dict[str, Any]:
        ...

    def reset_session(self) -> None:
        ...


def _kill_process_group(proc: subprocess.Popen[str]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def _run_cancellable(
    argv: list[str],
    *,
    timeout: float,
    cwd: str | None,
    cancel_event: Any,
) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        start_new_session=True,
    )
    done = threading.Event()
    cancelled = {"value": False}

    def _watch() -> None:
        while not done.is_set():
            if cancel_event.is_set():
                cancelled["value"] = True
                _kill_process_group(proc)
                return
            done.wait(0.1)

    watcher = threading.Thread(target=_watch, daemon=True)
    watcher.start()
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, stdout or "", stderr or "", cancelled["value"]
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc)
        raise CTFError(f"{argv[0]} timed out after {timeout:.0f}s") from exc
    finally:
        done.set()
        watcher.join(timeout=1.0)


@dataclass
class CliBackend:
    """Runs a model CLI subprocess and returns its final text output."""

    name: str
    binary: str
    cwd: Path | None = None

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def _build_argv(self, prompt: str, out_file: Path | None = None) -> list[str]:
        if self.name == "codex":
            argv = ["codex", "exec"]
            if out_file is not None:
                argv += ["-o", str(out_file)]
            argv.append(prompt)
            return argv
        if self.name == "claude":
            return ["claude", "-p", prompt]
        if self.name == "gemini":
            return ["gemini", "-p", prompt]
        raise CTFError(f"Unsupported backend: {self.name}")

    def complete(self, prompt: str, timeout: float = 300.0, cancel_event: Any | None = None) -> str:
        if not self.available():
            raise CTFError(
                f"Backend {self.name!r} requires the {self.binary!r} CLI, which is not on PATH."
            )
        cwd_str = str(self.cwd) if self.cwd else None
        if self.name == "codex":
            with tempfile.TemporaryDirectory(prefix="ctf-agent-codex-") as tmp:
                out_file = Path(tmp) / "last-message.txt"
                argv = self._build_argv(prompt, out_file)
                if cancel_event is not None:
                    rc, stdout, stderr, was_cancelled = _run_cancellable(
                        argv, timeout=timeout, cwd=cwd_str, cancel_event=cancel_event
                    )
                    if was_cancelled:
                        raise CTFError("Backend call cancelled")
                else:
                    proc = subprocess.run(
                        argv,
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        cwd=cwd_str,
                    )
                    rc, stdout, stderr = proc.returncode, proc.stdout or "", proc.stderr or ""
                if rc != 0:
                    raise CTFError(f"codex exec failed (rc={rc}): {stderr[-600:]}")
                if out_file.is_file():
                    return out_file.read_text(encoding="utf-8", errors="replace").strip()
                return stdout.strip()
        argv = self._build_argv(prompt)
        if cancel_event is not None:
            rc, stdout, stderr, was_cancelled = _run_cancellable(
                argv, timeout=timeout, cwd=cwd_str, cancel_event=cancel_event
            )
            if was_cancelled:
                raise CTFError("Backend call cancelled")
        else:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd_str,
            )
            rc, stdout, stderr = proc.returncode, proc.stdout or "", proc.stderr or ""
        if rc != 0:
            raise CTFError(f"{self.binary} failed (rc={rc}): {stderr[-600:]}")
        return stdout.strip()


def available_backends() -> list[str]:
    """Names of backends whose CLI is currently installed, in preference order."""
    order = [("codex", "codex"), ("claude", "claude"), ("gemini", "gemini")]
    return [name for name, binary in order if shutil.which(binary)]


def get_backend(name: str | None = None, cwd: Path | None = None) -> Backend:
    """Resolve a backend by name, or auto-pick the first installed one."""
    candidates = {
        "codex": CliBackend("codex", "codex", cwd=cwd),
        "claude": CliBackend("claude", "claude", cwd=cwd),
        "gemini": CliBackend("gemini", "gemini", cwd=cwd),
    }
    if name in (None, "auto", ""):
        for candidate in ("codex", "claude", "gemini"):
            if candidates[candidate].available():
                return candidates[candidate]
        raise CTFError("No model backend available: install codex, claude, or gemini on PATH.")
    if name not in candidates:
        raise CTFError(f"Unknown backend: {name}. Choose from codex, claude, gemini, or auto.")
    backend = candidates[name]
    if not backend.available():
        raise CTFError(f"Backend {name!r} is not available: {name!r} CLI is missing from PATH.")
    return backend

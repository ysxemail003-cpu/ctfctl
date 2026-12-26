"""Optional execution sandbox wrappers (bubblewrap / docker).

Default mode is ``none`` so existing host workflows are untouched. When a user
explicitly asks for ``bwrap``, ``docker``, or ``auto``, missing sandbox tools
fail loudly with a clear error rather than silently downgrading to host
execution.

Isolation invariants (``bwrap`` and ``docker``):

- Entire challenge directory is mounted **read-only** so ``.scope.yaml``,
  ``state.yaml``, ``logs/``, ``flags/``, and ``original/`` cannot be tampered
  with by an untrusted binary or exploit script.
- Only ``<challenge_dir>/work`` is mounted **read-write**.
- Network is disabled (``--unshare-net`` / ``--network none``) unless the
  caller already passed scope validation with ``network=True``.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from .errors import CTFError

SANDBOX_MODES = ("none", "auto", "bwrap", "docker")
DEFAULT_DOCKER_IMAGE = "debian:bookworm-slim"


def sandbox_status() -> dict[str, Any]:
    """Report available sandbox backends on the current host."""
    bwrap_path = shutil.which("bwrap")
    docker_path = shutil.which("docker")
    preferred: str | None = "bwrap" if bwrap_path else ("docker" if docker_path else None)
    return {
        "available": bool(preferred),
        "preferred": preferred,
        "bwrap": bwrap_path,
        "docker": docker_path,
    }


def resolve_sandbox_mode(requested: str | None) -> str:
    """Resolve and validate a requested sandbox mode without silent fallback."""
    mode = str(requested or "none").strip().lower()
    if mode not in SANDBOX_MODES:
        raise CTFError(
            f"Unsupported sandbox mode: {requested!r}. Choose from: {', '.join(SANDBOX_MODES)}."
        )
    if mode == "none":
        return "none"
    status = sandbox_status()
    if mode == "auto":
        if status["preferred"] is None:
            raise CTFError(
                "No sandbox backend available (install bubblewrap `bwrap` or `docker`, "
                "or explicitly pass --sandbox none)."
            )
        return str(status["preferred"])
    if not status.get(mode):
        raise CTFError(
            f"Sandbox backend {mode!r} is not installed or not in PATH "
            "(refusing to silently fall back to host execution)."
        )
    return mode


def _venv_root_for_command(command: list[str]) -> Path | None:
    if not command:
        return None
    candidate = shutil.which(command[0]) or command[0]
    try:
        path = Path(candidate).expanduser()
        if not path.is_absolute():
            return None
        resolved_parent = path.parent
    except OSError:
        return None
    if resolved_parent.name == "bin" and (resolved_parent.parent / "pyvenv.cfg").is_file():
        return resolved_parent.parent
    return None


def wrap_command(
    command: list[str],
    *,
    mode: str,
    challenge_dir: Path,
    cwd: str,
    network: bool = False,
    docker_image: str | None = None,
) -> tuple[list[str], str]:
    """Wrap *command* according to the resolved sandbox *mode*.

    Returns ``(wrapped_argv, resolved_mode)``.
    """
    resolved = resolve_sandbox_mode(mode)
    if resolved == "none":
        return list(command), "none"

    challenge_dir = challenge_dir.resolve()
    work_dir = challenge_dir / "work"
    original_dir = challenge_dir / "original"
    work_dir.mkdir(parents=True, exist_ok=True)

    if resolved == "bwrap":
        bwrap_bin = shutil.which("bwrap") or "bwrap"
        argv = [
            bwrap_bin,
            "--ro-bind", "/usr", "/usr",
            "--ro-bind-try", "/bin", "/bin",
            "--ro-bind-try", "/sbin", "/sbin",
            "--ro-bind-try", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--ro-bind-try", "/etc", "/etc",
        ]
        venv_root = _venv_root_for_command(command)
        if venv_root is not None:
            argv += ["--ro-bind-try", str(venv_root), str(venv_root)]
        argv += [
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--ro-bind", str(challenge_dir), str(challenge_dir),
            "--bind", str(work_dir), str(work_dir),
            "--ro-bind-try", str(original_dir), str(original_dir),
            "--chdir", str(cwd),
            "--die-with-parent",
            "--new-session",
        ]
        if not network:
            argv.append("--unshare-net")
        argv += ["--", *command]
        return argv, "bwrap"

    docker_bin = shutil.which("docker") or "docker"
    image = docker_image or os.environ.get("CTF_SANDBOX_DOCKER_IMAGE") or DEFAULT_DOCKER_IMAGE
    argv = [
        docker_bin,
        "run",
        "--rm",
        "--init",
        "--memory", "512m",
        "--cpus", "1",
        "--pids-limit", "128",
        "--security-opt", "no-new-privileges",
        "-v", f"{challenge_dir}:{challenge_dir}:ro",
        "-v", f"{work_dir}:{work_dir}:rw",
        "-w", str(cwd),
    ]
    if not network:
        argv += ["--network", "none"]
    argv += [image, *command]
    return argv, "docker"

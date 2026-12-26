"""Unit and real-bwrap integration tests for optional execution sandboxing."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from ctf_agent import sandbox as sandbox_module
from ctf_agent.challenge import init_challenge
from ctf_agent.cli import main as cli_main
from ctf_agent.errors import CTFError
from ctf_agent.runner import command_hash, run_command


def _challenge(tmp_path: Path, name: str = "sandbox-test") -> Path:
    return init_challenge(tmp_path, "demo", name, "pwn", "AI_NATIVE", confirm_authorization=True)


def test_resolve_sandbox_mode_and_refuses_silent_fallback(monkeypatch):
    assert sandbox_module.resolve_sandbox_mode(None) == "none"
    assert sandbox_module.resolve_sandbox_mode("none") == "none"
    with pytest.raises(CTFError):
        sandbox_module.resolve_sandbox_mode("invalid")

    monkeypatch.setattr(sandbox_module.shutil, "which", lambda name: None)
    assert sandbox_module.sandbox_status()["available"] is False
    with pytest.raises(CTFError, match="No sandbox backend available"):
        sandbox_module.resolve_sandbox_mode("auto")
    with pytest.raises(CTFError, match="refusing to silently fall back"):
        sandbox_module.resolve_sandbox_mode("bwrap")
    with pytest.raises(CTFError, match="refusing to silently fall back"):
        sandbox_module.resolve_sandbox_mode("docker")


def test_wrap_command_bwrap_and_docker(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path)
    monkeypatch.setattr(
        sandbox_module.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"bwrap", "docker"} else None,
    )
    plain, mode = sandbox_module.wrap_command(
        ["echo", "hi"], mode="none", challenge_dir=challenge, cwd=str(challenge)
    )
    assert plain == ["echo", "hi"] and mode == "none"

    bwrap_cmd, b_mode = sandbox_module.wrap_command(
        ["printf", "ok"], mode="bwrap", challenge_dir=challenge, cwd=str(challenge), network=False
    )
    assert b_mode == "bwrap"
    assert "--unshare-net" in bwrap_cmd
    assert "--ro-bind" in bwrap_cmd
    assert "--bind" in bwrap_cmd

    bwrap_net, _ = sandbox_module.wrap_command(
        ["printf", "ok"], mode="bwrap", challenge_dir=challenge, cwd=str(challenge), network=True
    )
    assert "--unshare-net" not in bwrap_net

    docker_cmd, d_mode = sandbox_module.wrap_command(
        ["printf", "ok"], mode="docker", challenge_dir=challenge, cwd=str(challenge), network=False
    )
    assert d_mode == "docker"
    assert docker_cmd[0].endswith("docker")
    assert "--network" in docker_cmd and "none" in docker_cmd
    assert "--security-opt" in docker_cmd

    h_none = command_hash(["printf", "x"], str(challenge), sandbox="none")
    h_bwrap = command_hash(["printf", "x"], str(challenge), sandbox="bwrap")
    assert h_none != h_bwrap


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="bwrap not installed")
def test_bwrap_isolates_original_and_scope_while_allowing_work(tmp_path: Path):
    challenge = _challenge(tmp_path, name="bwrap-real")
    orig = challenge / "original" / "in.txt"
    orig.write_text("immutable-data\n", encoding="utf-8")

    # Read original/ and write work/ succeeds inside bwrap.
    ok = run_command(
        challenge,
        ["sh", "-c", "cat original/in.txt > work/out.txt && echo done"],
        tag="bwrap-rw",
        sandbox="bwrap",
        quiet=True,
    )
    assert ok["exit_code"] == 0
    assert ok["sandbox"] == "bwrap"
    assert (challenge / "work" / "out.txt").read_text(encoding="utf-8") == "immutable-data\n"

    # Attempting to overwrite original/ or .scope.yaml must fail inside bwrap.
    deny_orig = run_command(
        challenge,
        ["sh", "-c", "echo pwned > original/in.txt"],
        tag="bwrap-deny-orig",
        sandbox="bwrap",
        quiet=True,
    )
    assert deny_orig["exit_code"] != 0
    assert orig.read_text(encoding="utf-8") == "immutable-data\n"

    deny_scope = run_command(
        challenge,
        ["sh", "-c", "echo hacked > .scope.yaml"],
        tag="bwrap-deny-scope",
        sandbox="bwrap",
        quiet=True,
    )
    assert deny_scope["exit_code"] != 0

    # Cache must NOT collide between sandbox=none and sandbox=bwrap.
    host_res = run_command(challenge, ["printf", "same\n"], tag="same-host", sandbox="none", quiet=True)
    sb_res = run_command(challenge, ["printf", "same\n"], tag="same-sb", sandbox="bwrap", quiet=True)
    assert sb_res.get("cache_hit") is not True
    assert sb_res["id"] != host_res["id"]

    # CLI end-to-end with --sandbox bwrap
    rc = cli_main(["-C", str(challenge), "run", "--tag", "cli-sb", "--sandbox", "bwrap", "--quiet", "--", "printf", "cli-ok"])
    assert rc == 0
    meta_files = sorted((challenge / "logs").glob("*-cli-sb.json"))
    assert meta_files
    assert json.loads(meta_files[-1].read_text(encoding="utf-8"))["sandbox"] == "bwrap"

"""Unit and integration tests for persistent interactive PTY sessions."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from ctf_agent.challenge import init_challenge
from ctf_agent.cli import main as cli_main
from ctf_agent.errors import CTFError, ScopeError
from ctf_agent.pty_session import PTYSessionManager, strip_ansi_escapes
from ctf_agent.scope import ScopeStore
from ctf_agent.state import StateStore


def _challenge(tmp_path: Path, name: str = "pty-test", **kwargs) -> Path:
    return init_challenge(tmp_path, "demo", name, "pwn", "AI_NATIVE", confirm_authorization=True, **kwargs)


def test_strip_ansi_escapes():
    raw = "\x1b[31;1mred\x1b[0m \x1b]0;title\x07plain"
    assert strip_ansi_escapes(raw) == "red plain"


def test_pty_python_repl_lifecycle_interrupt_and_audit(tmp_path: Path):
    challenge = _challenge(tmp_path)
    manager = PTYSessionManager()
    try:
        opened = manager.open_session(
            challenge,
            [sys.executable, "-q", "-i"],
            tag="py-repl",
            wait_for=r">>>",
            wait_timeout=5.0,
        )
        sid = opened["session_id"]
        assert opened["alive"] is True
        assert opened["matched"] is True
        assert ScopeStore(challenge).usage()["concurrent_commands"] == 1

        # Cross-turn state persistence inside the same PTY.
        s1 = manager.send(sid, "x = 20 + 22", wait_for=r">>>", wait_timeout=5.0)
        assert s1["alive"] is True
        s2 = manager.send(sid, "print('ANS=' + str(x), 'flag{pty_live}')", wait_for=r">>>", wait_timeout=5.0)
        assert "ANS=42" in s2["output"]
        assert any(h["value"] == "flag{pty_live}" for h in s2["flag_hints"])
        # Flag hint must never mutate canonical flag state.
        assert StateStore(challenge).load()["flag"]["status"] == "NONE"

        # Active session listing.
        active = manager.list_sessions(challenge)
        assert len(active) == 1
        assert active[0]["session_id"] == sid

        # Interrupt a blocking sleep with Ctrl-C / SIGINT and recover prompt.
        manager.send(sid, "import time; time.sleep(30)", wait_timeout=0.3)
        interrupted = manager.interrupt(sid, sig="INT", wait_timeout=3.0)
        assert interrupted["signal"] == "INT"
        assert interrupted["alive"] is True
        recovered = manager.send(sid, "print('RECOVERED=1')", wait_for=r">>>", wait_timeout=5.0)
        assert "RECOVERED=1" in recovered["output"]

        # Idempotent close commits metadata, transcript, index, and releases slot.
        closed = manager.close(sid)
        closed_again = manager.close(sid)
        assert closed == closed_again
        assert closed["log_id"] == opened["log_id"]
        assert (challenge / closed["transcript_file"]).is_file()
        assert (challenge / closed["metadata_file"]).is_file()
        assert closed["transcript_size"] > 0
        assert ScopeStore(challenge).usage()["concurrent_commands"] == 0
        assert list((challenge / "logs").glob("*.running")) == []
        assert manager.list_sessions(challenge) == []
    finally:
        manager.close_all()


def test_pty_scope_cwd_and_close_all_guards(tmp_path: Path):
    challenge = _challenge(tmp_path, name="pty-guards", target="127.0.0.1", ports=[1337])
    manager = PTYSessionManager()
    try:
        # Network tool without network=True must be rejected.
        with pytest.raises(ScopeError):
            manager.open_session(challenge, ["nc", "127.0.0.1", "1337"], tag="nc-bad")

        # Out-of-scope target must be rejected.
        with pytest.raises(ScopeError):
            manager.open_session(
                challenge,
                ["nc", "evil.example", "1337"],
                tag="nc-evil",
                network=True,
                target="evil.example",
                port=1337,
            )

        # Escaping cwd_subdir must be rejected.
        with pytest.raises(CTFError):
            manager.open_session(challenge, [sys.executable, "-c", "pass"], tag="esc", cwd_subdir="../")

        # close_all cleans up open sessions cleanly.
        opened = manager.open_session(challenge, [sys.executable, "-q", "-i"], tag="cleanup", wait_for=r">>>", wait_timeout=5.0)
        assert len(manager.list_sessions(challenge)) == 1
        manager.close_all()
        assert manager.list_sessions(challenge) == []
        assert ScopeStore(challenge).usage()["concurrent_commands"] == 0
        assert opened["log_id"].startswith("LOG-")
    finally:
        manager.close_all()


def test_pty_cli_script_command(tmp_path: Path, capsys):
    challenge = _challenge(tmp_path, name="pty-cli")
    steps = [
        {"action": "send", "data": "print('CLI_OK=' + str(6*7))", "wait_for": ">>>"},
        {"action": "read", "wait_timeout": 0.2},
    ]
    rc = cli_main(
        [
            "-C",
            str(challenge),
            "pty",
            "script",
            "--tag",
            "cli-repl",
            "--wait-for",
            ">>>",
            "--step",
            json.dumps(steps),
            "--",
            sys.executable,
            "-q",
            "-i",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert "CLI_OK=42" in out["steps"][0]["output"]
    assert out["close"]["transcript_size"] > 0
    assert ScopeStore(challenge).usage()["concurrent_commands"] == 0


def test_pty_error_guards_term_signal_and_truncation(tmp_path: Path):
    challenge = _challenge(tmp_path, name="pty-extra")
    manager = PTYSessionManager()
    try:
        with pytest.raises(CTFError):
            manager.open_session(challenge, [], tag="empty")
        with pytest.raises(CTFError):
            manager.send("pty-missing", "x")
        with pytest.raises(CTFError):
            manager.open_session(challenge, [sys.executable, "-q", "-i"], tag="bad-re", wait_for="[bad")

        opened = manager.open_session(
            challenge,
            [sys.executable, "-q", "-i"],
            tag="trunc-term",
            wait_for=r">>>",
            wait_timeout=5.0,
            strip_ansi=False,
        )
        sid = opened["session_id"]
        big = manager.send(sid, "print('A'*5000)", wait_for=r">>>", wait_timeout=5.0)
        assert "omitted" in big["output"]

        with pytest.raises(CTFError):
            manager.interrupt(sid, sig="INVALID")

        termed = manager.interrupt(sid, sig="TERM", wait_timeout=2.0)
        assert termed["signal"] == "TERM"
        manager.close(sid)

        with pytest.raises(CTFError):
            manager.send(sid, "after-close")
        with pytest.raises(CTFError):
            manager.read(sid)
        with pytest.raises(CTFError):
            manager.interrupt(sid)

        with pytest.raises(CTFError):
            manager.run_script(challenge, [sys.executable, "-q", "-i"], "bad-step", [{"action": "bogus"}])
        script_res = manager.run_script(
            challenge,
            [sys.executable, "-q", "-i"],
            "int-step",
            [{"action": "interrupt", "sig": "INT", "wait_timeout": 0.3}],
            wait_for=">>>",
        )
        assert script_res["steps"][0]["signal"] == "INT"
    finally:
        manager.close_all()

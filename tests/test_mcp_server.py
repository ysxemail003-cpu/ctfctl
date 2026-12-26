"""Tests for the zero-dependency stdio JSON-RPC 2.0 MCP server."""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from ctf_agent.adapters import browser as browser_adapter
from ctf_agent.challenge import init_challenge
from ctf_agent.cli import main as cli_main
from ctf_agent.mcp_server import TOOL_SPECS, MCPServer
from ctf_agent.state import StateStore


def _make_challenge(tmp_path: Path, name: str = "mcp-test") -> Path:
    return init_challenge(
        tmp_path,
        "demo",
        name,
        "web",
        "AI_NATIVE",
        target="127.0.0.1",
        ports=[8080],
        confirm_authorization=True,
    )


def _call_tool(server: MCPServer, name: str, arguments: dict[str, Any], req_id: int = 1) -> tuple[bool, dict[str, Any]]:
    resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert resp is not None
    result = resp["result"]
    payload = json.loads(result["content"][0]["text"])
    return bool(result["isError"]), payload


def test_mcp_protocol_lifecycle_and_errors(tmp_path: Path):
    challenge = _make_challenge(tmp_path)
    server = MCPServer(default_challenge_dir=challenge)

    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "does/not/exist"}),
        "{not valid json",
    ]
    out = io.StringIO()
    rc = server.serve(stdin=io.StringIO("\n".join(lines) + "\n"), stdout=out)
    assert rc == 0

    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    # Notification produces no response -> 5 responses total.
    assert len(responses) == 5
    assert responses[0]["result"]["serverInfo"]["name"] == "ctfctl-mcp"
    assert responses[1]["result"] == {}
    tool_names = {tool["name"] for tool in responses[2]["result"]["tools"]}
    assert tool_names == {tool["name"] for tool in TOOL_SPECS}
    assert responses[3]["error"]["code"] == -32601
    assert responses[4]["error"]["code"] == -32700


def test_mcp_end_to_end_tools_and_safety_boundaries(tmp_path: Path, monkeypatch):
    challenge = _make_challenge(tmp_path)
    (challenge / "original" / "note.txt").write_text("alpha\nbeta\nflag{sample_hint}\n", encoding="utf-8")
    server = MCPServer(default_challenge_dir=challenge)

    # ctf_status
    is_err, status = _call_tool(server, "ctf_status", {})
    assert not is_err
    assert status["challenge"]["name"] == "mcp-test"

    # ctf_triage
    is_err, triage = _call_tool(server, "ctf_triage", {"timeout": 10.0})
    assert not is_err
    assert any(h["value"] == "flag{sample_hint}" for h in triage["flag_hints"])

    # ctf_write_file allowed in work/ and scripts/, blocked elsewhere or >64KB
    is_err, written = _call_tool(
        server,
        "ctf_write_file",
        {"path": "scripts/helper.py", "content": "print('flag{from_script}')\n", "executable": True},
    )
    assert not is_err
    assert written["path"] == "scripts/helper.py"
    assert (challenge / "scripts" / "helper.py").is_file()

    for bad_args in (
        {"path": "original/pwn.txt", "content": "nope"},
        {"path": "../escape.txt", "content": "nope"},
        {"path": "/tmp/abs.txt", "content": "nope"},
        {"path": "logs/fake.json", "content": "{}"},
        {"path": "work/huge.txt", "content": "A" * 70_000},
    ):
        is_err, err = _call_tool(server, "ctf_write_file", bad_args)
        assert is_err and "error" in err

    # ctf_run executes with quiet=True and reports flag_hints without marking SOLVED
    is_err, run_res = _call_tool(
        server,
        "ctf_run",
        {"tag": "run-helper", "command": ["python3", "scripts/helper.py"]},
    )
    assert not is_err
    assert run_res["exit_code"] == 0
    assert any(h["value"] == "flag{from_script}" for h in run_res["flag_hints"])
    assert StateStore(challenge).load()["status"] != "SOLVED"

    # ctf_read_slice line slicing, grep, and escape rejection
    is_err, sliced = _call_tool(
        server,
        "ctf_read_slice",
        {"path": "original/note.txt", "start_line": 2, "max_lines": 1},
    )
    assert not is_err
    assert sliced["content"] == "beta"
    assert sliced["truncated"] is True

    is_err, grepped = _call_tool(
        server,
        "ctf_read_slice",
        {"path": "original/note.txt", "grep": "flag\\{"},
    )
    assert not is_err
    assert grepped["matched_lines"] == 1
    assert "3: flag{sample_hint}" in grepped["content"]

    is_err, escape = _call_tool(server, "ctf_read_slice", {"path": "../secret.txt"})
    assert is_err and "error" in escape

    # ctf_tool forwards to structured adapters
    is_err, tool_res = _call_tool(
        server,
        "ctf_tool",
        {"tool": "file", "args": {"path": "original/note.txt"}},
    )
    assert not is_err
    assert tool_res["name"] == "note.txt"

    # ctf_browser forwards cleanly (mocked)
    monkeypatch.setattr(
        browser_adapter,
        "browse",
        lambda *a, **kw: {"tool": "playwright", "url": kw["url"], "status": 200},
    )
    is_err, br_res = _call_tool(server, "ctf_browser", {"url": "http://127.0.0.1:8080/"})
    assert not is_err
    assert br_res["status"] == 200

    # ctf_memory_update persists fact, hypothesis, evidence, next
    is_err, fact = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "fact", "payload": {"statement": "Helper outputs flag", "evidence": [run_res["id"]]}},
    )
    assert not is_err and fact["id"].startswith("F-")
    is_err, hyp = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "hypothesis", "payload": {"statement": "Check script", "test": "run", "expected": "flag"}},
    )
    assert not is_err and hyp["id"].startswith("H-")
    is_err, ev = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "evidence", "payload": {"source": run_res["id"], "observation": "ok", "meaning": "works"}},
    )
    assert not is_err and ev["id"].startswith("E-")
    is_err, nxt = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "next", "payload": {"next_action": "Verify flag", "objective": "Finish"}},
    )
    assert not is_err and nxt["next_action"] == "Verify flag"

    # ctf_flag_candidate records candidate
    is_err, cand = _call_tool(
        server,
        "ctf_flag_candidate",
        {"value": "flag{from_script}", "source": run_res["id"]},
    )
    assert not is_err and cand["status"] == "CANDIDATE"

    # Unknown tool returns isError=True
    is_err, unk = _call_tool(server, "no_such_tool", {})
    assert is_err and "error" in unk


def test_mcp_stdout_isolation_from_noisy_tool(tmp_path: Path, monkeypatch):
    challenge = _make_challenge(tmp_path, name="mcp-stdout")
    server = MCPServer(default_challenge_dir=challenge)

    def noisy_status(ch: Path, args: dict[str, Any]) -> dict[str, Any]:
        print("NOISY DEBUG PRINT THAT MUST NOT HIT STDOUT")
        return {"ok": True}

    monkeypatch.setitem(server._handlers, "ctf_status", noisy_status)
    out = io.StringIO()
    req = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "ctf_status", "arguments": {}}})
    server.serve(stdin=io.StringIO(req + "\n"), stdout=out)
    parsed = json.loads(out.getvalue().strip())
    assert parsed["id"] == 9
    assert parsed["result"]["isError"] is False


def test_mcp_cli_list_tools(capsys):
    rc = cli_main(["mcp", "--list-tools"])
    assert rc == 0
    tools = json.loads(capsys.readouterr().out)
    assert isinstance(tools, list)
    assert len(tools) == len(TOOL_SPECS)


def test_mcp_pty_and_rev_tools(tmp_path: Path):
    import sys

    challenge = _make_challenge(tmp_path, name="mcp-phase2")
    server = MCPServer(default_challenge_dir=challenge)
    try:
        is_err, opened = _call_tool(
            server,
            "ctf_pty_open",
            {"tag": "mcp-repl", "command": [sys.executable, "-q", "-i"], "wait_for": ">>>", "wait_timeout": 5.0},
        )
        assert not is_err
        sid = opened["session_id"]

        is_err, sent = _call_tool(
            server,
            "ctf_pty_send",
            {"session_id": sid, "data": "print('MCP_PTY=' + str(1+2))", "wait_for": ">>>", "wait_timeout": 5.0},
        )
        assert not is_err
        assert "MCP_PTY=3" in sent["output"]

        is_err, read_res = _call_tool(server, "ctf_pty_read", {"session_id": sid, "wait_timeout": 0.2})
        assert not is_err
        assert read_res["alive"] is True

        is_err, listed = _call_tool(server, "ctf_pty_list", {})
        assert not is_err
        assert any(item["session_id"] == sid for item in listed["sessions"])

        is_err, intr = _call_tool(server, "ctf_pty_interrupt", {"session_id": sid, "sig": "INT", "wait_timeout": 0.5})
        assert not is_err
        assert intr["signal"] == "INT"

        is_err, closed = _call_tool(server, "ctf_pty_close", {"session_id": sid})
        assert not is_err
        assert closed["log_id"] == opened["log_id"]

        # ctf_rev on /usr/bin/true
        is_err, funcs = _call_tool(
            server,
            "ctf_rev",
            {"action": "functions", "binary": "/usr/bin/true", "backend": "objdump"},
        )
        assert not is_err
        assert funcs["schema_version"] == 1

        is_err, strs = _call_tool(
            server,
            "ctf_rev",
            {"action": "strings", "binary": "/usr/bin/true", "limit": 10},
        )
        assert not is_err
        assert strs["count"] >= 1
    finally:
        server.pty_manager.close_all()


def test_mcp_memory_variants_flag_verify_and_errors(tmp_path: Path):
    from ctf_agent.mcp_server import _preview_text

    assert "omitted" in _preview_text("X" * 4000)
    challenge = _make_challenge(tmp_path, name="mcp-extra")
    server = MCPServer(default_challenge_dir=challenge)

    # Hypothesis add + update + technique + invalid kind
    is_err, run_res = _call_tool(
        server,
        "ctf_run",
        {"tag": "emit-flag", "command": ["python3", "-c", "print('flag{verified_mcp}')"]},
    )
    assert not is_err
    is_err, hyp = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "hypothesis", "payload": {"statement": "check", "test": "run", "expected": "flag"}},
    )
    assert not is_err
    is_err, h_upd = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "hypothesis_update", "payload": {"id": hyp["id"], "status": "CONFIRMED", "result": "matched"}},
    )
    assert not is_err and h_upd["status"] == "CONFIRMED"
    is_err, tech = _call_tool(
        server,
        "ctf_memory_update",
        {"kind": "technique", "payload": {"technique": "direct python", "outcome": "successful", "evidence": [run_res["id"]]}},
    )
    assert not is_err and tech["technique"] == "direct python"
    is_err, bad_kind = _call_tool(server, "ctf_memory_update", {"kind": "nope", "payload": {}})
    assert is_err and "error" in bad_kind

    # ctf_flag_verify enforces runs >= 2 and verifies replay
    is_err, bad_runs = _call_tool(
        server,
        "ctf_flag_verify",
        {"replay": "python3 -c \"print('flag{verified_mcp}')\"", "runs": 1},
    )
    assert is_err and "error" in bad_runs
    is_err, verified = _call_tool(
        server,
        "ctf_flag_verify",
        {"replay": "python3 -c \"print('flag{verified_mcp}')\"", "runs": 2},
    )
    assert not is_err and verified["verified"] is True
    assert StateStore(challenge).load()["flag"]["status"] == "REPRODUCED"

    # Unknown tool adapter in ctf_tool
    is_err, bad_tool = _call_tool(server, "ctf_tool", {"tool": "nonexistent", "args": {}})
    assert is_err and "error" in bad_tool

"""Solve-loop engine tests (deterministic ScriptedPolicy / fake backend)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctf_agent import solver as solver_module
from ctf_agent.challenge import init_challenge
from ctf_agent.errors import CTFError

FLAG_REV = b"flag{xor_file_rev}"


class FakeBackend:
    def __init__(self, replies: list[str], name: str = "fake"):
        self.name = name
        self.replies = list(replies)

    def available(self) -> bool:
        return True

    def complete(self, prompt: str, timeout: float = 300.0) -> str:
        if not self.replies:
            return ""
        return self.replies.pop(0)


def _challenge(tmp_path: Path, name: str = "solve", category: str = "rev") -> Path:
    challenge = init_challenge(tmp_path, "demo", name, category, "AI_NATIVE", confirm_authorization=True)
    secret = challenge / "original" / "secret.bin"
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_bytes(bytes(b ^ 0x42 for b in FLAG_REV))
    return challenge


def _xor_print_code() -> str:
    return (
        "import pathlib;"
        "d=pathlib.Path('original/secret.bin').read_bytes();"
        "print(bytes(b^0x42 for b in d).decode())"
    )


# --- JSON extraction ---


def test_extract_json_object_fenced():
    text = 'ok\n```json\n{"analysis": "a", "flag_candidate": null}\n```\n'
    assert solver_module.extract_json_object(text)["analysis"] == "a"


def test_extract_json_object_prose_and_invalid():
    assert solver_module.extract_json_object('here: {"commands": [], "analysis": "x"} trailing')["commands"] == []
    assert solver_module.extract_json_object("no json here") is None


def test_sanitize_argv_rejects_bad_roots():
    with pytest.raises(CTFError):
        solver_module._sanitize_argv(["rm", "-rf", "/"])
    with pytest.raises(CTFError):
        solver_module._sanitize_argv(["run", "--tag", "x" * 1000])


# --- engine end-to-end ---


def test_solve_solved_via_detected_flag(tmp_path: Path):
    challenge = _challenge(tmp_path)
    policy = solver_module.ScriptedPolicy(
        responses=[{"analysis": "xor the bytes", "commands": [["run", "--tag", "xor", "--", "python3", "-c", _xor_print_code()]], "flag_candidate": None, "conclusion": None}]
    )
    summary = solver_module.run_solve(challenge, policy=policy, max_rounds=3)
    assert summary.status == "SOLVED"
    assert summary.flag == FLAG_REV.decode()
    assert summary.rounds == 1
    round_dir = challenge / "agent_rounds" / "round-01"
    assert (round_dir / "prompt.md").is_file()
    assert (round_dir / "response.json").is_file()
    assert (challenge / "agent_rounds" / "summary.json").is_file()
    # flag recorded through the canonical flag candidate API
    candidates = [json.loads(line) for line in (challenge / "flags" / "candidates.jsonl").read_text().splitlines() if line.strip()]
    assert candidates and candidates[-1]["value"] == FLAG_REV.decode()


def test_solve_solved_via_model_flag_candidate(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-candidate")
    policy = solver_module.ScriptedPolicy(
        responses=[{"analysis": "plain", "commands": [], "flag_candidate": FLAG_REV.decode(), "conclusion": None}]
    )
    summary = solver_module.run_solve(challenge, policy=policy, max_rounds=3)
    assert summary.status == "SOLVED"
    assert summary.flag == FLAG_REV.decode()


def test_solve_stuck_on_no_activity(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-stuck")

    def generator(round_index: int, prompt: str):
        return {"analysis": "nothing new", "commands": [], "flag_candidate": None, "conclusion": None}

    summary = solver_module.run_solve(
        challenge, policy=solver_module.ScriptedPolicy(generator=generator), max_rounds=4
    )
    assert summary.status == "STUCK"
    assert summary.reason and ("no new evidence" in summary.reason or "max rounds" in summary.reason)


def test_solve_stuck_on_conclusion(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-concl")

    def generator(round_index: int, prompt: str):
        return {"analysis": "gave up", "commands": [], "flag_candidate": None, "conclusion": "stuck"}

    summary = solver_module.run_solve(
        challenge, policy=solver_module.ScriptedPolicy(generator=generator), max_rounds=4
    )
    assert summary.status == "STUCK"
    assert summary.reason == "policy concluded stuck"
    assert summary.rounds == 1


def test_solve_stuck_on_two_invalid_replies(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-invalid")
    backend = FakeBackend(["this is not json", "still not json"])
    summary = solver_module.run_solve(challenge, backend=backend, max_rounds=4)
    assert summary.status == "STUCK"
    assert "unparseable" in (summary.reason or "")


def test_solve_records_events(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-events")
    policy = solver_module.ScriptedPolicy(
        responses=[{"analysis": "xor the bytes", "commands": [["run", "--tag", "xor", "--", "python3", "-c", _xor_print_code()]], "flag_candidate": None, "conclusion": None}]
    )
    solver_module.run_solve(challenge, policy=policy, max_rounds=3)
    events = (challenge / "events.jsonl").read_text().splitlines()
    assert any("solve_solved" in line for line in events)


def test_run_solve_requires_challenge(tmp_path: Path):
    with pytest.raises(CTFError):
        solver_module.run_solve(tmp_path / "missing", policy=solver_module.ScriptedPolicy([]))


def test_compose_round_prompt_includes_extra_context(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-extra")
    prompt = solver_module.compose_round_prompt(challenge, 1, 3, [], extra_context="Target URL: http://127.0.0.1:9/")
    assert "EXTRA CONTEXT" in prompt
    assert "Target URL: http://127.0.0.1:9/" in prompt



def _json_fake_backend(name: str, replies: list[dict]) -> FakeBackend:
    return FakeBackend([json.dumps(reply) for reply in replies], name=name)


def test_run_solve_rounds_subdir_and_cancel(tmp_path: Path):
    import threading

    challenge = _challenge(tmp_path, "solve-subdir")
    policy = solver_module.ScriptedPolicy(
        responses=[{"analysis": "xor the bytes", "commands": [["run", "--tag", "xor", "--", "python3", "-c", _xor_print_code()]], "flag_candidate": None, "conclusion": None}]
    )
    stop = threading.Event()
    summary = solver_module.run_solve(challenge, policy=policy, max_rounds=3, rounds_subdir="racer-a", stop_event=stop)
    assert summary.status == "SOLVED"
    assert (challenge / "agent_rounds" / "racer-a" / "round-01" / "record.json").is_file()
    assert (challenge / "agent_rounds" / "racer-a" / "summary.json").is_file()

    # pre-set stop event -> worker cancels immediately
    stop.set()
    cancelled = solver_module.run_solve(challenge, policy=policy, max_rounds=3, rounds_subdir="racer-b", stop_event=stop)
    assert cancelled.status == "CANCELLED"
    assert "cancelled" in (cancelled.reason or "")


def test_race_solve_first_solver_wins(tmp_path: Path):
    challenge = _challenge(tmp_path, "race-win")
    solved = {
        "analysis": "xor the bytes",
        "commands": [["run", "--tag", "xor", "--", "python3", "-c", _xor_print_code()]],
        "flag_candidate": None,
        "conclusion": None,
    }
    idle = {"analysis": "idle", "commands": [], "flag_candidate": None, "conclusion": None}
    fast = _json_fake_backend("fast", [solved] * 3)
    slow = _json_fake_backend("slow", [idle] * 9)
    record = solver_module.race_solve(challenge, [fast, slow], per_worker_rounds=6)
    assert record["status"] == "SOLVED"
    assert record["winner_backend"] == "fast"
    assert record["flag"] == FLAG_REV.decode()
    assert len(record["per_backend"]) == 2
    by_name = {item["backend"]: item for item in record["per_backend"]}
    assert by_name["fast"]["status"] == "SOLVED"
    assert by_name["slow"]["status"] in ("CANCELLED", "STUCK")
    assert (challenge / "agent_rounds" / "race-summary.json").is_file()


def test_race_solve_no_winner(tmp_path: Path):
    challenge = _challenge(tmp_path, "race-lose")
    idle = {"analysis": "idle", "commands": [], "flag_candidate": None, "conclusion": None}
    a = _json_fake_backend("a", [idle] * 9)
    b = _json_fake_backend("b", [idle] * 9)
    record = solver_module.race_solve(challenge, [a, b], per_worker_rounds=2)
    assert record["status"] == "STUCK"
    assert record["winner_backend"] is None


def test_compose_round_prompt_includes_command_observation_and_triage(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-obs")
    triage_dir = challenge / "artifacts" / "triage"
    triage_dir.mkdir(parents=True, exist_ok=True)
    (triage_dir / "summary.json").write_text(
        json.dumps(
            {
                "category": "REV",
                "generated_at": "2026-12-26T00:00:00Z",
                "files": [{"path": "original/secret.bin", "kind": "file", "size": 18, "status": "ok", "file": "data"}],
                "web_targets": [],
                "flag_hints": [],
                "recommended_next_steps": ["Check XOR key."],
            }
        ),
        encoding="utf-8",
    )
    prompts_seen: list[str] = []

    def gen(round_index: int, prompt: str) -> dict:
        prompts_seen.append(prompt)
        if round_index == 1:
            return {
                "analysis": "run recon print",
                "facts": ["secret.bin is 18 bytes"],
                "commands": [
                    ["run", "--tag", "peek", "--", "python3", "-c", "print('HEADER_MARK'); print('X'*100); print('TAIL_MARK')"]
                ],
                "flag_candidate": None,
                "conclusion": None,
            }
        return {"analysis": "done", "commands": [], "flag_candidate": None, "conclusion": "stuck"}

    solver_module.run_solve(challenge, policy=solver_module.ScriptedPolicy(generator=gen), max_rounds=3)
    assert len(prompts_seen) == 2
    p2 = prompts_seen[1]
    assert "AUTO-TRIAGE SUMMARY" in p2
    assert "Check XOR key." in p2
    assert "secret.bin is 18 bytes" in p2
    assert "HEADER_MARK" in p2
    assert "TAIL_MARK" in p2
    assert "rc=0" in p2
    assert "LOG-" in p2
    assert "ref=logs/" in p2


def test_solver_write_file_read_slice_and_working_memory(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-primitives")
    big_comment = "# " + ("a" * 3000) + "\n"
    script_content = big_comment + "print('SCRIPT_LINE_OK')\n"
    prompts_seen: list[str] = []

    def gen(round_index: int, prompt: str) -> dict:
        prompts_seen.append(prompt)
        if round_index == 1:
            return {
                "analysis": "write large solver script and persist key fact",
                "commands": [
                    {"type": "write_file", "path": "work/exp.py", "content": script_content, "executable": True},
                    {"type": "add_fact", "statement": "KEY_OFFSET_IS_72"},
                    {"type": "write_file", "path": "original/bad.py", "content": "nope"},
                    {"type": "write_file", "path": "work/too_big.py", "content": "B" * 70_000},
                ],
                "flag_candidate": None,
                "conclusion": None,
            }
        if round_index == 2:
            return {
                "analysis": "run script",
                "commands": [["run", "--tag", "run-exp", "--", "python3", "work/exp.py"]],
                "flag_candidate": None,
                "conclusion": None,
            }
        if round_index == 3:
            return {
                "analysis": "slice log output",
                "commands": [{"type": "read_slice", "path": "logs/000001-run-exp.stdout", "start_line": 1, "max_lines": 5}],
                "flag_candidate": None,
                "conclusion": None,
            }
        if round_index < 7:
            return {
                "analysis": f"step {round_index}",
                "commands": [{"type": "add_fact", "statement": f"STEP_{round_index}_NOTE"}],
                "flag_candidate": None,
                "conclusion": None,
            }
        return {"analysis": "stop", "commands": [], "flag_candidate": None, "conclusion": "stuck"}

    solver_module.run_solve(challenge, policy=solver_module.ScriptedPolicy(generator=gen), max_rounds=8, idle_limit=4)
    assert (challenge / "work" / "exp.py").is_file()
    assert not (challenge / "original" / "bad.py").exists()
    assert not (challenge / "work" / "too_big.py").exists()
    # Working memory fact from round 1 survives past round 6!
    assert "KEY_OFFSET_IS_72" in prompts_seen[-1]
    assert "SCRIPT_LINE_OK" in prompts_seen[2]


def test_solver_multi_prefix_flag_and_placeholder_guard(tmp_path: Path):
    from ctf_agent.util import detect_flags, is_placeholder_flag

    assert is_placeholder_flag("flag{example}") is True
    assert is_placeholder_flag("CTF{...}") is True
    assert is_placeholder_flag("DASCTF{real_secret_123}") is False
    assert "DASCTF{real_secret_123}" in detect_flags("output: DASCTF{real_secret_123}")

    challenge = _challenge(tmp_path, "solve-placeholder")
    policy = solver_module.ScriptedPolicy(
        responses=[
            {
                "analysis": "saw only placeholder",
                "commands": [["run", "--tag", "ph", "--", "python3", "-c", "print('flag{example} CTF{...}')"]],
                "flag_candidate": None,
                "conclusion": None,
            },
            {
                "analysis": "now real flag",
                "commands": [["run", "--tag", "real", "--", "python3", "-c", "print('DASCTF{real_flag_ok}')"]],
                "flag_candidate": None,
                "conclusion": None,
            },
        ]
    )
    summary = solver_module.run_solve(challenge, policy=policy, max_rounds=4)
    assert summary.status == "SOLVED"
    assert summary.flag == "DASCTF{real_flag_ok}"
    assert summary.rounds == 2


def test_solver_require_confirmation_prevents_decoy_false_positive(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-confirm")
    prompts_seen: list[str] = []

    def gen(round_index: int, prompt: str) -> dict:
        prompts_seen.append(prompt)
        if round_index == 1:
            return {
                "analysis": "fetch page with decoy comment",
                "commands": [["run", "--tag", "decoy", "--", "python3", "-c", "print('<!-- CTF{decoy_val} -->')"]],
                "flag_candidate": None,
                "conclusion": None,
            }
        return {
            "analysis": "confirmed real flag",
            "commands": [],
            "flag_candidate": "CTF{real_confirmed}",
            "conclusion": None,
        }

    summary = solver_module.run_solve(
        challenge,
        policy=solver_module.ScriptedPolicy(generator=gen),
        max_rounds=4,
        require_confirmation=True,
    )
    assert summary.status == "SOLVED"
    assert summary.rounds == 2
    assert summary.flag == "CTF{real_confirmed}"
    assert "flag_hints (UNVERIFIED)" in prompts_seen[1]
    assert "CTF{decoy_val}" in prompts_seen[1]


def test_race_solve_isolates_work_dirs_and_preempts_slow_worker(tmp_path: Path):
    import time

    from ctf_agent.scope import ScopeStore

    challenge = _challenge(tmp_path, "race-preempt")
    fast_write = {
        "analysis": "write script and solve",
        "commands": [
            {"type": "write_file", "path": "work/exp.py", "content": "print('fast-script')\n"},
            ["run", "--tag", "fast-win", "--", "python3", "-c", _xor_print_code()],
        ],
        "flag_candidate": None,
        "conclusion": None,
    }
    slow_write_and_sleep = {
        "analysis": "write script then block",
        "commands": [
            {"type": "write_file", "path": "work/exp.py", "content": "print('slow-script')\n"},
            ["run", "--tag", "slow-sleep", "--", "python3", "-c", "import time; time.sleep(15)"],
        ],
        "flag_candidate": None,
        "conclusion": None,
    }

    class _DelayedFastBackend(FakeBackend):
        def complete(self, prompt: str, timeout: float = 300.0) -> str:
            time.sleep(0.4)
            return super().complete(prompt, timeout=timeout)

    fast = _DelayedFastBackend([json.dumps(fast_write)], name="fast-racer")
    slow = _json_fake_backend("slow-racer", [slow_write_and_sleep] * 3)

    t0 = time.monotonic()
    record = solver_module.race_solve(challenge, [slow, fast], per_worker_rounds=3)
    elapsed = time.monotonic() - t0

    assert record["status"] == "SOLVED"
    assert record["winner_backend"] == "fast-racer"
    assert elapsed < 4.0, f"slow worker was not preempted promptly: {elapsed:.2f}s"
    assert (challenge / "work" / "fast-racer" / "exp.py").read_text() == "print('fast-script')\n"
    assert (challenge / "work" / "slow-racer" / "exp.py").read_text() == "print('slow-script')\n"
    assert ScopeStore(challenge).usage()["concurrent_commands"] == 0


def test_solver_inprocess_tool_dispatch_and_auto_triage(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-tool")
    policy = solver_module.ScriptedPolicy(
        responses=[
            {
                "analysis": "inspect via in-process tool dispatch",
                "commands": [
                    ["tool", "file", "original/secret.bin"],
                    ["tool", "rev", "strings", "original/secret.bin", "--min-len", "2"],
                ],
                "flag_candidate": None,
                "conclusion": "stuck",
            }
        ]
    )
    summary = solver_module.run_solve(challenge, policy=policy, max_rounds=2, auto_triage=True)
    assert summary.status == "STUCK"
    assert (challenge / "artifacts" / "triage" / "summary.json").is_file()
    executed = summary.round_records[0]["executed"]
    assert executed[0]["rc"] == 0
    assert executed[1]["rc"] == 0
    assert "secret.bin" in executed[0]["output_preview"]


def test_solver_error_paths_and_large_output_preview(tmp_path: Path):
    challenge = _challenge(tmp_path, "solve-errors")
    policy = solver_module.ScriptedPolicy(
        responses=[
            {
                "analysis": "exercise error guards and truncation",
                "commands": [
                    ["run", "--tag", "big", "--", "python3", "-c", "print('H'*2000 + 'T'*2500)"],
                    {"type": "read_slice", "path": "logs/missing.stdout"},
                    {"type": "read_slice", "path": "original/secret.bin", "grep": "[invalid"},
                    {"type": "unknown_kind"},
                    ["run", "--unknown-flag"],
                    {"type": "write_file", "path": "/tmp/abs.py", "content": "x"},
                ],
                "flag_candidate": None,
                "conclusion": "stuck",
            }
        ]
    )
    summary = solver_module.run_solve(challenge, policy=policy, max_rounds=2, max_actions=10)
    executed = summary.round_records[0]["executed"]
    assert executed[0]["rc"] == 0
    assert "omitted" in executed[0]["output_preview"]
    assert executed[1]["rc"] == -1
    assert executed[2]["rc"] == -1
    assert executed[3]["rc"] == -1
    assert executed[4]["rc"] == 2
    assert executed[5]["rc"] == -1

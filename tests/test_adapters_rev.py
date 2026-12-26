"""Unit and integration tests for on-demand Ghidra and fast rev adapter."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from ctf_agent.adapters import ghidra as ghidra_adapter
from ctf_agent.adapters import rev as rev_adapter
from ctf_agent.challenge import init_challenge
from ctf_agent.cli import main as cli_main
from ctf_agent.errors import CTFError


def _challenge(tmp_path: Path, name: str = "rev-test") -> Path:
    return init_challenge(tmp_path, "demo", name, "rev", "AI_NATIVE", confirm_authorization=True)


def _build_sample_elf(tmp_path: Path) -> tuple[Path, bool]:
    """Compile a tiny deterministic ELF with gcc when available, else copy /usr/bin/true."""
    gcc = shutil.which("gcc")
    if gcc:
        src = tmp_path / "sample.c"
        out = tmp_path / "sample_elf"
        src.write_text(
            '#include <stdio.h>\n'
            '#include <string.h>\n'
            'const char *HINT = "flag_prompt_token";\n'
            'int check_flag(const char *s) {\n'
            '    return strcmp(s, HINT) == 0;\n'
            '}\n'
            'int main(int argc, char **argv) {\n'
            '    puts(HINT);\n'
            '    return check_flag(argc > 1 ? argv[1] : "");\n'
            '}\n',
            encoding="utf-8",
        )
        proc = subprocess.run([gcc, "-O0", "-no-pie", "-o", str(out), str(src)], capture_output=True)
        if proc.returncode == 0 and out.is_file():
            return out, True
    fallback = tmp_path / "true_bin"
    shutil.copy2("/usr/bin/true", fallback)
    return fallback, False


def test_rev_target_injection_rejected(tmp_path: Path):
    challenge = _challenge(tmp_path)
    binary, _ = _build_sample_elf(tmp_path)

    for bad_target in ("main; !id", "main\n!whoami", "sym.main'bad", "$(id)", "a b"):
        with pytest.raises(CTFError):
            rev_adapter.rev_disasm(challenge, binary, bad_target)
        with pytest.raises(CTFError):
            rev_adapter.rev_xrefs(challenge, binary, bad_target)
        with pytest.raises(CTFError):
            rev_adapter.rev_decompile(challenge, binary, bad_target, backend="r2")


def test_rev_functions_disasm_xrefs_strings_real_elf(tmp_path: Path):
    challenge = _challenge(tmp_path, name="rev-real")
    binary, compiled = _build_sample_elf(tmp_path)

    # functions (auto -> r2 when installed)
    funcs_r2 = rev_adapter.rev_functions(challenge, binary, pattern="check_flag|main" if compiled else "main", backend="auto")
    assert funcs_r2["count"] >= 1
    assert funcs_r2["functions"]

    # functions (objdump/nm fallback path)
    funcs_obj = rev_adapter.rev_functions(challenge, binary, pattern="check_flag" if compiled else None, backend="objdump")
    assert funcs_obj["engine"] in {"nm", "objdump"}
    if compiled:
        assert any("check_flag" in f["name"] for f in funcs_obj["functions"])

    # disasm (auto -> r2)
    target_sym = "sym.check_flag" if compiled else "main"
    dis_r2 = rev_adapter.rev_disasm(challenge, binary, target_sym if shutil.which("r2") else "main", backend="auto", max_lines=60)
    assert dis_r2["disasm"]

    # disasm (objdump)
    if compiled:
        dis_obj = rev_adapter.rev_disasm(challenge, binary, "check_flag", backend="objdump", max_lines=60)
        assert dis_obj["engine"] == "objdump"
        assert "check_flag" in dis_obj["disasm"]

    # strings fast path
    pat = "flag_prompt_token" if compiled else "Usage|TERM|coreutils"
    strs = rev_adapter.rev_strings(challenge, binary, pattern=pat)
    assert strs["engine"] == "strings"
    assert strs["count"] >= 1

    # strings with xrefs + xrefs query (when r2 is installed)
    if shutil.which("r2"):
        strs_xr = rev_adapter.rev_strings(challenge, binary, pattern=pat, with_xrefs=True)
        assert strs_xr["engine"] == "r2"
        assert strs_xr["count"] >= 1
        xr = rev_adapter.rev_xrefs(challenge, binary, "sym.check_flag" if compiled else "entry0", backend="r2")
        assert xr["engine"] == "r2"
        assert isinstance(xr["to_refs"], list)
        assert isinstance(xr["from_refs"], list)

        dec = rev_adapter.rev_decompile(challenge, binary, "sym.check_flag" if compiled else "entry0", backend="r2")
        assert dec["engine"] == "r2"
        assert dec["mode"] == "pseudo_c"


def test_ghidra_on_demand_project_reuse_cache_and_export_shortcut(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, name="ghidra-unit")
    binary = challenge / "work" / "bin"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"\x7fELFfake-binary-bytes")

    calls: list[list[str]] = []

    def fake_run_command(ch_dir: Path, command: list[str], tag: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(list(command))
        # Simulate QueryCTFAgent.java writing the requested JSON output file and creating .gpr.
        idx = command.index("QueryCTFAgent.java")
        action = command[idx + 1]
        out_file = Path(command[idx + 2])
        proj_dir = Path(command[1])
        proj_dir.mkdir(parents=True, exist_ok=True)
        (proj_dir / "CTFAgent.gpr").write_text("mock-gpr", encoding="utf-8")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {"action": action, "ok": True, "decompiled_c": "int main(){return 0;}"}
        out_file.write_text(json.dumps(payload), encoding="utf-8")
        stderr_file = ch_dir / "logs" / "mock.stderr"
        stderr_file.parent.mkdir(parents=True, exist_ok=True)
        stderr_file.write_text("", encoding="utf-8")
        return {"id": "LOG-000001", "exit_code": 0, "stderr_file": "logs/mock.stderr"}

    monkeypatch.setattr(ghidra_adapter, "find_analyze_headless", lambda: "/mock/analyzeHeadless")
    monkeypatch.setattr(ghidra_adapter, "run_command", fake_run_command)

    # First query uses -import and does NOT pass -deleteProject.
    r1 = ghidra_adapter.list_functions(challenge, binary, pattern="main")
    assert r1["reused_project"] is False
    assert r1["cache_hit"] is False
    assert "-import" in calls[0]
    assert "-deleteProject" not in calls[0]

    # Second identical query hits cache without spawning Ghidra.
    r2 = ghidra_adapter.list_functions(challenge, binary, pattern="main")
    assert r2["cache_hit"] is True
    assert len(calls) == 1

    # Different query reuses the persisted .gpr project via -process ... -noanalysis.
    r3 = ghidra_adapter.decompile(challenge, binary, "main")
    assert r3["reused_project"] is True
    assert "-process" in calls[1]
    assert "-noanalysis" in calls[1]

    # Full export shortcut (zero JVM launch).
    export_dir = challenge / "artifacts" / "ghidra"
    dec_dir = export_dir / "decompiled"
    dec_dir.mkdir(parents=True, exist_ok=True)
    (dec_dir / "check.c").write_text("int check(void) { return 1; }\n", encoding="utf-8")
    (export_dir / "functions.csv").write_text(
        "address,name,parameter_count,return_type,decompiled_file\n"
        "0x00401000,check,0,int,decompiled/check.c\n",
        encoding="utf-8",
    )
    (export_dir / "analysis.json").write_text(
        json.dumps({"binary": str(binary.resolve())}),
        encoding="utf-8",
    )
    shortcut = ghidra_adapter.decompile(challenge, binary, "check")
    assert shortcut["cache_hit"] is True
    assert shortcut["source"] == "ghidra-export"
    assert "return 1;" in shortcut["decompiled_c"]
    assert len(calls) == 2


def test_rev_cli_commands(tmp_path: Path, capsys):
    challenge = _challenge(tmp_path, name="rev-cli")
    binary, compiled = _build_sample_elf(tmp_path)

    rc = cli_main(["tool", "rev", "functions", "-C", str(challenge), str(binary), "--backend", "objdump"])
    assert rc == 0
    funcs = json.loads(capsys.readouterr().out)
    assert funcs["schema_version"] == 1

    pat = "flag_prompt_token" if compiled else "Usage|TERM|coreutils"
    rc_s = cli_main(["tool", "rev", "strings", "-C", str(challenge), str(binary), "--pattern", pat])
    assert rc_s == 0
    strs = json.loads(capsys.readouterr().out)
    assert strs["count"] >= 1

    if shutil.which("r2"):
        target = "sym.check_flag" if compiled else "main"
        assert cli_main(["tool", "rev", "disasm", "-C", str(challenge), str(binary), target, "--max-lines", "20"]) == 0
        assert json.loads(capsys.readouterr().out)["schema_version"] == 1
        assert cli_main(["tool", "rev", "xrefs", "-C", str(challenge), str(binary), target]) == 0
        assert json.loads(capsys.readouterr().out)["schema_version"] == 1
        assert cli_main(["tool", "rev", "decompile", "-C", str(challenge), str(binary), target, "--backend", "r2"]) == 0
        assert json.loads(capsys.readouterr().out)["mode"] == "pseudo_c"


def test_rev_validation_fallbacks_and_ghidra_forwarding(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, name="rev-fallbacks")
    binary, compiled = _build_sample_elf(tmp_path)

    with pytest.raises(CTFError):
        rev_adapter.rev_functions(challenge, tmp_path / "nope")
    with pytest.raises(CTFError):
        rev_adapter.rev_functions(challenge, binary, backend="bad")
    with pytest.raises(CTFError):
        rev_adapter.rev_functions(challenge, binary, pattern="[bad")
    with pytest.raises(CTFError):
        rev_adapter.rev_disasm(challenge, binary, "main", backend="bad")
    with pytest.raises(CTFError):
        rev_adapter.rev_decompile(challenge, binary, "main", backend="bad")
    with pytest.raises(CTFError):
        rev_adapter.rev_xrefs(challenge, binary, "main", backend="bad")
    with pytest.raises(CTFError):
        rev_adapter.rev_strings(challenge, binary, backend="bad")

    # Force objdump fallback paths by hiding r2 and nm.
    real_which = shutil.which

    def no_r2_no_nm(name: str) -> str | None:
        if name in {"r2", "nm"}:
            return None
        return real_which(name)

    monkeypatch.setattr(rev_adapter.shutil, "which", no_r2_no_nm)
    monkeypatch.setattr(rev_adapter, "_has_ghidra_binary", lambda: False)
    if compiled:
        funcs_od = rev_adapter.rev_functions(challenge, binary, backend="objdump")
        assert funcs_od["engine"] == "objdump"
        assert funcs_od["count"] >= 1
    dis_addr = rev_adapter.rev_disasm(challenge, binary, "0x401000", backend="objdump", max_lines=10)
    assert dis_addr["engine"] == "objdump"
    dec_fb = rev_adapter.rev_decompile(challenge, binary, "main", backend="auto")
    assert dec_fb["mode"] == "disassembly"
    with pytest.raises(CTFError):
        rev_adapter.rev_functions(challenge, binary, backend="r2")
    with pytest.raises(CTFError):
        rev_adapter.rev_disasm(challenge, binary, "main", backend="r2")
    with pytest.raises(CTFError):
        rev_adapter.rev_decompile(challenge, binary, "main", backend="r2")
    with pytest.raises(CTFError):
        rev_adapter.rev_xrefs(challenge, binary, "main", backend="r2")
    with pytest.raises(CTFError):
        rev_adapter.rev_strings(challenge, binary, with_xrefs=True)

    # Ghidra backend forwarding
    monkeypatch.setattr(ghidra_adapter, "list_functions", lambda *a, **kw: {"action": "list_functions", "functions": []})
    monkeypatch.setattr(ghidra_adapter, "decompile", lambda *a, **kw: {"action": "decompile", "decompiled_c": ""})
    monkeypatch.setattr(ghidra_adapter, "xrefs", lambda *a, **kw: {"action": "xrefs", "to_refs": [], "from_refs": []})
    monkeypatch.setattr(ghidra_adapter, "strings_search", lambda *a, **kw: {"action": "strings_search", "strings": []})
    assert rev_adapter.rev_functions(challenge, binary, backend="ghidra")["engine"] == "ghidra"
    assert rev_adapter.rev_decompile(challenge, binary, "main", backend="ghidra")["engine"] == "ghidra"
    assert rev_adapter.rev_xrefs(challenge, binary, "main", backend="ghidra")["engine"] == "ghidra"
    assert rev_adapter.rev_strings(challenge, binary, backend="ghidra")["engine"] == "ghidra"


def test_ghidra_queries_errors_and_list_shortcut(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, name="ghidra-extra")
    binary = challenge / "work" / "b"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"\x7fELFdemo")

    with pytest.raises(CTFError):
        ghidra_adapter.list_functions(challenge, binary, pattern="[bad")
    with pytest.raises(CTFError):
        ghidra_adapter.decompile(challenge, binary, "")
    with pytest.raises(CTFError):
        ghidra_adapter.xrefs(challenge, binary, "")
    with pytest.raises(CTFError):
        ghidra_adapter.strings_search(challenge, binary, pattern="[bad")

    def fake_run_ok(ch_dir: Path, command: list[str], *a: Any, **kw: Any) -> dict[str, Any]:
        idx = command.index("QueryCTFAgent.java")
        action = command[idx + 1]
        out_file = Path(command[idx + 2])
        out_file.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {"action": action, "items": []}
        out_file.write_text(json.dumps(payload), encoding="utf-8")
        err = ch_dir / "logs" / "g.stderr"
        err.parent.mkdir(parents=True, exist_ok=True)
        err.write_text("", encoding="utf-8")
        return {"id": "LOG-000002", "exit_code": 0, "stderr_file": "logs/g.stderr"}

    monkeypatch.setattr(ghidra_adapter, "find_analyze_headless", lambda: "/mock/analyzeHeadless")
    monkeypatch.setattr(ghidra_adapter, "run_command", fake_run_ok)
    assert ghidra_adapter.xrefs(challenge, binary, "main")["action"] == "xrefs"
    assert ghidra_adapter.strings_search(challenge, binary, pattern="flag")["action"] == "strings_search"

    # Error payload from QueryCTFAgent.java must raise CTFError.
    def fake_run_err(ch_dir: Path, command: list[str], *a: Any, **kw: Any) -> dict[str, Any]:
        idx = command.index("QueryCTFAgent.java")
        out_file = Path(command[idx + 2])
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps({"error": "Function not found"}), encoding="utf-8")
        return {"id": "LOG-000003", "exit_code": 0, "stderr_file": "logs/g.stderr"}

    monkeypatch.setattr(ghidra_adapter, "run_command", fake_run_err)
    with pytest.raises(CTFError, match="Function not found"):
        ghidra_adapter.decompile(challenge, binary, "missing", force=True)

    # list_functions export shortcut
    exp = challenge / "artifacts" / "ghidra"
    exp.mkdir(parents=True, exist_ok=True)
    (exp / "analysis.json").write_text(json.dumps({"binary": str(binary.resolve())}), encoding="utf-8")
    (exp / "functions.csv").write_text(
        "address,name,parameter_count,return_type,decompiled_file\n"
        "0x401000,main,2,int,decompiled/main.c\n"
        "0x401050,helper,0,void,decompiled/helper.c\n",
        encoding="utf-8",
    )
    sc = ghidra_adapter.list_functions(challenge, binary, pattern="main")
    assert sc["source"] == "ghidra-export"
    assert sc["count"] == 1

"""Pwn/rev helper adapter tests: ROP gadgets and dynamic imports."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from ctf_agent.adapters import pwn as pwn_adapter
from ctf_agent.challenge import init_challenge
from ctf_agent.errors import CTFError


def _challenge(tmp_path: Path, name: str = "pwn") -> Path:
    return init_challenge(tmp_path, "demo", name, "pwn", "AI_NATIVE", confirm_authorization=True)


def test_rop_rejects_missing_binary(tmp_path: Path):
    challenge = _challenge(tmp_path)
    with pytest.raises(CTFError):
        pwn_adapter.rop_gadgets(challenge, tmp_path / "missing.bin")


def test_imports_rejects_missing_binary(tmp_path: Path):
    challenge = _challenge(tmp_path)
    with pytest.raises(CTFError):
        pwn_adapter.dyn_imports(challenge, tmp_path / "missing.bin")


@pytest.mark.skipif(shutil.which("ROPgadget") is None, reason="ROPgadget not installed")
def test_rop_gadgets_structured(tmp_path: Path):
    challenge = _challenge(tmp_path, "pwn-rop")
    result = pwn_adapter.rop_gadgets(challenge, Path("/bin/true"), only="pop|ret", max_gadgets=50)
    assert result["gadget_count"] > 0
    assert result["gadget_count"] <= 50
    first = result["gadgets"][0]
    assert isinstance(first["address"], int)
    assert "ret" in first["gadget"].lower()
    assert result["logs"]["ropgadget"].startswith("LOG-")


@pytest.mark.skipif(shutil.which("readelf") is None, reason="readelf not installed")
def test_dyn_imports_structured(tmp_path: Path):
    challenge = _challenge(tmp_path, "pwn-imports")
    result = pwn_adapter.dyn_imports(challenge, Path("/bin/true"))
    assert result["import_count"] > 0
    names = {item["name"] for item in result["imports"]}
    assert len(names) == result["import_count"]
    assert any(name in names for name in ("getenv", "abort", "free", "__libc_start_main"))
    assert result["logs"]["readelf"].startswith("LOG-")


def test_cyclic_pattern_generate_and_lookup(tmp_path: Path):
    challenge = _challenge(tmp_path, "pwn-cyclic")
    gen = pwn_adapter.cyclic_pattern(challenge, length=120, n=4)
    assert gen["mode"] == "generate"
    assert len(gen["pattern"]) == 120

    # Slice at offset 72 and look up both ASCII and little-endian hex.
    chunk = gen["pattern"][72:76]
    by_ascii = pwn_adapter.cyclic_pattern(challenge, lookup=chunk, n=4)
    assert by_ascii["found"] is True
    assert by_ascii["offset"] == 72

    hex_val = hex(int.from_bytes(chunk.encode("ascii"), "little"))
    by_hex = pwn_adapter.cyclic_pattern(challenge, lookup=hex_val, n=4)
    assert by_hex["found"] is True
    assert by_hex["offset"] == 72

    with pytest.raises(CTFError):
        pwn_adapter.cyclic_pattern(challenge)
    with pytest.raises(CTFError):
        pwn_adapter.cyclic_pattern(challenge, length=10, lookup="aaaa")
    with pytest.raises(CTFError):
        pwn_adapter.cyclic_pattern(challenge, length=10, n=1)
    with pytest.raises(CTFError):
        pwn_adapter.cyclic_pattern(challenge, lookup="0xnothex")


def test_seccomp_dump_and_one_gadgets_parsers(tmp_path: Path, monkeypatch):
    challenge = _challenge(tmp_path, "pwn-seccomp-og")
    fake_bin = challenge / "work" / "vuln"
    fake_bin.parent.mkdir(parents=True, exist_ok=True)
    fake_bin.write_bytes(b"\x7fELFdemo")

    def fake_run(ch_dir: Path, argv: list[str], tag: str, *a, **kw):
        out = ch_dir / "logs" / f"{tag}.stdout"
        out.parent.mkdir(parents=True, exist_ok=True)
        if argv[0] == "seccomp-tools":
            out.write_text(" line  CODE  JT   JF      K\n0000: 0x06 0x00 0x00 0x7fff0000  return ALLOW\n0001: 0x06 0x00 0x00 0x00000000  return KILL\n", encoding="utf-8")
        else:
            out.write_text("0x4f3d5 execve(\"/bin/sh\", rsp+0x40, environ)\nconstraints:\n  [rsp+0x40] == NULL\n", encoding="utf-8")
        return {"id": "LOG-000010", "exit_code": 0, "stdout_file": f"logs/{tag}.stdout"}

    monkeypatch.setattr(pwn_adapter.shutil, "which", lambda name: f"/usr/local/bin/{name}")
    monkeypatch.setattr(pwn_adapter, "run_command", fake_run)

    sc = pwn_adapter.seccomp_dump(challenge, fake_bin)
    assert sc["actions"] == ["ALLOW", "KILL"]
    assert sc["rule_count"] == 3

    og = pwn_adapter.one_gadgets(challenge, fake_bin, level=1)
    assert og["gadget_count"] == 1
    assert og["gadgets"][0]["offset"] == "0x4f3d5"
    assert "[rsp+0x40] == NULL" in og["gadgets"][0]["constraints"]

    monkeypatch.setattr(pwn_adapter.shutil, "which", lambda name: None)
    with pytest.raises(CTFError):
        pwn_adapter.seccomp_dump(challenge, fake_bin)
    with pytest.raises(CTFError):
        pwn_adapter.one_gadgets(challenge, fake_bin)


def test_pwn_template_writes_work_and_blocks_escape(tmp_path: Path):
    challenge = _challenge(tmp_path, "pwn-tpl")
    binary = challenge / "original" / "chall"
    binary.write_bytes(b"\x7fELFdemo")

    res = pwn_adapter.pwn_template(challenge, binary, target="pwn.example", port=1337, output="work/exp.py")
    assert res["output"] == "work/exp.py"
    out_file = challenge / "work" / "exp.py"
    assert out_file.is_file()
    content = out_file.read_text(encoding="utf-8")
    assert "pwn.example" in content and "1337" in content

    for bad_out in ("original/exp.py", "../exp.py", "/tmp/exp.py", "logs/exp.py"):
        with pytest.raises(CTFError):
            pwn_adapter.pwn_template(challenge, binary, output=bad_out)

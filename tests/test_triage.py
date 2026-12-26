"""Unit and integration tests for Round-0 Auto-Triage."""
from __future__ import annotations

import hashlib
import http.server
import json
import threading
from pathlib import Path

from ctf_agent.challenge import init_challenge
from ctf_agent.cli import main as cli_main
from ctf_agent.state import StateStore
from ctf_agent.triage import format_triage_markdown, triage_challenge


def _make_challenge(tmp_path: Path, name: str = "triage", category: str = "misc", **kwargs) -> Path:
    return init_challenge(tmp_path, "demo", name, category, "AI_NATIVE", confirm_authorization=True, **kwargs)


def test_triage_scans_text_hash_and_keeps_flag_hints_unverified(tmp_path: Path):
    challenge = _make_challenge(tmp_path)
    (challenge / "original" / "note.txt").write_text("maybe flag{hint_only}\nhello world\n", encoding="utf-8")
    md5_value = hashlib.md5(b"hello").hexdigest()
    (challenge / "original" / "hash.txt").write_text(md5_value + "\n", encoding="utf-8")

    report = triage_challenge(challenge, timeout=15.0)
    assert report["cache_hit"] is False
    assert len(report["files"]) == 2
    assert any(h["value"] == "flag{hint_only}" for h in report["flag_hints"])

    # Triage must NEVER mutate flag state or mark solved.
    state = StateStore(challenge).load()
    assert state["flag"]["status"] == "NONE"
    assert state["status"] != "SOLVED"

    hash_entry = next(item for item in report["files"] if item["name"] == "hash.txt")
    assert hash_entry.get("hash_id") is not None

    # Second run hits cache.
    cached = triage_challenge(challenge, timeout=15.0)
    assert cached["cache_hit"] is True

    # Force bypasses cache.
    forced = triage_challenge(challenge, timeout=15.0, force=True)
    assert forced["cache_hit"] is False

    # Markdown output renders sections.
    md = format_triage_markdown(report)
    assert "# Auto-Triage Summary" in md
    assert "Flag Hints" in md
    assert "hash.txt" in md
    assert (challenge / "artifacts" / "triage" / "summary.json").is_file()
    assert (challenge / "artifacts" / "triage" / "SUMMARY.md").is_file()


def test_triage_web_target_and_unreachable_graceful_error(tmp_path: Path):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"<html><title>Triage Web</title><body><form action='/login'></form></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: N802
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        challenge = _make_challenge(tmp_path, name="web-triage", category="web", target="127.0.0.1", ports=[port])
        report = triage_challenge(challenge, timeout=10.0)
        assert len(report["web_targets"]) == 1
        assert report["web_targets"][0]["status"] == "ok"
    finally:
        httpd.shutdown()
        httpd.server_close()

    # Now port is closed; force rerun must report error gracefully without crashing.
    after = triage_challenge(challenge, timeout=3.0, force=True)
    assert len(after["web_targets"]) == 1
    assert after["web_targets"][0]["status"] == "error"


def test_triage_cli_json_and_markdown(tmp_path: Path, capsys):
    challenge = _make_challenge(tmp_path, name="cli-triage")
    (challenge / "original" / "sample.txt").write_text("just a sample\n", encoding="utf-8")

    rc = cli_main(["-C", str(challenge), "triage"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["schema_version"] == 1
    assert len(parsed["files"]) == 1

    rc_md = cli_main(["-C", str(challenge), "triage", "--markdown"])
    assert rc_md == 0
    md = capsys.readouterr().out
    assert "# Auto-Triage Summary" in md


def test_triage_elf_binary_and_markdown_rendering(tmp_path: Path):
    import shutil
    import subprocess

    challenge = _make_challenge(tmp_path, name="elf-triage", category="pwn")
    elf_path = challenge / "original" / "chall"
    gcc = shutil.which("gcc")
    if gcc:
        src = tmp_path / "c.c"
        src.write_text('#include <stdio.h>\nint main(void){puts("hi");return 0;}\n', encoding="utf-8")
        proc = subprocess.run([gcc, "-O0", "-o", str(elf_path), str(src)], capture_output=True)
        if proc.returncode != 0:
            shutil.copy2("/usr/bin/true", elf_path)
    else:
        shutil.copy2("/usr/bin/true", elf_path)

    report = triage_challenge(challenge, timeout=15.0)
    assert report["files"][0]["kind"] == "elf"
    md = format_triage_markdown(report)
    assert "original/chall" in md
    assert "ELF detected" in md


def test_triage_skips_unconfirmed_web_and_handles_binary_and_empty(tmp_path: Path):
    # Unconfirmed scope & HUMAN_ONLY must not probe web targets.
    unconf = init_challenge(tmp_path, "demo", "unconf", "web", "AI_NATIVE", target="127.0.0.1", ports=[8080], confirm_authorization=False)
    r_unconf = triage_challenge(unconf, timeout=3.0)
    assert r_unconf["web_targets"] == []
    assert r_unconf["recommended_next_steps"]

    # HUMAN_ONLY skips web targets even when confirmed.
    human = init_challenge(tmp_path, "demo", "human", "web", "HUMAN_ONLY", target="127.0.0.1", ports=[8080], confirm_authorization=True)
    assert triage_challenge(human, timeout=3.0)["web_targets"] == []

    # File with NUL bytes gets no text preview.
    bin_ch = _make_challenge(tmp_path, name="bin-preview")
    (bin_ch / "original" / "blob.bin").write_bytes(b"\x00\x01\x02\x03\xff\xfe")
    r_bin = triage_challenge(bin_ch, timeout=10.0)
    assert "text_preview" not in r_bin["files"][0]

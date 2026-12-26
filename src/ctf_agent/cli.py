from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .commands import HANDLERS
from .commands.common import add_challenge_dir
from .errors import CTFError

ROOT = Path(__file__).resolve().parents[2]

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfctl",
        description="Evidence-first AI CTF agent runtime for authorized challenges.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-C",
        "--challenge-dir",
        dest="global_challenge_dir",
        help="Challenge directory containing state.yaml; may appear before the subcommand",
    )
    subparsers = parser.add_subparsers(dest="root_command", required=True)

    # doctor
    doctor = subparsers.add_parser("doctor", help="Check runtime and security tools")
    doctor.add_argument("--json", action="store_true", help="Output JSON")

    # init
    init = subparsers.add_parser("init", help="Initialize a challenge workspace")
    init.add_argument("--event", required=True)
    init.add_argument("--challenge", required=True)
    init.add_argument("--category", required=True, choices=["web", "pwn", "rev", "reverse", "crypto", "forensics", "misc", "osint"])
    init.add_argument("--mode", required=True, choices=["HUMAN_ONLY", "AI_ASSISTED", "AI_NATIVE"])
    init.add_argument("--target", help="Initial authorized host or URL")
    init.add_argument("--port", action="append", type=int, default=[], help="Authorized port; repeatable")
    init.add_argument("--confirm-authorization", action="store_true", help="Confirm that this challenge and AI usage are authorized")
    init.add_argument("--workspace", default=str(ROOT / "workspace"), help="Workspace root")
    init.add_argument("--constraint", action="append", default=[], help="Persistent operator constraint, e.g. no_auto_submit")
    init.add_argument("--no-current", action="store_true", help="Do not make this challenge the current challenge")

    # import operator-supplied files
    import_files = subparsers.add_parser("import-files", help="Copy supplied inputs into original/ and record provenance")
    add_challenge_dir(import_files)
    import_files.add_argument("path", nargs="+", type=Path)
    import_files.add_argument("--no-recon", action="store_true")
    import_files.add_argument("--timeout", type=float, default=60.0)

    # current / challenges / use
    current = subparsers.add_parser("current", help="Show the current challenge")
    current.add_argument("--json", action="store_true", help="Output JSON")

    challenges = subparsers.add_parser("challenges", aliases=["list"], help="List challenges in the workspace")
    challenges.add_argument("--json", action="store_true")

    use = subparsers.add_parser("use", help="Select a challenge by path, EVENT/CHALLENGE, or unique name")
    use.add_argument("selector")
    use.add_argument("--workspace", default=str(ROOT / "workspace"))

    # conversational intake and compact context
    intake = subparsers.add_parser("intake", help="Normalize a natural-language challenge request")
    intake.add_argument("--text", required=True, help="User request; use - to read stdin")
    intake.add_argument("--markdown", action="store_true")

    context = subparsers.add_parser("context", help="Build a compact resumable challenge context")
    add_challenge_dir(context)
    context.add_argument("--markdown", action="store_true")
    context.add_argument("--max-logs", type=int, default=12)

    status = subparsers.add_parser("status", help="Show a concise current-challenge status")
    add_challenge_dir(status)
    status.add_argument("--markdown", action="store_true")

    # triage (Round-0 zero-LLM auto-triage)
    triage = subparsers.add_parser("triage", help="Run zero-LLM parallel triage on original/ inputs and scoped web targets")
    add_challenge_dir(triage)
    triage.add_argument("--timeout", type=float, default=10.0)
    triage.add_argument("--force", action="store_true", help="Ignore cached triage summary")
    triage.add_argument("--markdown", action="store_true", help="Print a compact Markdown summary card")

    # scope
    scope = subparsers.add_parser("scope", help="Manage authorized target scope")
    add_challenge_dir(scope)
    scope_sub = scope.add_subparsers(dest="scope_command", required=True)
    scope_sub.add_parser("show", help="Show scope")
    confirm = scope_sub.add_parser("confirm", help="Confirm authorization")
    confirm.add_argument("--notes")
    add_host = scope_sub.add_parser("add-host", help="Add an authorized host")
    add_host.add_argument("host")
    add_host.add_argument("--port", action="append", type=int, default=[])
    add_host.add_argument("--description")
    check = scope_sub.add_parser("check", help="Check whether a target is in scope")
    check.add_argument("target")
    check.add_argument("--port", type=int)
    allow = scope_sub.add_parser("allow", help="Enable an explicitly authorized capability")
    allow.add_argument("capability", choices=["automation", "exploit", "external-search", "flag-submission"])

    # run
    run = subparsers.add_parser("run", help="Run a command with complete logging")
    add_challenge_dir(run)
    run.add_argument("--tag", required=True)
    run.add_argument("--class", dest="classification", default="general")
    run.add_argument("--network", action="store_true", help="Mark command as network-active and enforce scope")
    run.add_argument("--target", help="Authorized host or URL used for scope checking")
    run.add_argument("--port", type=int, help="Authorized target port used for scope checking")
    run.add_argument("--timeout", type=float)
    run.add_argument("--force", action="store_true", help="Rerun even if an identical command was logged")
    run.add_argument("--quiet", action="store_true")
    run.add_argument("--print-limit", type=int, default=20000)
    run.add_argument("--input-file", type=Path)
    run.add_argument("--cwd", help="Challenge-relative working directory (e.g. work/sub)")
    run.add_argument(
        "--sandbox",
        choices=["none", "auto", "bwrap", "docker"],
        default="none",
        help="Optional isolation sandbox (read-only challenge dir, rw work/, net off unless --network)",
    )
    run.add_argument("--env", action="append", default=[], help="KEY=VALUE; repeatable")
    run.add_argument("command", nargs=argparse.REMAINDER, help="Command after --")

    # tty
    tty = subparsers.add_parser("tty", help="Run an interactive command under script(1)")
    add_challenge_dir(tty)
    tty.add_argument("--tag", required=True)
    tty.add_argument("--class", dest="classification", default="interactive")
    tty.add_argument("--network", action="store_true")
    tty.add_argument("--target")
    tty.add_argument("--port", type=int)
    tty.add_argument("--timeout", type=float)
    tty.add_argument("--cwd", help="Challenge-relative working directory (e.g. work/sub)")
    tty.add_argument("command", nargs=argparse.REMAINDER, help="Command after --")

    # pty (persistent interactive PTY scripted execution)
    pty_parser = subparsers.add_parser("pty", help="Persistent interactive PTY sessions")
    pty_sub = pty_parser.add_subparsers(dest="pty_command", required=True)
    pty_script = pty_sub.add_parser("script", help="Run open -> steps -> close over a real PTY")
    add_challenge_dir(pty_script)
    pty_script.add_argument("--tag", required=True)
    pty_script.add_argument("--class", dest="classification", default="interactive")
    pty_script.add_argument("--network", action="store_true")
    pty_script.add_argument("--target")
    pty_script.add_argument("--port", type=int)
    pty_script.add_argument("--cwd", help="Challenge-relative working directory (e.g. work/sub)")
    pty_script.add_argument("--step", action="append", default=[], help="JSON step object/array or @file; repeatable")
    pty_script.add_argument("--wait-for", default=None, help="Initial prompt regex to wait for after open")
    pty_script.add_argument("--timeout", type=float, default=5.0)
    pty_script.add_argument("--keep-ansi", action="store_true", help="Do not strip ANSI escape sequences")
    pty_script.add_argument("command", nargs=argparse.REMAINDER, help="Command after --")

    # tool
    tool = subparsers.add_parser("tool", help="Run a structured tool adapter")
    tool_sub = tool.add_subparsers(dest="tool_command", required=True)
    http = tool_sub.add_parser("http", help="HTTP request adapter with scope check and artifacts")
    add_challenge_dir(http)
    http.add_argument("url")
    http.add_argument("--method", default="GET")
    http.add_argument("--header", action="append", default=[], help="Header as 'Name: Value'; repeatable")
    http.add_argument("--data")
    http.add_argument("--timeout", type=float, default=15.0)
    http.add_argument("--tag")
    http.add_argument("--session", help="Session id; persists cookies under artifacts/http/sessions")
    http_session = tool_sub.add_parser(
        "http-session",
        help="Inspect or replay a saved HTTP cookie session",
    )
    add_challenge_dir(http_session)
    http_session.add_argument("action", choices=["show", "replay"])
    http_session.add_argument("--session", required=True, help="Session id")
    elf = tool_sub.add_parser("elf", help="ELF/checksec/file/sha256 recon adapter")
    add_challenge_dir(elf)
    elf.add_argument("binary", type=Path)
    elf.add_argument("--timeout", type=float, default=30.0)
    web_inventory = tool_sub.add_parser(
        "web-inventory",
        help="Fetch root, robots.txt, and sitemap.xml with structured HTML parsing",
    )
    add_challenge_dir(web_inventory)
    web_inventory.add_argument("url")
    web_inventory.add_argument("--timeout", type=float, default=15.0)

    nmap = tool_sub.add_parser("nmap", help="Scoped nmap adapter with explicit ports and XML parsing")
    add_challenge_dir(nmap)
    nmap.add_argument("target")
    nmap.add_argument("--port", action="append", type=int, required=True, help="Authorized port; repeatable")
    nmap.add_argument("--no-service", action="store_true", help="Skip version detection")
    nmap.add_argument("--timeout", type=float, default=180.0)

    file_recon = tool_sub.add_parser("file", help="File, hash, strings, and type-specific recon adapter")
    add_challenge_dir(file_recon)
    file_recon.add_argument("path", type=Path)
    file_recon.add_argument("--timeout", type=float, default=60.0)

    ghidra = tool_sub.add_parser("ghidra", help="Ghidra headless analysis and decompilation export")
    add_challenge_dir(ghidra)
    ghidra.add_argument("binary", type=Path)
    ghidra.add_argument("--force", action="store_true")
    ghidra.add_argument("--timeout", type=float, default=600.0)

    hashid = tool_sub.add_parser("hashid", help="Identify a hash (local shape heuristic + hashid)")
    add_challenge_dir(hashid)
    hashid.add_argument("value")
    hashid.add_argument("--timeout", type=float, default=30.0)

    crack = tool_sub.add_parser("crack", help="Crack a local hash with john (default) or hashcat; wordlist required")
    add_challenge_dir(crack)
    crack.add_argument("value", nargs="?", default=None, help="Hash string to crack")
    crack.add_argument("--hash-file", type=Path, default=None, help="John-style hash file instead of --value")
    crack.add_argument("--wordlist", type=Path, required=True, help="Wordlist file (absolute or challenge-relative)")
    crack.add_argument("--tool", choices=["john", "hashcat"], default="john")
    crack.add_argument("--format", dest="format_hint", default=None, help="john --format hint (default: inferred)")
    crack.add_argument("--mode", type=int, default=None, help="hashcat mode (required when not inferable)")
    crack.add_argument("--timeout", type=float, default=600.0)

    exif_tool = tool_sub.add_parser("exif", help="EXIF/metadata tags via exiftool (read-only)")
    add_challenge_dir(exif_tool)
    exif_tool.add_argument("path", type=Path)
    exif_tool.add_argument("--timeout", type=float, default=60.0)

    binwalk_tool = tool_sub.add_parser("binwalk", help="Scan for embedded signatures (binwalk); extraction is explicit")
    add_challenge_dir(binwalk_tool)
    binwalk_tool.add_argument("path", type=Path)
    binwalk_tool.add_argument("--extract", action="store_true", help="Extract to work/extracted/<name>/")
    binwalk_tool.add_argument("--timeout", type=float, default=120.0)

    archive_tool = tool_sub.add_parser("archive", help="List archive members via 7z (read-only)")
    add_challenge_dir(archive_tool)
    archive_tool.add_argument("path", type=Path)
    archive_tool.add_argument("--timeout", type=float, default=60.0)

    zsteg_tool = tool_sub.add_parser("zsteg", help="Detect LSB/extradata stego in PNG/BMP (zsteg)")
    add_challenge_dir(zsteg_tool)
    zsteg_tool.add_argument("path", type=Path)
    zsteg_tool.add_argument("--timeout", type=float, default=120.0)

    pcap_tool = tool_sub.add_parser("pcap", help="Summarize a pcap (capinfos + tshark protocol hierarchy)")
    add_challenge_dir(pcap_tool)
    pcap_tool.add_argument("path", type=Path)
    pcap_tool.add_argument("--timeout", type=float, default=120.0)

    ffuf_tool = tool_sub.add_parser("ffuf", help="Scoped ffuf fuzz; URL (or --data) must contain FUZZ")
    add_challenge_dir(ffuf_tool)
    ffuf_tool.add_argument("url")
    ffuf_tool.add_argument("--wordlist", required=True, help="Wordlist (absolute or challenge-relative)")
    ffuf_tool.add_argument("--method", default="GET")
    ffuf_tool.add_argument("--data", default=None, help="POST body; may contain FUZZ for parameter fuzzing")
    ffuf_tool.add_argument("--match-codes", default="200,204,301,302,307,401,403")
    ffuf_tool.add_argument("--rate", type=int, default=50, help="Requests/second cap (1-5000)")
    ffuf_tool.add_argument("--timeout", type=float, default=120.0)

    sqlmap_tool = tool_sub.add_parser("sqlmap", help="Read-only sqlmap audit; requires --evidence of injection unless --force")
    add_challenge_dir(sqlmap_tool)
    sqlmap_tool.add_argument("url")
    sqlmap_tool.add_argument("--evidence", default=None, help="LOG-*/E-* reference to manual injection evidence")
    sqlmap_tool.add_argument("--level", type=int, default=1, help="sqlmap --level (capped at 3)")
    sqlmap_tool.add_argument("--risk", type=int, default=1, help="sqlmap --risk (capped at 2)")
    sqlmap_tool.add_argument("--force", action="store_true", help="Skip the evidence gate (operator decision)")
    sqlmap_tool.add_argument("--timeout", type=float, default=600.0)

    rop_tool = tool_sub.add_parser("rop", help="List ROP gadgets via ROPgadget (read-only)")
    add_challenge_dir(rop_tool)
    rop_tool.add_argument("binary", type=Path)
    rop_tool.add_argument("--only", default=None, help="ROPgadget --only filter, e.g. 'pop|ret'")
    rop_tool.add_argument("--depth", type=int, default=8)
    rop_tool.add_argument("--max-gadgets", type=int, default=300)
    rop_tool.add_argument("--timeout", type=float, default=120.0)

    imports_tool = tool_sub.add_parser("imports", help="List dynamic imports via readelf --dyn-syms")
    add_challenge_dir(imports_tool)
    imports_tool.add_argument("binary", type=Path)
    imports_tool.add_argument("--timeout", type=float, default=60.0)

    cyclic_tool = tool_sub.add_parser("cyclic", help="Generate a De Bruijn cyclic pattern or look up an offset")
    add_challenge_dir(cyclic_tool)
    cyclic_tool.add_argument("--length", type=int, default=None, help="Pattern length to generate")
    cyclic_tool.add_argument("--lookup", default=None, help="ASCII or 0x... hex value to find offset for")
    cyclic_tool.add_argument("-n", type=int, default=4, help="Subsequence width (2-8)")

    seccomp_tool = tool_sub.add_parser("seccomp", help="Dump seccomp BPF rules via seccomp-tools")
    add_challenge_dir(seccomp_tool)
    seccomp_tool.add_argument("binary", type=Path)
    seccomp_tool.add_argument("--timeout", type=float, default=30.0)

    og_tool = tool_sub.add_parser("one-gadget", help="Find execve one-gadgets in a libc via one_gadget")
    add_challenge_dir(og_tool)
    og_tool.add_argument("libc", type=Path)
    og_tool.add_argument("--level", type=int, default=0)
    og_tool.add_argument("--timeout", type=float, default=60.0)

    pt_tool = tool_sub.add_parser("pwn-template", help="Generate an executable pwntools exploit scaffold in work/ or scripts/")
    add_challenge_dir(pt_tool)
    pt_tool.add_argument("binary", type=Path)
    pt_tool.add_argument("--target", default=None)
    pt_tool.add_argument("--port", type=int, default=None)
    pt_tool.add_argument("--output", default="work/exploit.py")

    cenv_tool = tool_sub.add_parser("crypto-env", help="Probe available crypto Python libraries and CLI tools")
    add_challenge_dir(cenv_tool)

    pstr_tool = tool_sub.add_parser("pcap-streams", help="List TCP/UDP conversations, follow a stream, and optionally export HTTP objects")
    add_challenge_dir(pstr_tool)
    pstr_tool.add_argument("path", type=Path)
    pstr_tool.add_argument("--protocol", choices=["tcp", "udp"], default="tcp")
    pstr_tool.add_argument("--stream", type=int, default=0)
    pstr_tool.add_argument("--export-http", action="store_true", help="Export HTTP objects to work/extracted/")
    pstr_tool.add_argument("--timeout", type=float, default=120.0)

    vol_tool = tool_sub.add_parser("volatility", help="Run read-only Volatility 3 triage plugins on a memory image")
    add_challenge_dir(vol_tool)
    vol_tool.add_argument("image", type=Path)
    vol_tool.add_argument("--plugin", action="append", default=[], help="Volatility 3 plugin; repeatable")
    vol_tool.add_argument("--timeout", type=float, default=180.0)

    browser_tool = tool_sub.add_parser(
        "browser",
        help="Render a scoped URL with optional Playwright + Chromium (SPA/JS/XHR/storage)",
    )
    add_challenge_dir(browser_tool)
    browser_tool.add_argument("url")
    browser_tool.add_argument(
        "--wait-until",
        default="networkidle",
        choices=["load", "domcontentloaded", "networkidle", "commit"],
    )
    browser_tool.add_argument("--wait-for", default=None, help="CSS selector to wait for after navigation")
    browser_tool.add_argument("--eval", dest="eval_js", default=None, help="JavaScript expression/function to evaluate")
    browser_tool.add_argument("--actions", default=None, help="JSON list of actions, or @path/to/actions.json")
    browser_tool.add_argument("--header", action="append", default=[], help="Header as 'Name: Value'; repeatable")
    browser_tool.add_argument("--screenshot", action="store_true", help="Save full-page screenshot under artifacts/browser/")
    browser_tool.add_argument("--no-network", action="store_true", help="Skip capturing XHR/Fetch/document responses")
    browser_tool.add_argument("--timeout", type=float, default=30.0)
    browser_tool.add_argument("--tag", default=None)

    rev_tool = tool_sub.add_parser("rev", help="On-demand reverse engineering queries (r2 / objdump / nm / strings / Ghidra)")
    rev_sub = rev_tool.add_subparsers(dest="rev_command", required=True)
    rev_funcs = rev_sub.add_parser("functions", help="List functions with optional regex filter")
    add_challenge_dir(rev_funcs)
    rev_funcs.add_argument("binary", type=Path)
    rev_funcs.add_argument("--pattern", default=None)
    rev_funcs.add_argument("--limit", type=int, default=100)
    rev_funcs.add_argument("--backend", choices=["auto", "r2", "objdump", "ghidra"], default="auto")
    rev_funcs.add_argument("--timeout", type=float, default=60.0)

    rev_dis = rev_sub.add_parser("disasm", help="Disassemble one function or address window")
    add_challenge_dir(rev_dis)
    rev_dis.add_argument("binary", type=Path)
    rev_dis.add_argument("target")
    rev_dis.add_argument("--max-lines", type=int, default=200)
    rev_dis.add_argument("--backend", choices=["auto", "r2", "objdump"], default="auto")
    rev_dis.add_argument("--timeout", type=float, default=60.0)

    rev_dec = rev_sub.add_parser("decompile", help="Decompile a single function (persistent Ghidra or r2 pseudo-C)")
    add_challenge_dir(rev_dec)
    rev_dec.add_argument("binary", type=Path)
    rev_dec.add_argument("target")
    rev_dec.add_argument("--backend", choices=["auto", "ghidra", "r2", "objdump"], default="auto")
    rev_dec.add_argument("--timeout", type=float, default=300.0)

    rev_xr = rev_sub.add_parser("xrefs", help="Query incoming and outgoing xrefs")
    add_challenge_dir(rev_xr)
    rev_xr.add_argument("binary", type=Path)
    rev_xr.add_argument("target")
    rev_xr.add_argument("--limit", type=int, default=100)
    rev_xr.add_argument("--backend", choices=["auto", "r2", "ghidra"], default="auto")
    rev_xr.add_argument("--timeout", type=float, default=120.0)

    rev_str = rev_sub.add_parser("strings", help="Search strings with optional xrefs")
    add_challenge_dir(rev_str)
    rev_str.add_argument("binary", type=Path)
    rev_str.add_argument("--pattern", default=None)
    rev_str.add_argument("--min-len", type=int, default=4)
    rev_str.add_argument("--limit", type=int, default=100)
    rev_str.add_argument("--with-xrefs", action="store_true")
    rev_str.add_argument("--backend", choices=["auto", "r2", "ghidra"], default="auto")
    rev_str.add_argument("--timeout", type=float, default=60.0)

    # state
    state = subparsers.add_parser("state", help="Inspect or update canonical state")
    add_challenge_dir(state)
    state_sub = state.add_subparsers(dest="state_command", required=True)
    state_sub.add_parser("show", help="Print state.yaml")
    state_sub.add_parser("render", help="Regenerate STATE.md")
    transition = state_sub.add_parser("transition", help="Change challenge status")
    transition.add_argument("status")
    transition.add_argument("--reason", required=True)
    transition.add_argument("--evidence", action="append", default=[])
    fact = state_sub.add_parser("fact", help="Fact operations")
    fact_sub = fact.add_subparsers(dest="fact_command", required=True)
    fact_add = fact_sub.add_parser("add")
    fact_add.add_argument("statement")
    fact_add.add_argument("--evidence", action="append", default=[])
    fact_add.add_argument("--confidence", default="HIGH", choices=["LOW", "MEDIUM", "HIGH"])
    fact_add.add_argument("--classification", default="FACT", choices=["FACT", "INFERENCE", "UNKNOWN"])
    hypothesis = state_sub.add_parser("hypothesis", help="Hypothesis operations")
    hypothesis_sub = hypothesis.add_subparsers(dest="hypothesis_command", required=True)
    hyp_add = hypothesis_sub.add_parser("add")
    hyp_add.add_argument("statement")
    hyp_add.add_argument("--test", required=True)
    hyp_add.add_argument("--expected", required=True)
    hyp_add.add_argument("--confidence", default="MEDIUM", choices=["LOW", "MEDIUM", "HIGH"])
    hyp_add.add_argument("--evidence", action="append", default=[])
    hyp_update = hypothesis_sub.add_parser("update")
    hyp_update.add_argument("id")
    hyp_update.add_argument("--status", required=True, choices=["OPEN", "CONFIRMED", "REJECTED", "INCONCLUSIVE"])
    hyp_update.add_argument("--result", required=True)
    technique = state_sub.add_parser("technique", help="Record successful or failed technique")
    technique.add_argument("technique")
    technique.add_argument("outcome", choices=["successful", "failed"])
    technique.add_argument("--evidence", action="append", default=[])
    technique.add_argument("--classification")
    constraint = state_sub.add_parser("constraint", help="Update persistent operator constraints")
    constraint_sub = constraint.add_subparsers(dest="constraint_command", required=True)
    constraint_set = constraint_sub.add_parser("set", help="Replace constraints")
    constraint_set.add_argument("value", nargs="+")
    constraint_remove = constraint_sub.add_parser("remove", help="Remove one constraint after explicit approval")
    constraint_remove.add_argument("value")
    next_action = state_sub.add_parser("next", help="Set current objective and next action")
    next_action.add_argument("next")
    next_action.add_argument("--objective")

    # evidence
    evidence = subparsers.add_parser("evidence", help="Evidence ledger operations")
    add_challenge_dir(evidence)
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    evidence_sub.add_parser("show")
    evidence_add = evidence_sub.add_parser("add")
    evidence_add.add_argument("--source", required=True)
    evidence_add.add_argument("--observation", required=True)
    evidence_add.add_argument("--meaning", required=True)
    evidence_add.add_argument("--confidence", default="HIGH", choices=["LOW", "MEDIUM", "HIGH"])
    evidence_add.add_argument("--classification", default="FACT", choices=["FACT", "INFERENCE", "HYPOTHESIS", "UNKNOWN"])

    # flag
    flag = subparsers.add_parser("flag", help="Flag lifecycle operations")
    add_challenge_dir(flag)
    flag_sub = flag.add_subparsers(dest="flag_command", required=True)
    flag_detect_parser = flag_sub.add_parser("detect", help="Detect flag-shaped strings in evidence")
    flag_detect_parser.add_argument("--pattern")
    flag_detect_parser.add_argument("--limit", type=int, default=100)
    flag_detect_parser.add_argument("--json", action="store_true")
    flag_candidate_parser = flag_sub.add_parser("candidate", help="Record a candidate flag")
    flag_candidate_parser.add_argument("--value", required=True)
    flag_candidate_parser.add_argument("--source", required=True)
    flag_candidate_parser.add_argument("--command")
    flag_candidate_parser.add_argument("--pattern")
    flag_verify_parser = flag_sub.add_parser("verify", help="Reproduce a solver and compare output")
    flag_verify_parser.add_argument("--replay", required=True)
    flag_verify_parser.add_argument("--runs", type=int, default=2)
    flag_verify_parser.add_argument("--expected")
    flag_verify_parser.add_argument("--pattern")
    flag_verify_parser.add_argument("--timeout", type=float)
    flag_verify_parser.add_argument("--network", action="store_true", help="Replay contacts a remote target")
    flag_verify_parser.add_argument("--target", help="Authorized replay target host or URL")
    flag_verify_parser.add_argument("--port", type=int, help="Authorized replay target port")
    flag_submit_parser = flag_sub.add_parser("submit", help="Submit a flag to an authorized CTFd-compatible API")
    flag_submit_parser.add_argument("--url", required=True)
    flag_submit_parser.add_argument("--token-env", default="CTFD_TOKEN")
    flag_submit_parser.add_argument("--challenge-id", type=int, required=True)
    flag_submit_parser.add_argument("--value")
    flag_submit_parser.add_argument("--yes", action="store_true", help="Actually submit; default is dry-run")

    # logs: summary and archival
    logs = subparsers.add_parser("logs", help="Inspect and archive challenge logs")
    add_challenge_dir(logs)
    logs_sub = logs.add_subparsers(dest="logs_command", required=True)
    logs_sub.add_parser("summary", help="Summarize logs by tag/class and size")
    logs_archive = logs_sub.add_parser("archive", help="Archive unreferenced logs into logs/archive/")
    logs_archive.add_argument("--dry-run", action="store_true", help="Preview without moving files")

    # handoff / merge / report
    handoff_parser = subparsers.add_parser("handoff", help="Generate a specialist handoff")
    add_challenge_dir(handoff_parser)
    handoff_parser.add_argument("agent")
    handoff_parser.add_argument("--objective", required=True)
    handoff_parser.add_argument("--input", action="append", required=True)
    handoff_parser.add_argument("--constraint", action="append", default=[])
    merge = subparsers.add_parser("merge-result", help="Merge a specialist JSON result into state")
    add_challenge_dir(merge)
    merge.add_argument("result", type=Path)
    report = subparsers.add_parser("report", help="Report operations")
    add_challenge_dir(report)
    report_sub = report.add_subparsers(dest="report_command", required=True)
    final = report_sub.add_parser("final", help="Generate final solve report")
    final.add_argument("--root-cause", required=True)
    final.add_argument("--attack-path", action="append", required=True)
    final.add_argument("--exploit", required=True)
    final.add_argument("--verification", required=True)
    final.add_argument("--lesson", action="append", default=[])
    final.add_argument("--output", type=Path)

    # capability benchmark
    bench = subparsers.add_parser("bench", help="Run the capability benchmark suite (synthetic challenges)")
    bench.add_argument("--suite", type=Path, default=None, help="Suite root (default: bench/challenges)")
    bench.add_argument("--out", type=Path, default=None, help="Results root (default: bench/results)")
    bench.add_argument("--only", default=None, help="Run a single challenge id")
    bench.add_argument("--timeout", type=float, default=180.0, help="Per-challenge driver timeout")
    bench.add_argument(
        "--driver",
        choices=["script", "solver"],
        default="script",
        help="script = bundled solve.py; solver = solve-loop engine (needs a model backend)",
    )
    bench.add_argument("--backend", choices=["auto", "codex", "claude", "gemini"], default="auto")
    bench.add_argument("--max-rounds", type=int, default=8)
    bench.add_argument("--parallel", type=int, default=1, help="Run suite challenges concurrently")

    # solve loop
    solve = subparsers.add_parser("solve", help="Run the autonomous solve loop against the current challenge")
    add_challenge_dir(solve)
    solve.add_argument("--backend", choices=["auto", "codex", "claude", "gemini"], default="auto")
    solve.add_argument("--max-rounds", type=int, default=20)
    solve.add_argument("--max-actions", type=int, default=5)
    solve.add_argument("--idle-limit", type=int, default=4, help="Consecutive idle rounds before STUCK")
    solve.add_argument("--action-timeout", type=float, default=120.0)
    solve.add_argument("--model-timeout", type=float, default=300.0)
    solve.add_argument("--flag-regex", default=None, help="Custom regex for event flag prefix/format")
    solve.add_argument("--require-confirmation", action="store_true", help="Only treat explicit flag_candidate as SOLVED")
    solve.add_argument("--no-triage", action="store_true", help="Skip Round-0 auto-triage before solving")

    # platform bridge
    platform = subparsers.add_parser("platform", help="CTF platform bridge (CTFd)")
    platform_sub = platform.add_subparsers(dest="platform_tool", required=True)
    ctfd = platform_sub.add_parser("ctfd", help="CTFd operations")
    ctfd_sub = ctfd.add_subparsers(dest="ctfd_command", required=True)
    ctfd_list = ctfd_sub.add_parser("list", help="List challenges on the CTFd instance")
    ctfd_list.add_argument("--url", required=True)
    ctfd_list.add_argument("--token-env", default="CTFD_TOKEN")
    ctfd_pull = ctfd_sub.add_parser("pull", help="Pull challenges into the workspace (attachments + no_auto_submit)")
    ctfd_pull.add_argument("--url", required=True)
    ctfd_pull.add_argument("--token-env", default="CTFD_TOKEN")
    ctfd_pull.add_argument("--event", required=True)
    ctfd_pull.add_argument("--category", default=None)
    ctfd_pull.add_argument("--workspace", default=None)
    ctfd_pull.add_argument("--max", type=int, default=50)
    ctfd_pull.add_argument("--no-attachments", action="store_true")

    # trajectory export
    trajectory = subparsers.add_parser("trajectory", help="Export a challenge trajectory (CSAW-style)")
    trajectory_sub = trajectory.add_subparsers(dest="trajectory_command", required=True)
    trajectory_export = trajectory_sub.add_parser("export", help="Write reports/trajectory-<name>.json and .md")
    add_challenge_dir(trajectory_export)

    # race: multiple backends on one challenge
    race = subparsers.add_parser("race", help="Race multiple model backends on one challenge (first SOLVED wins)")
    add_challenge_dir(race)
    race.add_argument("--backends", default="auto", help="Comma-separated codex,claude,gemini, or auto")
    race.add_argument("--rounds", type=int, default=6, help="Per-backend max rounds")
    race.add_argument("--idle-limit", type=int, default=4)
    race.add_argument("--action-timeout", type=float, default=120.0)
    race.add_argument("--model-timeout", type=float, default=300.0)
    race.add_argument("--flag-regex", default=None)
    race.add_argument("--require-confirmation", action="store_true")

    # knowledge ledger
    knowledge = subparsers.add_parser("knowledge", help="Cross-challenge knowledge ledger and review (Phase G)")
    knowledge_sub = knowledge.add_subparsers(dest="knowledge_command", required=True)
    knowledge_add = knowledge_sub.add_parser("add", help="Add an evidence-backed lesson")
    add_challenge_dir(knowledge_add)
    knowledge_add.add_argument("--category", required=True)
    knowledge_add.add_argument("--technique", required=True)
    knowledge_add.add_argument("--trigger", required=True)
    knowledge_add.add_argument("--conclusion", required=True)
    knowledge_add.add_argument("--outcome", choices=["successful", "failed"], required=True)
    knowledge_add.add_argument("--evidence", action="append", required=True, help="LOG-*/E-* reference; repeatable")
    knowledge_list = knowledge_sub.add_parser("list", help="List ledger entries")
    knowledge_list.add_argument("--workspace", default=None)
    knowledge_list.add_argument("--category", default=None)
    knowledge_list.add_argument("--outcome", choices=["successful", "failed"], default=None)
    knowledge_propose = knowledge_sub.add_parser("propose", help="Propose entries from recorded challenge techniques")
    knowledge_propose.add_argument("--workspace", default=None)
    knowledge_review = knowledge_sub.add_parser("review", help="Generate a post-solve review markdown")
    add_challenge_dir(knowledge_review)
    knowledge_stats = knowledge_sub.add_parser("stats", help="Ledger statistics and flag-content scan")
    knowledge_stats.add_argument("--workspace", default=None)

    # sync agents
    sync = subparsers.add_parser("sync-agents", help="Generate Claude Code and Codex agent files")
    sync.add_argument("--install-codex", action="store_true", help="Also install skills into ~/.codex/skills")

    # zero-dependency stdio MCP server
    mcp = subparsers.add_parser("mcp", help="Run zero-dependency stdio JSON-RPC 2.0 MCP server")
    add_challenge_dir(mcp)
    mcp.add_argument("--list-tools", action="store_true", help="Print MCP tool schemas and exit")

    return parser



def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        handler = HANDLERS.get(args.root_command)
        if handler is None:
            raise CTFError(f"Unhandled command: {args.root_command}")
        return int(handler(args) or 0)
    except CTFError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

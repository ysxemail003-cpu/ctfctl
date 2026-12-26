"""tool adapter commands (http/session/nmap/web-inventory/file/elf/ghidra/crypto/forensics/web/pwn/browser/rev)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..adapters import browser as browser_adapter
from ..adapters import crypto as crypto_adapter
from ..adapters import elf as elf_adapter
from ..adapters import forensics as forensics_adapter
from ..adapters import ghidra as ghidra_adapter
from ..adapters import http as http_adapter
from ..adapters import nmap as nmap_adapter
from ..adapters import pwn as pwn_adapter
from ..adapters import recon as recon_adapter
from ..adapters import rev as rev_adapter
from ..adapters import web as web_adapter
from ..challenge import find_challenge_dir
from ..errors import CTFError
from .common import challenge_dir_arg, json_print, parse_header


def dispatch_tool(challenge_dir: Path, args: Any) -> Any:
    """Thread-safe, stdout-free dispatch for parsed ``ctfctl tool`` arguments."""
    if args.tool_command == "http":
        headers = dict(parse_header(item) for item in args.header)
        return http_adapter.request(
            challenge_dir,
            url=args.url,
            method=args.method,
            headers=headers,
            data=args.data,
            timeout=args.timeout,
            tag=args.tag,
            session=getattr(args, "session", None),
        )
    if args.tool_command == "http-session":
        if args.action == "show":
            return http_adapter.session_info(challenge_dir, args.session)
        return http_adapter.replay_session(challenge_dir, args.session)
    if args.tool_command == "nmap":
        return nmap_adapter.scan(
            challenge_dir,
            args.target,
            args.port,
            not args.no_service,
            args.timeout,
        )
    if args.tool_command == "web-inventory":
        return http_adapter.inventory(challenge_dir, args.url, args.timeout)
    if args.tool_command == "file":
        return recon_adapter.file_recon(challenge_dir, args.path, args.timeout)
    if args.tool_command == "elf":
        return elf_adapter.recon(challenge_dir, args.binary, args.timeout)
    if args.tool_command == "ghidra":
        return ghidra_adapter.export(challenge_dir, args.binary, args.force, args.timeout)
    if args.tool_command == "hashid":
        return crypto_adapter.identify_hash(challenge_dir, args.value, args.timeout)
    if args.tool_command == "crack":
        return crypto_adapter.crack_hash(
            challenge_dir,
            value=args.value,
            hash_file=args.hash_file,
            wordlist=args.wordlist,
            tool=args.tool,
            timeout=args.timeout,
            format_hint=args.format_hint,
            mode=args.mode,
        )
    if args.tool_command == "exif":
        return forensics_adapter.exif(challenge_dir, args.path, args.timeout)
    if args.tool_command == "binwalk":
        return forensics_adapter.binwalk_scan(challenge_dir, args.path, args.extract, args.timeout)
    if args.tool_command == "archive":
        return forensics_adapter.archive_list(challenge_dir, args.path, args.timeout)
    if args.tool_command == "zsteg":
        return forensics_adapter.zsteg_detect(challenge_dir, args.path, args.timeout)
    if args.tool_command == "pcap":
        return forensics_adapter.pcap_summary(challenge_dir, args.path, args.timeout)
    if args.tool_command == "ffuf":
        return web_adapter.ffuf_scan(
            challenge_dir,
            args.url,
            args.wordlist,
            method=args.method,
            data=args.data,
            match_codes=args.match_codes,
            rate=args.rate,
            timeout=args.timeout,
        )
    if args.tool_command == "sqlmap":
        return web_adapter.sqlmap_audit(
            challenge_dir,
            args.url,
            evidence_ref=args.evidence,
            level=args.level,
            risk=args.risk,
            timeout=args.timeout,
            force=args.force,
        )
    if args.tool_command == "rop":
        return pwn_adapter.rop_gadgets(
            challenge_dir,
            args.binary,
            only=args.only,
            depth=args.depth,
            max_gadgets=args.max_gadgets,
            timeout=args.timeout,
        )
    if args.tool_command == "imports":
        return pwn_adapter.dyn_imports(challenge_dir, args.binary, args.timeout)
    if args.tool_command == "cyclic":
        return pwn_adapter.cyclic_pattern(challenge_dir, length=args.length, lookup=args.lookup, n=args.n)
    if args.tool_command == "seccomp":
        return pwn_adapter.seccomp_dump(challenge_dir, args.binary, args.timeout)
    if args.tool_command == "one-gadget":
        return pwn_adapter.one_gadgets(challenge_dir, args.libc, level=args.level, timeout=args.timeout)
    if args.tool_command == "pwn-template":
        return pwn_adapter.pwn_template(
            challenge_dir,
            args.binary,
            target=args.target,
            port=args.port,
            output=args.output,
        )
    if args.tool_command == "crypto-env":
        return crypto_adapter.crypto_env()
    if args.tool_command == "pcap-streams":
        return forensics_adapter.pcap_streams(
            challenge_dir,
            args.path,
            protocol=args.protocol,
            stream_index=args.stream,
            export_http=args.export_http,
            timeout=args.timeout,
        )
    if args.tool_command == "volatility":
        plugins = list(args.plugin) if getattr(args, "plugin", None) else None
        return forensics_adapter.volatility_triage(
            challenge_dir,
            args.image,
            plugins=plugins,
            timeout=args.timeout,
        )
    if args.tool_command == "browser":
        headers = dict(parse_header(item) for item in args.header)
        actions = None
        if args.actions:
            raw = args.actions
            if raw.startswith("@"):
                raw = Path(raw[1:]).read_text(encoding="utf-8")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CTFError(f"Invalid --actions JSON: {exc}") from exc
            if not isinstance(parsed, list):
                raise CTFError("--actions must be a JSON array of action objects.")
            actions = parsed
        return browser_adapter.browse(
            challenge_dir,
            url=args.url,
            actions=actions,
            wait_until=args.wait_until,
            wait_for=args.wait_for,
            eval_js=args.eval_js,
            headers=headers,
            screenshot=args.screenshot,
            capture_network=not args.no_network,
            timeout=args.timeout,
            tag=args.tag,
        )
    if args.tool_command == "rev":
        if args.rev_command == "functions":
            return rev_adapter.rev_functions(
                challenge_dir,
                args.binary,
                pattern=args.pattern,
                limit=args.limit,
                backend=args.backend,
                timeout=args.timeout,
            )
        if args.rev_command == "disasm":
            return rev_adapter.rev_disasm(
                challenge_dir,
                args.binary,
                args.target,
                backend=args.backend,
                max_lines=args.max_lines,
                timeout=args.timeout,
            )
        if args.rev_command == "decompile":
            return rev_adapter.rev_decompile(
                challenge_dir,
                args.binary,
                args.target,
                backend=args.backend,
                timeout=args.timeout,
            )
        if args.rev_command == "xrefs":
            return rev_adapter.rev_xrefs(
                challenge_dir,
                args.binary,
                args.target,
                backend=args.backend,
                limit=args.limit,
                timeout=args.timeout,
            )
        if args.rev_command == "strings":
            return rev_adapter.rev_strings(
                challenge_dir,
                args.binary,
                pattern=args.pattern,
                min_len=args.min_len,
                limit=args.limit,
                with_xrefs=args.with_xrefs,
                backend=args.backend,
                timeout=args.timeout,
            )
        raise CTFError(f"Unhandled rev subcommand: {args.rev_command}")
    raise CTFError(f"Unhandled tool subcommand: {args.tool_command}")


def _handle_tool(args) -> int:
    challenge_dir = find_challenge_dir(challenge_dir_arg(args))
    json_print(dispatch_tool(challenge_dir, args))
    return 0


HANDLERS = {"tool": _handle_tool}

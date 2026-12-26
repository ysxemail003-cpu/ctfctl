"""pty command handler (persistent interactive PTY scripted execution)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..challenge import find_challenge_dir
from ..errors import CTFError
from ..pty_session import PTYSessionManager
from .common import challenge_dir_arg, command_rest, json_print


def _parse_steps(raw_steps: list[str]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for raw in raw_steps:
        text = raw
        if raw.startswith("@"):
            text = Path(raw[1:]).read_text(encoding="utf-8")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CTFError(f"Invalid --step JSON: {exc}") from exc
        if isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    raise CTFError("--step JSON array entries must be objects.")
                steps.append(item)
        elif isinstance(parsed, dict):
            steps.append(parsed)
        else:
            raise CTFError("--step JSON must be an object or array of objects.")
    return steps


def _handle_pty(args) -> int:
    challenge_dir = find_challenge_dir(challenge_dir_arg(args))
    if args.pty_command == "script":
        command = command_rest(args)
        steps = _parse_steps(list(getattr(args, "step", []) or []))
        manager = PTYSessionManager()
        result = manager.run_script(
            challenge_dir,
            command,
            tag=args.tag,
            steps=steps,
            classification=args.classification,
            network=args.network,
            target=args.target,
            port=args.port,
            cwd_subdir=args.cwd,
            wait_for=args.wait_for,
            wait_timeout=args.timeout,
            strip_ansi=not args.keep_ansi,
        )
        json_print(result)
        return 0
    raise CTFError(f"Unhandled pty subcommand: {args.pty_command}")


HANDLERS = {"pty": _handle_pty}

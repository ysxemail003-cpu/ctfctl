"""triage command handler (Round-0 zero-LLM auto-triage)."""
from __future__ import annotations

from ..challenge import find_challenge_dir
from ..triage import format_triage_markdown, triage_challenge
from .common import challenge_dir_arg, json_print


def _handle_triage(args) -> int:
    challenge_dir = find_challenge_dir(challenge_dir_arg(args))
    report = triage_challenge(
        challenge_dir,
        timeout=args.timeout,
        force=args.force,
    )
    if args.markdown:
        print(format_triage_markdown(report), end="")
    else:
        json_print(report)
    return 0


HANDLERS = {"triage": _handle_triage}

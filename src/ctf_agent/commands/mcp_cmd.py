"""mcp command handler (zero-dependency stdio MCP server)."""
from __future__ import annotations

from pathlib import Path

from ..mcp_server import TOOL_SPECS, serve_stdio
from .common import challenge_dir_arg, json_print


def _handle_mcp(args) -> int:
    if args.list_tools:
        json_print(TOOL_SPECS)
        return 0
    raw_dir = challenge_dir_arg(args)
    default_dir = Path(raw_dir).resolve() if raw_dir else None
    return serve_stdio(default_challenge_dir=default_dir)


HANDLERS = {"mcp": _handle_mcp}

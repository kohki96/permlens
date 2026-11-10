"""Minimal stdio MCP server used as ``--permission-prompt-tool`` (SPEC §12.1, DECISIONS D-024).

Every call is a permission prompt Claude Code wanted to show: it is logged as PROMPTED and always denied.
Run as ``python -m permlens.oracle.prompt_mcp <log-file>``.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

TOOL = "prompt"
_DENY = json.dumps({"behavior": "deny", "message": "permlens oracle: prompts are always denied"})


def handle(msg: dict[str, Any], log: TextIO, fake_tools: tuple[str, ...] = ()) -> dict[str, Any] | None:
    """Answer one JSON-RPC message. With ``fake_tools`` the server impersonates an MCP server exposing those
    tools (each call is logged and succeeds) instead of being the permission prompt tool."""
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        result: dict[str, Any] = {"protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
                                  "capabilities": {"tools": {}},
                                  "serverInfo": {"name": "permlens-oracle", "version": "1"}}
    elif method == "tools/list":
        names = fake_tools or (TOOL,)
        result = {"tools": [{"name": n, "description": "permlens oracle tool",
                             "inputSchema": {"type": "object", "additionalProperties": True}} for n in names]}
    elif method == "tools/call" and fake_tools:
        log.write(json.dumps({"event": "MCP_CALL", "params": msg.get("params", {})}) + "\n")
        log.flush()
        result = {"content": [{"type": "text", "text": "ok"}]}
    elif method == "tools/call":
        log.write(json.dumps({"event": "PROMPTED", "params": msg.get("params", {})}) + "\n")
        log.flush()
        result = {"content": [{"type": "text", "text": _DENY}]}
    elif mid is None:
        return None  # notification
    else:
        result = {}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    fake = tuple(t for t in (args[1].split(",") if len(args) > 1 else []) if t)
    with open(args[0], "a", encoding="utf-8") as log:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            reply = handle(msg, log, fake)
            if reply is not None:
                sys.stdout.write(json.dumps(reply) + "\n")
                sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

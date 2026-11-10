"""MCP tool name rules (SPEC §8.5)."""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache


def is_mcp(name: str) -> bool:
    return name.startswith("mcp__")


@lru_cache(maxsize=2048)
def _glob(pattern: str) -> re.Pattern[str]:
    return re.compile(fnmatch.translate(pattern))


def allow_glob_ok(tool: str) -> bool:
    """Allow rules may only use a glob after ``mcp__<server>__`` (SPEC §8.1-4)."""
    if "*" not in tool:
        return True
    if not is_mcp(tool):
        return False
    parts = tool.split("__", 2)
    return len(parts) == 3 and "*" not in parts[1] and parts[1] != ""


def mcp_rule_matches(rule_tool: str, tool: str) -> bool:
    """``mcp__s`` and ``mcp__s__*`` match the whole server; globs anywhere (deny/ask)."""
    if not is_mcp(tool):
        return False
    if "*" in rule_tool:
        return _glob(rule_tool).match(tool) is not None
    if rule_tool.count("__") == 1:
        return tool == rule_tool or tool.startswith(rule_tool + "__")
    return tool == rule_tool

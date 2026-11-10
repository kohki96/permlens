"""Subagent definitions: ``.claude/agents/*.md`` (SPEC §6)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from permlens.core.model import McpServer, Mode, Scope, Subagent
from permlens.loaders.claude_code._util import (
    IssueSink,
    TextFile,
    as_str,
    file_source,
    split_frontmatter,
    split_tool_list,
)
from permlens.loaders.claude_code.hooks import parse_hooks
from permlens.loaders.claude_code.mcp import parse_server

MODE_NAMES: dict[str, Mode] = {m.value: m for m in Mode}


def parse_mode(value: object) -> Mode | None:
    return MODE_NAMES.get(value) if isinstance(value, str) else None


def _agent_mcp(value: object, tf: TextFile, scope: Scope, shipped: bool) -> tuple[McpServer, ...]:
    out: list[McpServer] = []
    items: list[tuple[str, object]] = []
    if isinstance(value, dict):
        items = [(str(k), v) for k, v in value.items()]
    elif isinstance(value, list):
        for i, entry in enumerate(value):
            if isinstance(entry, str):
                items.append((entry, {"type": "reference"}))
            elif isinstance(entry, dict):
                items.extend((str(k), v) for k, v in entry.items())
            else:
                items.append((f"#{i}", {}))
    for name, spec in items:
        server = parse_server(name, spec, tf, scope, shipped, f"frontmatter/mcpServers/{name}")
        if server is not None:
            out.append(server)
    return tuple(out)


def load_agent(tf: TextFile, scope: Scope, shipped: bool, sink: IssueSink) -> Subagent | None:
    fm = split_frontmatter(tf, scope, shipped, sink)
    if fm is None:
        return None
    fm_any: dict[str, Any] = fm
    name = as_str(fm_any.get("name")) or Path(tf.path).stem
    tools_raw = fm_any.get("tools")
    hooks = parse_hooks(fm_any["hooks"], tf, scope, shipped, sink, "frontmatter/hooks") if "hooks" in fm else []
    return Subagent(
        name=name,
        description=as_str(fm_any.get("description")),
        tools=None if tools_raw is None else split_tool_list(tools_raw),
        disallowed_tools=split_tool_list(fm_any.get("disallowedTools")),
        permission_mode=parse_mode(fm_any.get("permissionMode")),
        skills=split_tool_list(fm_any.get("skills")),
        mcp_servers=_agent_mcp(fm_any.get("mcpServers"), tf, scope, shipped),
        hooks=tuple(hooks),
        raw=dict(fm_any),
        source=file_source(scope, tf.path, shipped, "frontmatter", 1),
    )

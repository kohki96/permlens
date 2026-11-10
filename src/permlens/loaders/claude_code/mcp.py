"""MCP server definitions (.mcp.json, ~/.claude.json, managed MCP, agent front matter)."""

from __future__ import annotations

from permlens.core.model import McpServer, Scope
from permlens.loaders.claude_code._util import IssueSink, TextFile, file_source, line_of


def parse_server(
    name: str, spec: object, tf: TextFile, scope: Scope, repo_shipped: bool, pointer: str
) -> McpServer | None:
    if not isinstance(spec, dict):
        return None
    url = spec.get("url")
    command = spec.get("command")
    transport = spec.get("type") or spec.get("transport") or ("http" if url and not command else "stdio")
    raw_args = spec.get("args") or []
    args = tuple(str(a) for a in raw_args) if isinstance(raw_args, list) else ()
    env = spec.get("env") or {}
    env_keys = tuple(sorted(str(k) for k in env)) if isinstance(env, dict) else ()
    src = file_source(scope, tf.path, repo_shipped, pointer, line_of(tf.text, name))
    return McpServer(
        name=name,
        transport=str(transport),
        command=command if isinstance(command, str) else None,
        args=args,
        url=url if isinstance(url, str) else None,
        env_keys=env_keys,
        source=src,
    )


def parse_servers(
    value: object, tf: TextFile, scope: Scope, repo_shipped: bool, sink: IssueSink, base: str
) -> list[McpServer]:
    out: list[McpServer] = []
    if value is None:
        return out
    if not isinstance(value, dict):
        sink.add("bad_value", "'mcpServers' is not an object", file_source(scope, tf.path, repo_shipped, base))
        return out
    for name, spec in value.items():
        server = parse_server(str(name), spec, tf, scope, repo_shipped, f"{base}/{name}")
        if server is not None:
            out.append(server)
    return out

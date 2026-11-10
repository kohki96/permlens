"""Hook definitions (settings ``hooks`` and agent/skill front matter ``hooks``)."""

from __future__ import annotations

from permlens.core.model import Hook, Scope
from permlens.loaders.claude_code._util import IssueSink, TextFile, file_source, line_of


def parse_hooks(
    value: object, tf: TextFile, scope: Scope, repo_shipped: bool, sink: IssueSink, base: str
) -> list[Hook]:
    """Parse ``{Event: [{matcher, hooks: [{type, command}]}]}``. Unknown shapes become LoadIssues."""
    out: list[Hook] = []
    if not isinstance(value, dict):
        sink.add("bad_value", "'hooks' is not an object", file_source(scope, tf.path, repo_shipped, base))
        return out
    for event, groups in value.items():
        if not isinstance(groups, list):
            continue
        for gi, group in enumerate(groups):
            if not isinstance(group, dict):
                continue
            matcher = group.get("matcher")
            matcher_s = matcher if isinstance(matcher, str) and matcher != "" else None
            for hi, h in enumerate(group.get("hooks") or []):
                if not isinstance(h, dict):
                    continue
                kind = h.get("type", "command")
                command = h.get("command") or h.get("url") or h.get("prompt") or ""
                if not isinstance(command, str):
                    command = str(command)
                if kind != "command":
                    command = f"[{kind}] {command}"
                pointer = f"{base}/{event}/{gi}/hooks/{hi}"
                src = file_source(scope, tf.path, repo_shipped, pointer, line_of(tf.text, command or event))
                out.append(Hook(event=str(event), matcher=matcher_s, command=command, source=src))
    return out

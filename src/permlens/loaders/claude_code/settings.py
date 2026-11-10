"""settings.json family (SPEC §6): permission rules, settings, hooks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from permlens.core.model import Hook, Rule, RuleEffect, Scope, Setting, Source
from permlens.loaders.claude_code._util import IssueSink, TextFile, file_source, line_of, parse_rule
from permlens.loaders.claude_code.hooks import parse_hooks

# Sub-trees whose individual keys are recorded as dotted settings so L1 can reason about them.
_EXPANDED = ("permissions", "sandbox")


@dataclass
class SettingsFile:
    rules: list[Rule] = field(default_factory=list)
    settings: list[Setting] = field(default_factory=list)
    hooks: list[Hook] = field(default_factory=list)


def _flatten(prefix: str, value: object, out: list[tuple[str, object]]) -> None:
    out.append((prefix, value))
    if isinstance(value, dict):
        for k, v in value.items():
            _flatten(f"{prefix}.{k}", v, out)


def load_settings(
    data: dict[str, Any], tf: TextFile, scope: Scope, repo_shipped: bool, sink: IssueSink
) -> SettingsFile:
    result = SettingsFile()

    def src(pointer: str, literal: object) -> Source:
        return file_source(scope, tf.path, repo_shipped, pointer, line_of(tf.text, literal))

    for key, value in data.items():
        if key in _EXPANDED and isinstance(value, dict):
            pairs: list[tuple[str, object]] = []
            _flatten(key, value, pairs)
            for dotted, v in pairs:
                leaf = dotted.rsplit(".", 1)[-1]
                result.settings.append(Setting(dotted, v, src("/" + dotted.replace(".", "/"), leaf)))
        else:
            result.settings.append(Setting(key, value, src("/" + key, key)))

    perms = data.get("permissions")
    if perms is not None and not isinstance(perms, dict):
        sink.add("bad_value", "'permissions' is not an object", src("/permissions", "permissions"))
        perms = None
    for effect in RuleEffect:
        entries = (perms or {}).get(effect.value)
        if entries is None:
            continue
        if not isinstance(entries, list):
            sink.add("bad_value", f"permissions.{effect.value} is not an array", src("", effect.value))
            continue
        for i, raw in enumerate(entries):
            pointer = f"/permissions/{effect.value}/{i}"
            if not isinstance(raw, str):
                sink.add("bad_rule", f"rule is not a string: {raw!r}", src(pointer, ""))
                continue
            rule = parse_rule(raw, effect, src(pointer, raw))
            if rule is None:
                sink.add("bad_rule", f"cannot parse permission rule {raw!r}", src(pointer, raw))
                continue
            result.rules.append(rule)

    if "hooks" in data:
        result.hooks.extend(parse_hooks(data["hooks"], tf, scope, repo_shipped, sink, "/hooks"))
    return result

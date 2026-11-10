"""Build Workspaces directly from rule strings (no files) for fast unit and property tests."""

from __future__ import annotations

from collections.abc import Iterable

from permlens.core.model import (
    Principal,
    RuleEffect,
    SandboxConfig,
    Scenario,
    Scope,
    Setting,
    Source,
    Workspace,
)
from permlens.loaders.claude_code._util import parse_rule

ROOT = "/repo"
HOME = "/home/u"


def src(scope: Scope = Scope.USER, path: str = "") -> Source:
    default = f"{HOME}/.claude/settings.json" if scope is Scope.USER else f"{ROOT}/.claude/settings.json"
    return Source(scope, path or default, "", 1, scope is Scope.PROJECT)


def ws(
    allow: Iterable[str] = (),
    ask: Iterable[str] = (),
    deny: Iterable[str] = (),
    scope: Scope = Scope.USER,
    settings: dict[str, object] | None = None,
    sandbox: SandboxConfig | None = None,
    **kw: object,
) -> Workspace:
    rules = []
    for effect, items in ((RuleEffect.ALLOW, allow), (RuleEffect.ASK, ask), (RuleEffect.DENY, deny)):
        for raw in items:
            r = parse_rule(raw, effect, src(scope))
            assert r is not None, raw
            rules.append(r)
    sets = tuple(Setting(k, v, src(scope)) for k, v in (settings or {}).items())
    base: dict[str, object] = dict(
        root=ROOT, home=HOME, rules=tuple(rules), settings=sets, hooks=(), mcp_servers=(),
        sandbox=sandbox or SandboxConfig(), subagents=(), skills=(), additional_dirs=(), issues=(),
    )
    base.update(kw)
    return Workspace(**base)  # type: ignore[arg-type]


def scen(mode: object = "default", surface: str = "cli", trusted: bool = True) -> Scenario:
    from permlens.core.model import Mode, Surface

    return Scenario(Principal.session(), Mode(mode), Surface(surface), trusted)

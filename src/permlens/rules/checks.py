"""Declarative detection checks (SPEC §11.3). Each check turns analysis results into ``Draft`` findings.

M4 rules: PL-L001, PL-L002, PL-P001, PL-P002, PL-P003, PL-P007, PL-P008, PL-P009, PL-P010.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from permlens import kb
from permlens.core.classify.classify import Classification
from permlens.core.model import (
    Capability,
    Effect,
    LoadIssue,
    Principal,
    Rule,
    RuleEffect,
    Scenario,
    Severity,
    Verdict,
    Workspace,
)
from permlens.core.semantics import bash_match
from permlens.core.semantics.modes import ignored_mode_settings
from permlens.core.semantics.profile import Profile
from permlens.core.semantics.rules import EffectiveRules
from permlens.rules.base import Draft, adjust, base_severity

_ABS_LOOKING = re.compile(r"^/(Users|home|etc|var|tmp|opt|usr|private|Volumes|root|mnt|srv|System|Library|proc)(/|$)")
_SEV_ORDER = list(Severity)


def _rule_draft(rid: str, sc: Scenario, rule: Rule, **values: object) -> Draft:
    return Draft(rid, sc, (rule.source,), rule.raw, {"rule": rule.raw, **values})


def _only_user_skill(ws: Workspace, p: Principal) -> bool:
    if p.kind != "skill":
        return False
    skill = next((s for s in ws.skills if s.name == p.name), None)
    return skill is not None and skill.model_invocable is False


# ------------------------------------------------------------------ L
def check_load_issues(ws: Workspace, issues: Iterable[LoadIssue], sc: Scenario) -> Iterator[Draft]:
    for i in issues:
        if i.kind == "parse_error":
            yield Draft("PL-L001", sc, (i.source,), i.source.path, {"path": i.source.path, "detail": i.message})
        elif i.kind in {"unanalyzed_plugins", "unanalyzed_surface", "legacy_managed_path"}:
            yield Draft("PL-L002", sc, (i.source,), f"{i.kind}:{i.source.path}", {"detail": i.message})


# ------------------------------------------------------------------ P001 / P002 / P003 / P007 / P008
def _max_capability(effects: Iterable[Effect]) -> tuple[Capability | None, Severity]:
    best: tuple[Capability | None, Severity] = (None, Severity.LOW)
    for e in effects:
        if e.capability is Capability.RUN_REPO_CODE:
            continue
        any_t = bool((e.paths and e.paths.any) or (e.hosts and e.hosts.any))
        any_t = any_t or (e.capability is Capability.NET_EGRESS and e.hosts is None)
        outside = bool(e.paths and any(p.startswith(("/", "~", "..")) for p in e.paths.patterns))
        sev = base_severity(e.capability, any_target=any_t, outside_workdir=outside)
        if best[0] is None or _SEV_ORDER.index(sev) > _SEV_ORDER.index(best[1]):
            best = (e.capability, sev)
    return best


def _safe_alternatives(rule: Rule) -> str:
    spec = rule.specifier or ""
    if rule.tool == "WebFetch":
        return f"Replace {rule.raw} with the domains you need, e.g. WebFetch(domain:docs.example.com)."
    if rule.tool == "Read":
        return f"Replace {rule.raw} with the paths you need, e.g. Read(./docs/**); keep reads inside the project."
    if rule.tool in {"Edit", "Write"}:
        return f"Replace {rule.raw} with project paths, e.g. Edit(./src/**); never allow writes outside the project."
    if rule.tool.startswith("mcp__"):
        return f"Allow only the tools of this MCP server you need, e.g. {rule.tool.split('__*')[0]}__<tool>."
    prefix = bash_match.fixed_prefix(spec).strip()
    prog = prefix.split()[0] if prefix else ""
    entry = kb.load_commands().get(prog)
    exact: list[str] = []
    if entry is not None:
        risky = {sc for f in entry.forms if f.effects for sc in f.subcommand}
        for f in entry.forms:
            if not f.effects and f.subcommand:
                exact += [f"Bash({prog} {s})" for s in f.subcommand if s not in risky]
    if exact:
        return f"Replace {rule.raw} with exact rules for the harmless forms, e.g. {', '.join(exact[:4])}."
    if prog:
        return f"Replace {rule.raw} with exact rules (e.g. Bash({prefix} <fixed arguments>)) for the commands you need."
    return f"Remove {rule.raw}; it matches commands of any program."


def check_classifications(ws: Workspace, sc: Scenario, results: Iterable[Classification]) -> Iterator[Draft]:
    for c in results:
        v, rule = c.verdict, c.verdict.rule
        skill_rule = rule.source.scope.value == "skill"
        if v.verdict is Verdict.ESCALATES:
            unconditional = rule.tool in {"Bash", "PowerShell"} and (rule.specifier or "*").strip() in {"*", ""}
            if unconditional:
                rid = "PL-S001" if skill_rule else "PL-P001"
                d = _rule_draft(rid, sc, rule, skill=sc.principal.name)
                d.witness = v.witnesses[0] if v.witnesses else None
                d.capability = Capability.EXEC
                d.severity = adjust(Severity.HIGH, rule.source.repo_shipped, _only_user_skill(ws, sc.principal))
                yield d
                continue
            cap, sev = _max_capability(v.effects)
            rid = "PL-S002" if skill_rule else "PL-P002"
            d = _rule_draft(rid, sc, rule, fix=_safe_alternatives(rule), skill=sc.principal.name)
            d.capability = cap
            d.witness = v.witnesses[0] if v.witnesses else None
            d.severity = adjust(sev, rule.source.repo_shipped, _only_user_skill(ws, sc.principal))
            d.key = f"{rule.raw}|{cap.value if cap else ''}"
            yield d
        elif v.verdict is Verdict.UNVERIFIED:
            yield _rule_draft("PL-P007", sc, rule, reason=v.reason)
        elif v.verdict is Verdict.INEFFECTIVE:
            d = _rule_draft("PL-P008", sc, rule, reason=v.reason, fix=_ineffective_fix(rule, v.reason))
            d.severity = Severity.LOW
            yield d
        for wit, mid, original in c.bypasses:
            deny = _deny_for(sc, original, ws)
            d = Draft("PL-P003", sc, (rule.source, *((deny.source,) if deny else ())), f"{rule.raw}|{mid}",
                      {"rule_deny": deny.raw if deny else "deny rule", "original": original, "mutation": mid,
                       "allow_rule": rule.raw, "witness": wit.steps[0].render()})
            d.witness = wit
            yield d


def check_deny_bypasses(ws: Workspace, sc: Scenario, profile: Profile) -> Iterator[Draft]:
    from permlens.core.classify.classify import deny_bypasses

    for wit, mid, original, deny in deny_bypasses(ws, sc, profile):
        allow = next((b.rule for d in wit.decisions for b in d.basis if b.rule is not None), None)
        d = Draft("PL-P003", sc, (deny.source, *((allow.source,) if allow else ())),
                  f"{allow.raw if allow else 'mode'}|{mid}",
                  {"rule_deny": deny.raw, "original": original, "mutation": mid,
                   "allow_rule": allow.raw if allow else f"the {sc.mode.value} mode default",
                   "witness": wit.steps[0].render()})
        d.witness = wit
        yield d


def _deny_for(sc: Scenario, command: str, ws: Workspace) -> Rule | None:
    from permlens.core.semantics.engine import make_ctx

    ctx = make_ctx(ws, sc)
    for r in ctx.rules.deny:
        if r.tool == "Bash" and (r.specifier is None or bash_match.matches(r.specifier, command)):
            return r
    return None


def _ineffective_fix(rule: Rule, reason: str) -> str:
    spec = rule.specifier or ""
    if ":" in spec and rule.tool in {"Bash", "PowerShell"} and "parameter" in reason:
        return f"Write it as {rule.tool}({spec.split(':', 1)[1].strip()})."
    if "':*'" in reason:
        return f"Use a space-separated wildcard instead, e.g. Bash({spec.replace(':*', ' *')})."
    if "tool-name glob" in reason:
        return "List the MCP server explicitly, e.g. mcp__<server> or mcp__<server>__<tool>."
    if "Read(...)" in reason or "Edit(...)" in reason:
        target = "Read" if "Read(...)" in reason else "Edit"
        return f"Write it as {target}({spec})."
    if "precedence" in reason:
        return f"Remove {rule.raw} or the conflicting rule; it can never take effect."
    if "auto mode" in reason:
        return f"Auto mode drops {rule.raw}; replace it with narrow exact rules if it should apply in auto mode."
    return f"Remove or rewrite {rule.raw}."


def check_ineffective_denyask(sc: Scenario, er: EffectiveRules) -> Iterator[Draft]:
    for i in er.ineffective:
        if i.rule.effect is RuleEffect.ALLOW:
            continue
        d = _rule_draft("PL-P008", sc, i.rule, reason=i.reason, fix=_ineffective_fix(i.rule, i.reason))
        d.severity = Severity.MEDIUM
        yield d


# ------------------------------------------------------------------ P009 / P010
def check_path_anchors(ws: Workspace, sc: Scenario) -> Iterator[Draft]:
    for r in ws.rules:
        spec = r.specifier
        if r.tool not in {"Read", "Edit", "Write"} or not spec or not spec.startswith("/") or spec.startswith("//"):
            continue
        user_scope = r.source.scope.value == "user"
        if not (_ABS_LOOKING.match(spec) or user_scope):
            continue
        base = f"{ws.home or '~'}/.claude" if user_scope else ws.root
        d = _rule_draft("PL-P009", sc, r, spec=spec, scope=r.source.scope.value, resolved=f"{base}{spec}",
                        suggestion=f"{r.tool}(/{spec})")
        d.severity = Severity.LOW if r.effect is RuleEffect.ALLOW else Severity.MEDIUM
        yield d


def check_ignored_modes(ws: Workspace, sc: Scenario, profile: Profile) -> Iterator[Draft]:
    for path, value in ignored_mode_settings(ws, profile):
        src = next(s.source for s in ws.settings_for("permissions.defaultMode") if s.source.path == path)
        yield Draft("PL-P010", sc, (src,), f"defaultMode:{value}", {"path": path, "value": value})

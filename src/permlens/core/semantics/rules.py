"""Effective rule set for a scenario (SPEC §8.1)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from permlens import kb
from permlens.core.model import Mode, Rule, RuleEffect, Scenario, Scope, Setting, Workspace
from permlens.core.semantics import bash_match
from permlens.core.semantics.mcp import allow_glob_ok, is_mcp
from permlens.loaders.claude_code._util import file_source, parse_rule

# Tools whose input field is normalised by Claude Code; ``Tool(field:...)`` rules are ignored.
_NORMALISED_FIELD = re.compile(r"^(command|file_path|path|notebook_path|url)\s*:")
_SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
# Parameter-form rules (`Tool(param:value)`) for secondary input fields; only deny/ask honour them (D-016).
_PARAM_FORM = re.compile(
    r"^(run_in_background|dangerouslyDisableSandbox|timeout|description|model|subagent_type|prompt|limit|offset|"
    r"replace_all|old_string|new_string|content|pattern|glob|type|output_mode|max_results)\s*:"
)
# `Write(path)`, `Glob(path)` ... never match a read, search or edit (D-016).
_PATHLESS_TOOLS = frozenset({"Write", "NotebookEdit", "MultiEdit", "Glob", "Grep"})


@dataclass(frozen=True, slots=True)
class Ineffective:
    rule: Rule
    reason: str


@dataclass(frozen=True, slots=True)
class EffectiveRules:
    allow: tuple[Rule, ...]
    ask: tuple[Rule, ...]
    deny: tuple[Rule, ...]
    ineffective: tuple[Ineffective, ...]
    removed_by_auto: tuple[Rule, ...]
    additional_dirs: tuple[str, ...]


def ineffective_reason(rule: Rule) -> str | None:
    spec = rule.specifier
    if spec is not None and _NORMALISED_FIELD.match(spec) and not is_mcp(rule.tool):
        field = spec.split(":", 1)[0]
        return f"parameter rules on '{field}' are ignored; use {rule.tool}(<pattern>) instead"
    if rule.effect is RuleEffect.ALLOW and spec is not None and _PARAM_FORM.match(spec):
        return "allow rules do not support the parameter form; this rule never matches"
    if rule.tool in _PATHLESS_TOOLS and spec is not None and spec.strip() != "*":
        target = "Read(...)" if rule.tool in {"Glob", "Grep"} else "Edit(...)"
        return f"{rule.tool}(path) rules never match a call; use {target} for the path"
    if rule.effect is RuleEffect.ALLOW and not allow_glob_ok(rule.tool):
        return "allow rules may only use a tool-name glob after mcp__<server>__; this rule is ignored"
    if is_mcp(rule.tool) and spec is not None:
        return "mcp__ rules do not take a parenthesised specifier; this rule is ignored"
    if rule.tool in _SHELL_TOOLS and spec is not None and bash_match.misplaced_colon_star(spec):
        return "':*' is only special at the end of a pattern; here the colon is matched literally"
    return None


def _managed_only(ws: Workspace) -> bool:
    return any(s.source.scope is Scope.MANAGED and s.value is True
               for s in ws.settings_for("allowManagedPermissionRulesOnly"))


def classify_all_shell(ws: Workspace) -> bool:
    """``autoMode.classifyAllShell`` (user or managed) drops every shell allow rule in auto mode (D-025)."""
    return any(
        isinstance(s.value, dict) and s.value.get("classifyAllShell") is True
        and s.source.scope in {Scope.USER, Scope.MANAGED} for s in ws.settings_for("autoMode"))


def is_auto_stripped(rule: Rule, all_shell: bool = False) -> bool:
    """Broad allow rules that auto mode drops on entry (SPEC §8.1-7, DECISIONS D-025)."""
    if rule.effect is not RuleEffect.ALLOW:
        return False
    if all_shell and rule.tool in _SHELL_TOOLS:
        return True
    if rule.tool in {"Agent", "Task", "Monitor"}:
        return True
    if rule.tool not in _SHELL_TOOLS:
        return False
    spec = rule.specifier
    if spec is None or spec.strip() in {"", "*"}:
        return True
    if not bash_match.has_wildcard(spec):
        return False
    prefix = bash_match.fixed_prefix(spec).strip()
    if not prefix:
        return True
    words = prefix.split()
    program = words[0].rsplit("/", 1)[-1]
    entry = kb.load_commands().get(program)
    if entry is None:
        return False
    if "interpreter" in entry.tags:
        return True
    return "pm_run" in entry.tags and any(f.id.endswith(("-run", "-exec")) for f in entry.forms) and (
        len(words) == 1 or words[1] in {"run", "exec", "run-script", "x", "dlx"}
    )


def _skill_rules(ws: Workspace, scenario: Scenario) -> list[Rule]:
    if scenario.principal.kind != "skill":
        return []
    skill = next((s for s in ws.skills if s.name == scenario.principal.name), None)
    if skill is None:
        return []
    out: list[Rule] = []
    for i, raw in enumerate(skill.allowed_tools):
        src = file_source(Scope.SKILL, skill.source.path, skill.source.repo_shipped, f"frontmatter/allowed-tools/{i}",
                          skill.source.line)
        r = parse_rule(raw, RuleEffect.ALLOW, src)
        if r is not None:
            out.append(r)
    return out


def _additional_dirs(ws: Workspace, trusted: bool) -> tuple[str, ...]:
    out: list[str] = []
    for s in ws.settings_for("permissions.additionalDirectories"):
        if s.source.scope is Scope.PROJECT and not trusted:
            continue
        if isinstance(s.value, list):
            out.extend(str(v) for v in s.value if str(v) not in out)
    return tuple(out)


def effective_rules(ws: Workspace, scenario: Scenario) -> EffectiveRules:
    rules = list(ws.rules)
    if _managed_only(ws):
        rules = [r for r in rules if r.source.scope is Scope.MANAGED]
    if not scenario.trusted:
        rules = [r for r in rules if not (r.source.scope is Scope.PROJECT and r.effect is RuleEffect.ALLOW)]
    rules.extend(_skill_rules(ws, scenario))
    keep: list[Rule] = []
    bad: list[Ineffective] = []
    for r in rules:
        reason = ineffective_reason(r)
        if reason is None:
            keep.append(r)
        else:
            bad.append(Ineffective(r, reason))
    removed: list[Rule] = []
    if scenario.mode is Mode.AUTO:
        all_shell = classify_all_shell(ws)
        removed = [r for r in keep if is_auto_stripped(r, all_shell)]
        keep = [r for r in keep if r not in removed]
    return EffectiveRules(
        allow=tuple(r for r in keep if r.effect is RuleEffect.ALLOW),
        ask=tuple(r for r in keep if r.effect is RuleEffect.ASK),
        deny=tuple(r for r in keep if r.effect is RuleEffect.DENY),
        ineffective=tuple(bad),
        removed_by_auto=tuple(removed),
        additional_dirs=_additional_dirs(ws, scenario.trusted),
    )


def settings_by_precedence(ws: Workspace, key: str) -> list[Setting]:
    order = (Scope.MANAGED, Scope.FLAG, Scope.LOCAL, Scope.PROJECT, Scope.USER)
    found = ws.settings_for(key)
    return sorted(found, key=lambda s: order.index(s.source.scope) if s.source.scope in order else len(order))

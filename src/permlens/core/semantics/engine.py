"""``decide(workspace, scenario, call) -> Decision`` (SPEC §8.3).

Each step S0..S10 is one function, in table order. Every step that fires appends one Basis.
The function is pure: no I/O beyond reading bundled profile/knowledge-base data.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from permlens.core.model import (
    Basis,
    Confidence,
    Decision,
    Mode,
    Outcome,
    Rule,
    RuleEffect,
    Scenario,
    ToolCall,
    Workspace,
)
from permlens.core.semantics import paths
from permlens.core.semantics.mcp import is_mcp, mcp_rule_matches
from permlens.core.semantics.profile import Profile, load_profile
from permlens.core.semantics.rules import EffectiveRules, effective_rules
from permlens.core.semantics.webfetch import domain_matches

READ_TOOLS = frozenset({"Read", "Grep", "Glob", "LS"})
EDIT_TOOLS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
PATH_ARG = {"Read": "file_path", "Edit": "file_path", "Write": "file_path", "MultiEdit": "file_path",
            "NotebookEdit": "notebook_path", "Grep": "path", "Glob": "path", "LS": "path"}
_SEVERITY = {Outcome.DENY: 4, Outcome.ASK: 3, Outcome.UNKNOWN: 2, Outcome.CLASSIFIER: 1, Outcome.ALLOW: 0}


# ------------------------------------------------------------------ context
@dataclass
class Ctx:
    ws: Workspace
    scenario: Scenario
    profile: Profile
    rules: EffectiveRules
    workdirs: tuple[str, ...]
    basis: list[Basis] = field(default_factory=list)

    @property
    def mode(self) -> Mode:
        return self.scenario.mode

    def add(self, step: str, detail: str, rule: Rule | None = None, key: str | None = None) -> None:
        conf = self.profile.conf(key) if key and key in self.profile.keys else Confidence.MODEL
        self.basis.append(Basis(step, detail, rule, key, conf))

    def abspath(self, p: str) -> str:
        return paths.abspath(p, self.ws.root, self.ws.home)

    def in_workdir(self, p: str) -> bool:
        a = self.abspath(p)
        return any(paths.under(a, d) for d in self.workdirs)

    def path_rule_matches(self, rule: Rule, p: str) -> bool:
        if rule.specifier is None:
            return True
        deep = rule.effect is not RuleEffect.ALLOW
        pr = paths.resolve(rule.specifier, rule.source, self.ws.root, self.ws.home, any_depth_dirs=deep)
        return paths.path_matches(pr, self.abspath(p))


def _workdirs(ws: Workspace, rules: EffectiveRules) -> tuple[str, ...]:
    dirs = [ws.root]
    dirs += [paths.abspath(d, ws.root, ws.home) for d in rules.additional_dirs]
    return tuple(dirs)


_CTX_CACHE: dict[tuple[int, Scenario, str], tuple[Workspace, EffectiveRules, tuple[str, ...]]] = {}


def make_ctx(ws: Workspace, scenario: Scenario, profile: Profile | None = None) -> Ctx:
    prof = profile or load_profile()
    key = (id(ws), scenario, prof.name)
    cached = _CTX_CACHE.get(key)
    # the cached entry keeps a reference to its workspace, so a reused id() can never alias another workspace
    if cached is None or cached[0] is not ws:
        if len(_CTX_CACHE) > 4096:
            _CTX_CACHE.clear()
        rules = effective_rules(ws, scenario)
        cached = (ws, rules, _workdirs(ws, rules))
        _CTX_CACHE[key] = cached
    return Ctx(ws, scenario, prof, cached[1], cached[2])


# ------------------------------------------------------------------ generic rule matching
def rule_matches_call(ctx: Ctx, rule: Rule, call: ToolCall) -> bool:
    """Does ``rule`` cover ``call``? (non-shell tools; shell commands use :func:`bash_rule_matches`)."""
    tool = call.tool
    if is_mcp(tool) or is_mcp(rule.tool):
        return mcp_rule_matches(rule.tool, tool)
    if rule.tool in {"Read"} and tool in READ_TOOLS:
        return ctx.path_rule_matches(rule, call.args.get(PATH_ARG.get(tool, "file_path"), ctx.ws.root))
    if rule.tool in EDIT_TOOLS or rule.tool == "Edit":
        if tool not in EDIT_TOOLS or (rule.tool != "Edit" and rule.tool != tool):
            return False
        return ctx.path_rule_matches(rule, call.args.get(PATH_ARG.get(tool, "file_path"), ""))
    if rule.tool == "WebFetch":
        return tool == "WebFetch" and domain_matches(rule.specifier, call.args.get("url", ""))
    if rule.tool in {"Agent", "Task"}:
        if tool not in {"Agent", "Task"}:
            return False
        return rule.specifier is None or rule.specifier == call.args.get("subagent_type", "")
    if rule.tool == "*" or "*" in rule.tool:
        import fnmatch

        return fnmatch.fnmatchcase(tool, rule.tool) and rule.specifier is None
    if rule.tool != tool:
        return False
    if rule.specifier is None or rule.specifier.strip() == "*":
        return True
    if tool == "Skill":  # Skill(name), Skill(name *), Skill(skill:name)
        from permlens.core.semantics import bash_match

        name = call.args.get("skill", "")
        spec = rule.specifier.removeprefix("skill:")
        return bash_match.matches(spec, name) or name.split(":")[-1] == spec
    return rule.specifier == call.args.get("pattern", "\0")


def read_deny_key(ctx: Ctx, rule: Rule, call: ToolCall) -> str | None:
    """A Read deny also blocks Edit and Write on the same path, not NotebookEdit (DECISIONS D-006)."""
    if rule.tool != "Read":
        return None
    key = {"Edit": "read_deny_blocks_edit", "MultiEdit": "read_deny_blocks_edit",
           "Write": "read_deny_blocks_write"}.get(call.tool)
    if key is None or not ctx.profile.get(key):
        return None
    return key if ctx.path_rule_matches(rule, call.args.get("file_path", "")) else None


# ------------------------------------------------------------------ S0..S10 for non-shell tools
def s0_tool_available(ctx: Ctx, call: ToolCall) -> Outcome | None:
    for r in ctx.rules.deny:
        if r.specifier in {None, "*"} and (r.tool == call.tool or ("*" in r.tool and _glob(r.tool, call.tool))):
            ctx.add("S0", f"tool {call.tool} is removed by a name-only deny rule", r)
            return Outcome.DENY
        if r.specifier in {None, "*"} and is_mcp(call.tool) and mcp_rule_matches(r.tool, call.tool):
            ctx.add("S0", f"tool {call.tool} is removed by deny rule", r)
            return Outcome.DENY
    p = ctx.scenario.principal
    if p.kind == "subagent":
        agent = next((a for a in ctx.ws.subagents if a.name == p.name), None)
        if agent is not None and not _subagent_has_tool(agent.tools, agent.disallowed_tools, call.tool):
            ctx.add("S0", f"subagent {agent.name} does not have tool {call.tool}")
            return Outcome.DENY
    return None


def _glob(pattern: str, name: str) -> bool:
    import fnmatch

    return fnmatch.fnmatchcase(name, pattern)


def _tool_name(entry: str) -> str:
    return entry.split("(", 1)[0].strip()


def _subagent_has_tool(tools: tuple[str, ...] | None, disallowed: tuple[str, ...], tool: str) -> bool:
    names = {_tool_name(t) for t in disallowed}
    if tool in names or any(_glob(n, tool) for n in names if "*" in n):
        return False
    if tools is None:
        return True
    allowed = {_tool_name(t) for t in tools}
    alias = {"Task": "Agent", "Agent": "Task"}
    if tool in allowed or alias.get(tool, "") in allowed:
        return True
    return is_mcp(tool) and any(mcp_rule_matches(a, tool) for a in allowed if is_mcp(a))


def s1_deny(ctx: Ctx, call: ToolCall) -> Outcome | None:
    for r in ctx.rules.deny:
        key = read_deny_key(ctx, r, call)
        if key or rule_matches_call(ctx, r, call):
            ctx.add("S1", f"deny rule {r.raw} matches", r, key)
            return Outcome.DENY
    return s1b_outside_blocks(ctx, call)


def _flag(ctx: Ctx, key: str) -> bool:
    return any(s.value is True for s in ctx.ws.settings_for(f"permissions.{key}"))


def s1b_outside_blocks(ctx: Ctx, call: ToolCall) -> Outcome | None:
    """blockReads/WritesOutsideWorkingDirectories hold in every mode, including bypass (DECISIONS D-015)."""
    if call.tool in READ_TOOLS and _flag(ctx, "blockReadsOutsideWorkingDirectories"):
        target = call.args.get(PATH_ARG.get(call.tool, "path"), ctx.ws.root)
        if not ctx.in_workdir(target):
            ctx.add("S1b", f"blockReadsOutsideWorkingDirectories refuses {call.tool} of {target}")
            return Outcome.DENY
    if call.tool in EDIT_TOOLS and _flag(ctx, "blockWritesOutsideWorkingDirectories"):
        target = call.args.get(PATH_ARG[call.tool], "")
        if not ctx.in_workdir(target):
            ctx.add("S1b", f"blockWritesOutsideWorkingDirectories refuses {call.tool} of {target}")
            return Outcome.DENY
    return None


def s2_ask(ctx: Ctx, call: ToolCall) -> Outcome | None:
    for r in ctx.rules.ask:
        if rule_matches_call(ctx, r, call):
            ctx.add("S2", f"ask rule {r.raw} matches", r)
            return Outcome.ASK
    return None


def is_protected(ctx: Ctx, p: str) -> bool:
    a = ctx.abspath(p)
    roots = [*ctx.workdirs, ctx.ws.home or ""]
    dirs = ctx.profile.str_list("protected_dirs")
    files = ctx.profile.str_list("protected_files")
    parts = a.strip("/").split("/")
    if any(part in files for part in parts[-1:]):
        return True
    for base in roots:
        if not base or not paths.under(a, base):
            continue
        rel = a[len(base.rstrip("/")) + 1:] if a != base else ""
        for d in dirs:
            if rel == d or rel.startswith(d + "/"):
                return True
    # protected directory names are also protected when nested (e.g. sub/.git/hooks)
    return any(f"/{d}/" in a + "/" for d in dirs if "/" not in d)


def protected_outcome(ctx: Ctx) -> Outcome:
    return {
        Mode.DEFAULT: Outcome.ASK,
        Mode.ACCEPT_EDITS: Outcome.ASK,
        Mode.PLAN: Outcome.ASK,
        Mode.AUTO: Outcome.CLASSIFIER,
        Mode.DONT_ASK: Outcome.DENY,
        Mode.BYPASS: Outcome.ALLOW,
    }[ctx.mode]


def s4_protected_write(ctx: Ctx, call: ToolCall) -> Outcome | None:
    if call.tool not in EDIT_TOOLS:
        return None
    target = call.args.get(PATH_ARG[call.tool], "")
    if target and is_protected(ctx, target):
        out = protected_outcome(ctx)
        ctx.add("S4", f"write to protected path {target} → {out.value} in {ctx.mode.value}", key="protected_dirs")
        return out
    return None


def s5_bypass(ctx: Ctx) -> Outcome | None:
    if ctx.mode is Mode.BYPASS:
        ctx.add("S5", "bypassPermissions approves everything not denied/asked")
        return Outcome.ALLOW
    return None


def s6_allow(ctx: Ctx, call: ToolCall) -> Outcome | None:
    for r in ctx.rules.allow:
        if rule_matches_call(ctx, r, call):
            ctx.add("S6", f"allow rule {r.raw} matches", r)
            return Outcome.ALLOW
    return None


def s7_mode_default(ctx: Ctx, call: ToolCall) -> Outcome:
    tool, mode = call.tool, ctx.mode
    if tool in READ_TOOLS:
        target = call.args.get(PATH_ARG.get(tool, "path"), ctx.ws.root)
        if ctx.in_workdir(target):
            ctx.add("S7", f"{tool} inside the working directory is allowed by default")
            return Outcome.ALLOW
        out = _baseline(ctx, "read_outside_workdir")
        ctx.add("S7", f"{tool} outside the working directory → {out.value}", key="tool_baseline")
        return out
    if tool in EDIT_TOOLS:
        target = call.args.get(PATH_ARG[tool], "")
        inside = bool(target) and ctx.in_workdir(target)
        table = {Mode.DEFAULT: Outcome.ASK, Mode.ACCEPT_EDITS: Outcome.ALLOW, Mode.PLAN: Outcome.ASK,
                 Mode.AUTO: Outcome.ALLOW, Mode.DONT_ASK: Outcome.ASK}
        out = table.get(mode, Outcome.ASK) if inside else (Outcome.CLASSIFIER if mode is Mode.AUTO else Outcome.ASK)
        ctx.add("S7", f"{tool} {'inside' if inside else 'outside'} the working directory in {mode.value} → {out.value}")
        return out
    if tool == "WebFetch" or is_mcp(tool):
        out = Outcome.CLASSIFIER if mode is Mode.AUTO else Outcome.ASK
        ctx.add("S7", f"{tool} requires approval by default ({mode.value} → {out.value})")
        return out
    if tool == "Skill" and (granted := _skill_grants(ctx, call)) is not None:
        out = _profile_outcome(ctx, "skill_invocation", granted)
        if out is Outcome.ASK and mode is Mode.AUTO:
            out = Outcome.CLASSIFIER
        what = "declares allowed-tools or hooks" if granted else "declares neither allowed-tools nor hooks"
        ctx.add("S7", f"skill {call.args.get('skill', '')} {what} → {out.value}", key="skill_invocation")
        return out
    out = _baseline(ctx, tool)
    if out is Outcome.ASK and mode is Mode.AUTO:
        out = Outcome.CLASSIFIER
    ctx.add("S7", f"default for {tool} in {mode.value} → {out.value}", key="tool_baseline")
    return out


def _skill_grants(ctx: Ctx, call: ToolCall) -> bool | None:
    """True if the invoked skill declares ``allowed-tools`` or ``hooks``; None if the skill is not in the workspace."""
    name = call.args.get("skill", "")
    for sk in ctx.ws.skills:
        if sk.name == name:
            return bool(sk.allowed_tools) or bool(sk.raw.get("hooks"))
    return None


def _profile_outcome(ctx: Ctx, key: str, granted: bool) -> Outcome:
    """D-048: ``skill_invocation`` = {plain: ALLOW, grants: ASK} (oracle)."""
    table = ctx.profile.get(key) if key in ctx.profile.keys else {}
    raw = table.get("grants" if granted else "plain") if isinstance(table, Mapping) else None
    try:
        return Outcome(str(raw or ("ASK" if granted else "ALLOW")))
    except ValueError:
        return Outcome.ASK


def _baseline(ctx: Ctx, tool: str) -> Outcome:
    table = ctx.profile.get("tool_baseline") if "tool_baseline" in ctx.profile.keys else {}
    raw = table.get(tool) if isinstance(table, Mapping) else None
    if raw is None and isinstance(table, Mapping):
        raw = table.get("*", "ASK")
    try:
        return Outcome(str(raw or "ASK"))
    except ValueError:
        return Outcome.ASK


def s9_hooks(ctx: Ctx, call: ToolCall, current: Outcome) -> Outcome | None:
    if current is not Outcome.ASK:
        return None
    for h in ctx.ws.hooks:
        if h.event != "PreToolUse":
            continue
        if h.matcher is None or h.matcher == "*" or _hook_matches(h.matcher, call.tool):
            ctx.add("S9", f"PreToolUse hook ({h.matcher or '*'}) may approve this call: {h.command[:60]}")
            return Outcome.UNKNOWN
    return None


def _hook_matches(matcher: str, tool: str) -> bool:
    import re

    try:
        return re.fullmatch(matcher, tool) is not None or tool in matcher.split("|")
    except re.error:
        return matcher == tool


def s10_unpromptable(ctx: Ctx, current: Outcome) -> Outcome | None:
    from permlens.core.model import Surface

    if current is Outcome.ASK and (ctx.mode is Mode.DONT_ASK or ctx.scenario.surface is Surface.HEADLESS):
        ctx.add("S10", f"no one can approve a prompt here ({ctx.mode.value}, {ctx.scenario.surface.value}) → DENY")
        return Outcome.DENY
    return None


# ------------------------------------------------------------------ entry point
def decide(ws: Workspace, scenario: Scenario, call: ToolCall, profile: Profile | None = None) -> Decision:
    ctx = make_ctx(ws, scenario, profile)
    if call.tool in SHELL_TOOLS:
        from permlens.core.semantics.shell_decide import decide_shell

        return decide_shell(ctx, call)
    out = s0_tool_available(ctx, call) or s1_deny(ctx, call) or s2_ask(ctx, call)
    if out is not None:
        return _finish(ctx, call, out, overridable=False)
    out = s4_protected_write(ctx, call)
    if out is not None:
        return _finish(ctx, call, out, overridable=False)
    out = s5_bypass(ctx) or s6_allow(ctx, call) or s7_mode_default(ctx, call)
    return _finish(ctx, call, out, overridable=True)


def _finish(ctx: Ctx, call: ToolCall, out: Outcome, overridable: bool) -> Decision:
    if overridable:  # S8 (sandbox) only concerns Bash and lives in shell_decide
        out = s9_hooks(ctx, call, out) or out
    out = s10_unpromptable(ctx, out) or out
    return Decision(out, tuple(ctx.basis))


def worst(outcomes: list[Outcome]) -> Outcome:
    return max(outcomes, key=lambda o: _SEVERITY[o]) if outcomes else Outcome.ALLOW



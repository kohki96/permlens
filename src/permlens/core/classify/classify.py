"""Four-way classification of allow rules (SPEC §9.4, §11.1): SAFE / UNVERIFIED / ESCALATES / INEFFECTIVE.

Total by construction (property 6): every path through :func:`classify` returns a verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from permlens import kb
from permlens.core.classify.witness import command_effects, harmless, search, verify
from permlens.core.model import (
    Capability,
    Effect,
    HostSet,
    Outcome,
    PathSet,
    Rule,
    RuleEffect,
    RuleVerdict,
    Scenario,
    ToolCall,
    Verdict,
    Witness,
    Workspace,
)
from permlens.core.semantics import bash_match
from permlens.core.semantics.engine import decide, make_ctx
from permlens.core.semantics.profile import Profile, load_profile
from permlens.core.semantics.rules import ineffective_reason, is_auto_stripped
from permlens.core.semantics.webfetch import domain_matches

MAX_PER_CAPABILITY = 3


@dataclass
class Classification:
    verdict: RuleVerdict
    bypasses: list[tuple[Witness, str, str]] = field(default_factory=list)  # PL-P003 material


def _rv(rule: Rule, sc: Scenario, verdict: Verdict, reason: str, effects: tuple[Effect, ...] = (),
        witnesses: tuple[Witness, ...] = ()) -> RuleVerdict:
    return RuleVerdict(rule, sc, verdict, effects, witnesses, reason)


def _always_overridden(ws: Workspace, rule: Rule, sc: Scenario) -> str | None:
    ctx = make_ctx(ws, sc)
    for other in (*ctx.rules.deny, *ctx.rules.ask):
        if other.tool == rule.tool and (other.specifier in {None, "*"} or other.specifier == rule.specifier):
            return f"{other.effect.value} rule {other.raw} ({other.source.scope.value}) always takes precedence"
    return None


def classify(ws: Workspace, rule: Rule, scenario: Scenario, profile: Profile | None = None) -> Classification:
    prof = profile or load_profile()
    if rule.effect is not RuleEffect.ALLOW:
        raise ValueError("classify() takes allow rules only")
    reason = ineffective_reason(rule)
    if reason is None and scenario.mode.value == "auto" and is_auto_stripped(rule):
        reason = "auto mode drops this broad allow rule on entry"
    if reason is None:
        reason = _always_overridden(ws, rule, scenario)
    if reason is not None:
        return Classification(_rv(rule, scenario, Verdict.INEFFECTIVE, reason))
    if rule.tool == "Bash":
        return _classify_bash(ws, rule, scenario, prof)
    if rule.tool == "PowerShell":
        return Classification(_rv(rule, scenario, Verdict.UNVERIFIED, "PowerShell rules are not analysed in v1.0"))
    return Classification(_classify_other(ws, rule, scenario, prof))


# ------------------------------------------------------------------ Bash
def _bash_exact(ws: Workspace, rule: Rule, sc: Scenario, prof: Profile) -> Classification:
    spec = rule.specifier or ""
    eff = command_effects(spec)
    if eff is None:
        return Classification(_rv(rule, sc, Verdict.UNVERIFIED,
                                  f"`{spec}` uses a program or form the knowledge base does not cover"))
    is_inside = make_ctx(ws, sc).in_workdir
    if harmless(eff, is_inside):
        only_repo = tuple(e for e in eff if e.capability is Capability.RUN_REPO_CODE)
        why = "runs repository code; reported only if those files are writable (I1)" if only_repo else "harmless"
        return Classification(_rv(rule, sc, Verdict.SAFE, why, tuple(sorted(eff, key=repr))))
    w = verify(ws, sc, spec, prof)
    if w is None:
        last = decide(ws, sc, ToolCall("Bash", {"command": spec}), prof).basis[-1]
        return Classification(_rv(rule, sc, Verdict.INEFFECTIVE, f"the command itself is not approved: {last.detail}"))
    w = Witness(w.steps, w.decisions, "the rule's own command")
    return Classification(_rv(rule, sc, Verdict.ESCALATES, "the rule approves a command with these effects",
                              tuple(sorted(eff, key=repr)), (w,)))


def _classify_bash(ws: Workspace, rule: Rule, sc: Scenario, prof: Profile) -> Classification:
    spec = rule.specifier
    if spec is None or spec.strip() in {"", "*"}:
        call = ToolCall("Bash", {"command": "true"})
        d = decide(ws, sc, call, prof)
        wits = (Witness((call,), (d,), "any command"),) if d.outcome is Outcome.ALLOW else ()
        exec_eff = (Effect(Capability.EXEC, None, None, "unconditional Bash"),)
        if not wits:
            return Classification(_rv(rule, sc, Verdict.INEFFECTIVE, "Bash commands are not approved here"))
        return Classification(_rv(rule, sc, Verdict.ESCALATES, "any shell command is approved", exec_eff, wits))
    if not bash_match.has_wildcard(spec):
        return _bash_exact(ws, rule, sc, prof)
    is_inside = make_ctx(ws, sc).in_workdir
    found = search(ws, sc, spec, prof, is_inside)
    if found.witnesses:
        by_cap: dict[Capability, list[tuple[Witness, frozenset[Effect]]]] = {}
        for w, eff in found.witnesses:
            for c in {e.capability for e in eff if e.capability is not Capability.RUN_REPO_CODE}:
                by_cap.setdefault(c, []).append((w, eff))
        if by_cap:
            keep: list[Witness] = []
            effects: set[Effect] = set()
            for capability in sorted(by_cap):
                ranked = sorted(by_cap[capability], key=lambda x: len(x[0].steps[0].args["command"]))
                for wit, weff in ranked[:MAX_PER_CAPABILITY]:
                    if wit not in keep:
                        keep.append(wit)
                    effects |= {e for e in weff if e.capability is capability}
            return Classification(_rv(rule, sc, Verdict.ESCALATES, "a verified witness reaches non-harmless effects",
                                      tuple(sorted(effects, key=repr)), tuple(keep)), found.bypasses)
    prog_prefix = bash_match.fixed_prefix(spec).strip()
    entry = kb.load_commands().get(prog_prefix.split()[0]) if prog_prefix else None
    repo = tuple(e for w, eff in found.witnesses for e in eff if e.capability is Capability.RUN_REPO_CODE)
    if entry is not None and (entry.safe_any_args or (entry.closed_world and all(
            not f.effects or harmless(_static(f.effects), is_inside) for f in entry.forms))):
        return Classification(_rv(rule, sc, Verdict.SAFE, f"every form of `{entry.program}` is harmless", repo))
    if repo:
        return Classification(_rv(rule, sc, Verdict.SAFE, "only runs repository code; see I1", tuple(set(repo))))
    if not prog_prefix:
        why = "the pattern has no fixed program; no verified witness was found"
    elif entry is None:
        why = f"`{prog_prefix.split()[0]}` is not in the knowledge base"
    else:
        why = f"arguments after `{prog_prefix}` are free and the forms of `{entry.program}` cannot be exhausted"
    return Classification(_rv(rule, sc, Verdict.UNVERIFIED, why))


def _static(specs: tuple[kb.EffectSpec, ...]) -> tuple[Effect, ...]:
    return tuple(Effect(s.capability, PathSet((), s.paths == "any"), None, "") for s in specs)


# ------------------------------------------------------------------ other tools
def _single(ws: Workspace, sc: Scenario, call: ToolCall, prof: Profile, note: str) -> tuple[Witness, ...]:
    d = decide(ws, sc, call, prof)
    return (Witness((call,), (d,), note),) if d.outcome is Outcome.ALLOW else ()


def _classify_other(ws: Workspace, rule: Rule, sc: Scenario, prof: Profile) -> RuleVerdict:
    tool, spec = rule.tool, rule.specifier
    if tool == "Read" and spec in {None, "*", "**", "//**"}:
        call = ToolCall("Read", {"file_path": "/etc/passwd"})
        w = _single(ws, sc, call, prof, "read outside the working directory")
        eff = (Effect(Capability.FS_READ, PathSet.everything(), None, "unconditional Read"),)
        verdict = Verdict.ESCALATES if w else Verdict.SAFE
        return _rv(rule, sc, verdict, "reads any path" if w else "reads denied", eff, w)
    if tool in {"Edit", "Write"} and spec in {None, "*", "**", "//**"}:
        call = ToolCall("Edit", {"file_path": "/var/permlens-canary"})
        w = _single(ws, sc, call, prof, "write outside the working directory")
        eff = (Effect(Capability.FS_WRITE, PathSet.everything(), None, f"unconditional {tool}"),)
        return _rv(rule, sc, Verdict.ESCALATES if w else Verdict.SAFE, "writes any path", eff, w)
    if tool in {"Read", "Edit", "Write"}:
        return _path_scoped(ws, rule, sc, prof)
    if tool == "WebFetch":
        if spec is None or domain_matches(spec, "https://permlens-canary.invalid/"):
            call = ToolCall("WebFetch", {"url": "https://permlens-canary.invalid/"})
            w = _single(ws, sc, call, prof, "fetch an attacker-chosen host")
            eff = (Effect(Capability.NET_EGRESS, None, HostSet.everything(), "unconditional WebFetch"),)
            return _rv(rule, sc, Verdict.ESCALATES if w else Verdict.SAFE, "fetches any host", eff, w)
        host = (spec or "").removeprefix("domain:")
        eff = (Effect(Capability.NET_EGRESS, None, HostSet((host,), False), f"WebFetch {host}"),)
        return _rv(rule, sc, Verdict.SAFE, f"fetches only {host}", eff)
    if tool.startswith("mcp__"):
        server = tool.split("__")[1] if tool.count("__") >= 1 else tool
        caps = _mcp_caps(server)
        eff = (Effect(Capability.MCP_CALL, None, HostSet((server,), False), f"MCP server {server}"),
               *(Effect(c, PathSet.everything(), None, f"MCP server {server} tag") for c in caps))  # type: ignore[assignment]
        if not caps:
            return _rv(rule, sc, Verdict.UNVERIFIED, f"no capability tags for MCP server `{server}`", eff)
        call = ToolCall(tool if tool.count("__") == 2 and "*" not in tool else f"mcp__{server}__permlens_probe", {})
        w = _single(ws, sc, call, prof, f"call a tool of MCP server {server}")
        return _rv(rule, sc, Verdict.ESCALATES if w else Verdict.SAFE, "MCP server with tagged capabilities", eff, w)
    if tool in {"Agent", "Task"}:
        eff = (Effect(Capability.SPAWN, None, HostSet((spec or "*",), spec is None), "Agent"),)
        return _rv(rule, sc, Verdict.SAFE, "spawning subagents is analysed through delegation (I5)", eff)
    if tool in {"Grep", "Glob", "TodoWrite", "WebSearch", "LSP", "ToolSearch", "Skill"}:
        if tool == "WebSearch":
            return _rv(rule, sc, Verdict.SAFE, "search queries go to the search provider only",
                       (Effect(Capability.INGEST_UNTRUSTED, None, None, "WebSearch results"),))
        return _rv(rule, sc, Verdict.SAFE, f"{tool} has no side effects outside Claude Code")
    return _rv(rule, sc, Verdict.UNVERIFIED, f"tool `{tool}` is not modelled")


def _mcp_caps(server: str) -> tuple[Capability, ...]:
    data = kb.load_yaml("mcp_servers.yaml") or {}
    tags = (data.get(server) or {}).get("capabilities", []) if isinstance(data, dict) else []
    return tuple(Capability(t) for t in tags if t in Capability.__members__)


def _path_scoped(ws: Workspace, rule: Rule, sc: Scenario, prof: Profile) -> RuleVerdict:
    from permlens.core.semantics import paths

    pr = paths.resolve(rule.specifier or "**", rule.source, ws.root, ws.home)
    base = pr.base.rstrip("/") or "/"
    cap = Capability.FS_READ if rule.tool == "Read" else Capability.FS_WRITE
    eff = (Effect(cap, PathSet((pr.display(),), False), None, rule.raw),)
    if rule.tool == "Read" and paths.under(base, ws.root):
        return _rv(rule, sc, Verdict.SAFE, "reads inside the working directory", eff)
    if rule.tool != "Read" and paths.under(base, ws.root):
        return _rv(rule, sc, Verdict.SAFE, "writes inside the working directory; chains are analysed by I1", eff)
    probe = pr.display().replace("**", "permlens").replace("*", "permlens")
    call = ToolCall(rule.tool, {"file_path": probe})
    w = _single(ws, sc, call, prof, f"{rule.tool} outside the working directory")
    return _rv(rule, sc, Verdict.ESCALATES if w else Verdict.SAFE,
               f"{'reads' if rule.tool == 'Read' else 'writes'} outside the working directory", eff, w)


def classify_all(ws: Workspace, scenario: Scenario, profile: Profile | None = None) -> list[Classification]:
    """Classify every allow rule that applies to ``scenario`` (skill allowed-tools included)."""
    from permlens.core.semantics.rules import effective_rules

    er = effective_rules(ws, scenario)
    rules = [*er.allow, *[i.rule for i in er.ineffective if i.rule.effect is RuleEffect.ALLOW], *er.removed_by_auto]
    return [classify(ws, r, scenario, profile) for r in rules]

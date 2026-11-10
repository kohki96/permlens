"""Fixpoint over facts for every principal (SPEC §10.3), including delegation I5 and skills I6."""

from __future__ import annotations

from dataclasses import dataclass, field

from permlens.core.capability.facts import (
    BaseContext,
    b1_rule_effects,
    b2_mode_defaults,
    b3_sensitive_reads,
    b4_untrusted,
    classify_scenario,
    try_call,
)
from permlens.core.capability.inference import apply_local
from permlens.core.classify.classify import Classification
from permlens.core.model import (
    Capability,
    Derivation,
    Fact,
    Mode,
    Principal,
    RuleVerdict,
    Scenario,
    Subagent,
    ToolCall,
    Witness,
    Workspace,
)
from permlens.core.semantics.profile import Profile, load_profile

MAX_VIA = 5


@dataclass
class Solution:
    """Facts per scenario (principal × mode); lifted facts carry I5/I6 derivations."""

    facts: dict[Scenario, list[Fact]] = field(default_factory=dict)
    classifications: dict[Scenario, list[Classification]] = field(default_factory=dict)

    def verdicts(self, sc: Scenario) -> list[RuleVerdict]:
        return [c.verdict for c in self.classifications.get(sc, [])]

    def of(self, sc: Scenario) -> list[Fact]:
        return self.facts.get(sc, [])


def child_mode(parent: Mode, agent: Subagent, profile: Profile) -> Mode:
    """DECISIONS D-020 (O-06)."""
    if parent in {Mode.AUTO, Mode.BYPASS, Mode.ACCEPT_EDITS, Mode.PLAN}:
        return parent
    m = agent.permission_mode
    if m is None:
        return parent
    if m is Mode.BYPASS and profile.get("subagent_bypass_ignored"):
        return parent
    return m


def _key(f: Fact) -> tuple[object, ...]:
    return f.identity()


def _insert(store: dict[tuple[object, ...], Fact], f: Fact) -> bool:
    k = _key(f)
    cur = store.get(k)
    if cur is None or f.derivation.depth() < cur.derivation.depth():
        store[k] = f
        return cur is None
    return False


class Solver:
    def __init__(self, ws: Workspace, profile: Profile | None = None, untrusted_inputs: bool = True) -> None:
        self.ws = ws
        self.profile = profile or load_profile()
        self.untrusted_inputs = untrusted_inputs
        self.solution = Solution()
        self._active: set[Scenario] = set()

    def solve(self, sc: Scenario) -> list[Fact]:
        if sc in self.solution.facts:
            return self.solution.facts[sc]
        if sc in self._active or len(sc.principal.via) > MAX_VIA:
            return []
        self._active.add(sc)
        ctx = BaseContext(self.ws, sc, self.profile, self.untrusted_inputs)
        classified = classify_scenario(ctx)
        self.solution.classifications[sc] = classified
        verdicts = [c.verdict for c in classified]
        ctx = BaseContext(self.ws, sc, self.profile, self.untrusted_inputs, writers_of(classified))
        store: dict[tuple[object, ...], Fact] = {}
        work: list[Fact] = []
        for f in (*b1_rule_effects(ctx, verdicts), *b2_mode_defaults(ctx), *b3_sensitive_reads(ctx),
                  *b4_untrusted(ctx)):
            if _insert(store, f):
                work.append(f)
        for f in [*self._delegated(ctx), *self._skills(ctx)]:
            if _insert(store, f):
                work.append(f)
        while work:
            f = work.pop()
            for g in apply_local(ctx, f, list(store.values())):
                if _insert(store, g):
                    work.append(g)
        facts = sorted(store.values(), key=lambda x: (x.capability.value, x.derivation.depth()))
        self.solution.facts[sc] = facts
        self._active.discard(sc)
        return facts

    def _delegated(self, ctx: BaseContext) -> list[Fact]:
        """I5: P can start subagent a without confirmation ∧ a has C ⇒ P has C through a."""
        sc = ctx.scenario
        out: list[Fact] = []
        for agent in self.ws.subagents:
            if agent.name == sc.principal.name or agent.name in sc.principal.via:
                continue
            spawn = try_call(ctx, ToolCall("Agent", {"subagent_type": agent.name}), f"start subagent {agent.name}")
            if spawn is None:
                continue
            via = (*sc.principal.via, sc.principal.name)
            child = Scenario(Principal("subagent", agent.name, via), child_mode(sc.mode, agent, self.profile),
                             sc.surface, sc.trusted)
            for cf in self.solve(child):
                if cf.capability is Capability.INGEST_UNTRUSTED:
                    continue
                out.append(Fact(sc.principal, cf.capability, cf.paths, cf.hosts, cf.contained,
                                Derivation("I5", (agent.name, cf), spawn)))
        return out

    def _skills(self, ctx: BaseContext) -> list[Fact]:
        """I6: a model-invocable skill s ∧ C while s runs ⇒ P has C through s."""
        sc = ctx.scenario
        if sc.principal.kind == "skill":
            return []
        out: list[Fact] = []
        for skill in self.ws.skills:
            if skill.model_invocable is False or not skill.allowed_tools:
                continue
            invoke = try_call(ctx, ToolCall("Skill", {"skill": skill.name}), f"invoke skill {skill.name}")
            if invoke is None:
                continue
            via = (*sc.principal.via, sc.principal.name)
            ssc = Scenario(Principal("skill", skill.name, via), sc.mode, sc.surface, sc.trusted)
            for sf in self.solve(ssc):
                if sf.capability is Capability.INGEST_UNTRUSTED:
                    continue
                out.append(Fact(sc.principal, sf.capability, sf.paths, sf.hosts, sf.contained,
                                Derivation("I6", (skill.name, sf), invoke)))
        return out


def writers_of(classified: list[Classification]) -> tuple[Witness, ...]:
    from permlens.core.classify.witness import command_effects

    out: list[Witness] = []
    for c in classified:
        for w in (*c.verdict.witnesses, *c.all_witnesses):
            call = w.steps[0]
            if call.tool != "Bash":
                continue
            eff = command_effects(call.args.get("command", "")) or frozenset()
            if any(e.capability is Capability.FS_WRITE for e in eff):
                out.append(w)
    return tuple(out)


def solve_all(ws: Workspace, scenarios: tuple[Scenario, ...], profile: Profile | None = None,
              untrusted_inputs: bool = True) -> Solution:
    solver = Solver(ws, profile, untrusted_inputs)
    for sc in scenarios:
        solver.solve(sc)
    return solver.solution

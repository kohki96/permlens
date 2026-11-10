"""The scan pipeline: L0 → L5 for one workspace (SPEC §5)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from permlens.core.capability.solver import Solution, solve_all
from permlens.core.classify.classify import Classification
from permlens.core.model import (
    SEVERITY_ORDER,
    Fact,
    Finding,
    Mode,
    Principal,
    RuleVerdict,
    Scenario,
    Surface,
    Verdict,
    Workspace,
)
from permlens.core.semantics.modes import scenarios as default_scenarios
from permlens.core.semantics.modes import start_mode
from permlens.core.semantics.profile import Profile, load_profile
from permlens.core.semantics.rules import effective_rules
from permlens.rules import checks, checks_graph
from permlens.rules.base import Draft, build


@dataclass
class ScanOptions:
    surface: Surface = Surface.CLI
    trusted: bool = True
    all_modes: bool = False
    modes: tuple[Mode, ...] = ()
    assume_trusted_inputs: bool = False
    lang: str = "en"


@dataclass
class MergedFinding:
    finding: Finding
    scenarios: list[int] = field(default_factory=list)


@dataclass
class ScanResult:
    workspace: Workspace
    profile: Profile
    scenarios: tuple[Scenario, ...]
    verdicts: list[tuple[int, RuleVerdict]]
    findings: list[MergedFinding]
    facts: list[Fact]
    options: ScanOptions
    solution: Solution | None = None

    def verdict_summary(self) -> Counter[Verdict]:
        """One verdict per (rule source, rule text): the most severe across scenarios."""
        order = [Verdict.SAFE, Verdict.INEFFECTIVE, Verdict.UNVERIFIED, Verdict.ESCALATES]
        best: dict[tuple[str, str, str], Verdict] = {}
        for _, v in self.verdicts:
            if v.scenario.principal.kind == "skill" and v.rule.source.scope.value == "skill":
                key = (v.rule.source.path, v.rule.source.pointer, v.rule.raw)
            elif v.scenario.principal.kind != "session":
                continue
            else:
                key = (v.rule.source.path, v.rule.source.pointer, v.rule.raw)
            cur = best.get(key)
            if cur is None or order.index(v.verdict) > order.index(cur):
                best[key] = v.verdict
        return Counter(best.values())

    def severity_counts(self) -> Counter[str]:
        return Counter(m.finding.severity.value for m in self.findings)


def _skill_usable(ws: Workspace, sc: Scenario, prof: Profile) -> bool:
    from permlens.core.model import Outcome, ToolCall
    from permlens.core.semantics.engine import decide

    parent = Scenario(Principal.session(), sc.mode, sc.surface, sc.trusted)
    return decide(ws, parent, ToolCall("Skill", {"skill": sc.principal.name}), prof).outcome is not Outcome.DENY


def _session_like(sc: Scenario) -> bool:
    return sc.principal.kind in {"session", "skill"}


def analyse(ws: Workspace, opts: ScanOptions | None = None, profile: Profile | None = None) -> ScanResult:
    o = opts or ScanOptions()
    prof = profile or load_profile()
    scs = default_scenarios(ws, o.surface, prof, o.trusted, o.all_modes, o.modes)
    drafts: list[tuple[int, Draft]] = []
    verdicts: list[tuple[int, RuleVerdict]] = []
    base_sc = Scenario(Principal.session(), scs[0].mode if scs else Mode.DEFAULT, o.surface, o.trusted)
    drafts += [(0, d) for d in checks.check_load_issues(ws, ws.issues, base_sc)]
    drafts += [(0, d) for d in checks.check_path_anchors(ws, base_sc)]
    drafts += [(0, d) for d in checks.check_ignored_modes(ws, base_sc, prof)]
    sol = solve_all(ws, scs, prof, not o.assume_trusted_inputs)
    start = start_mode(ws, o.surface, prof, o.modes[0] if len(o.modes) == 1 else None)
    drafts += [(0, d) for d in checks_graph.check_agents(ws, base_sc)]
    drafts += [(0, d) for d in checks_graph.check_skills(ws, base_sc)]
    drafts += [(0, d) for d in checks_graph.check_repo_surfaces(ws, base_sc)]
    drafts += [(0, d) for d in checks_graph.check_hooks(ws, base_sc)]
    facts: list[Fact] = []
    for i, sc in enumerate(scs):
        if sc.principal.kind == "skill" and not _skill_usable(ws, sc, prof):
            continue  # Skill(name) is denied: neither the model nor the user can run it
        if _session_like(sc):
            results: list[Classification] = sol.classifications.get(sc, [])
            if sc.principal.kind == "skill":
                results = [c for c in results if c.verdict.rule.source.scope.value == "skill"]
            verdicts += [(i, c.verdict) for c in results]
            drafts += [(i, d) for d in checks.check_classifications(ws, sc, results)]
        if sc.principal.kind == "session":
            facts += sol.of(sc)
            drafts += [(i, d) for d in checks.check_ineffective_denyask(sc, effective_rules(ws, sc))]
            drafts += [(i, d) for d in checks.check_deny_bypasses(ws, sc, prof)]
            drafts += [(i, d) for d in checks_graph.check_chains(ws, sc, sol)]
            drafts += [(i, d) for d in checks_graph.check_exfil(ws, sc, sol)]
            drafts += [(i, d) for d in checks_graph.check_webfetch_bypass(ws, sc, sol)]
            drafts += [(i, d) for d in checks_graph.check_sandbox(ws, sc, sol)]
            drafts += [(i, d) for d in checks_graph.check_delegation(ws, sc, sol)]
            if sc.mode is start:
                drafts += [(i, d) for d in checks_graph.check_bypass_mode(ws, sc, start)]
    findings = merge([(i, build(d, ws.root, o.lang)) for i, d in drafts])
    return ScanResult(ws, prof, scs, verdicts, findings, facts, o, sol)


def merge(items: list[tuple[int, Finding]]) -> list[MergedFinding]:
    """Same fingerprint → one finding with every scenario listed and the highest severity (SPEC §8.2)."""
    by_fp: dict[str, MergedFinding] = {}
    for idx, f in items:
        m = by_fp.get(f.fingerprint)
        if m is None:
            by_fp[f.fingerprint] = MergedFinding(f, [idx])
            continue
        if idx not in m.scenarios:
            m.scenarios.append(idx)
        if SEVERITY_ORDER.index(f.severity) > SEVERITY_ORDER.index(m.finding.severity):
            m.finding = f
    out = list(by_fp.values())
    out.sort(key=lambda m: (-SEVERITY_ORDER.index(m.finding.severity), m.finding.id, m.finding.fingerprint))
    return out

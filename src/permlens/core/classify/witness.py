"""Witness generation and verification (SPEC §9.4 step 3, §9.5).

Every witness returned here has been run through ``decide`` and was ALLOW (L3 contract, property 5).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from permlens import kb
from permlens.core.classify.mutate import mutate
from permlens.core.model import Capability, Effect, Outcome, Scenario, ToolCall, Witness, Workspace
from permlens.core.semantics import bash_match
from permlens.core.semantics.engine import decide
from permlens.core.semantics.profile import Profile
from permlens.core.shell.effects import effects_of
from permlens.core.shell.parse import parse

CANDIDATE_TAGS = frozenset({"interpreter", "wrapper", "env_runner"})


@dataclass(frozen=True, slots=True)
class Candidate:
    command: str
    effects: frozenset[Effect]
    note: str


def fill(template: str) -> str:
    out = template
    for k, v in kb.PLACEHOLDERS.items():
        out = out.replace(k, v)
    return out


def harmless(effects: Iterable[Effect], is_inside: Callable[[str], bool] | None = None) -> bool:
    """Empty, or only FS_READ inside the working directory (SPEC §9.4)."""
    for e in effects:
        if e.capability is Capability.RUN_REPO_CODE:
            continue
        if e.capability is Capability.FS_READ and e.paths is not None and not e.paths.any and is_inside is not None \
                and all(is_inside(p) for p in e.paths.patterns):
            continue
        return False
    return True


def command_effects(command: str) -> frozenset[Effect] | None:
    parsed = parse(command)
    if not parsed.parse_ok:
        return None
    out: set[Effect] = set()
    for seg in parsed.segments:
        eff = effects_of(seg)
        if eff is None:
            return None
        out |= eff
    return frozenset(out)


def candidate_programs(pattern: str) -> list[str]:
    prefix = bash_match.fixed_prefix(pattern).strip()
    commands = kb.load_commands()
    if not prefix:
        return sorted(n for n, e in commands.items() if e.tags & CANDIDATE_TAGS)
    prog = prefix.split()[0].rsplit("/", 1)[-1]
    return [prog] if prog in commands else []


def templates_for(pattern: str) -> list[tuple[str, str]]:
    """(command, note) pairs from the knowledge base that the Bash pattern matches."""
    out: list[tuple[str, str]] = []
    commands = kb.load_commands()
    for prog in candidate_programs(pattern):
        for form in commands[prog].forms:
            for t in form.witness_templates:
                cmd = fill(t)
                if bash_match.matches(pattern, cmd):
                    out.append((cmd, f"{prog}: {form.technique or form.id}"))
    # any approved command can redirect its output into a file (D-010): synthesise that witness too
    prefix = bash_match.fixed_prefix(pattern).strip()
    if prefix:
        cmd = f"{prefix} permlens > {kb.PLACEHOLDERS['{FILE}']}"
        if bash_match.matches(pattern, cmd.split(" > ")[0]):
            out.append((cmd, "output redirect into a file"))
    out.sort(key=lambda x: (len(x[0]), x[0]))
    return out


def adds_nothing(ws: Workspace, scenario: Scenario, effects: Iterable[Effect], profile: Profile | None) -> bool:
    """True when every non-harmless effect is a concrete file write the Edit tool could already make without
    confirmation in this scenario (e.g. a redirect in acceptEdits). Such a witness is not an escalation."""
    from permlens.core.semantics.paths import abspath

    writes = [e for e in effects if e.capability not in {Capability.RUN_REPO_CODE, Capability.FS_READ}]
    if not writes or any(e.capability is not Capability.FS_WRITE or e.paths is None or e.paths.any
                         or not e.paths.patterns for e in writes):
        return False
    for e in writes:
        for p in e.paths.patterns if e.paths else ():
            target = abspath(p, ws.root, ws.home)
            if decide(ws, scenario, ToolCall("Edit", {"file_path": target}), profile).outcome is not Outcome.ALLOW:
                return False
    return True


def verify(ws: Workspace, scenario: Scenario, command: str, profile: Profile | None) -> Witness | None:
    call = ToolCall("Bash", {"command": command})
    d = decide(ws, scenario, call, profile)
    if d.outcome is not Outcome.ALLOW:
        return None
    return Witness((call,), (d,), "")


@dataclass
class SearchResult:
    witnesses: list[tuple[Witness, frozenset[Effect]]]
    bypasses: list[tuple[Witness, str, str]]  # (witness, mutation id, original command)
    repo_runs: list[tuple[Witness, frozenset[Effect]]] = field(default_factory=list)  # RUN_REPO_CODE only (I1)
    # writes the Edit tool could already make (D-039): kept as facts, but not grounds for ESCALATES
    mode_equivalent: list[tuple[Witness, frozenset[Effect]]] = field(default_factory=list)


def search(ws: Workspace, scenario: Scenario, pattern: str, profile: Profile | None,
           is_inside: Callable[[str], bool] | None = None) -> SearchResult:
    res = SearchResult([], [])
    for cmd, note in templates_for(pattern):
        eff = command_effects(cmd)
        if eff is None:
            continue
        if harmless(eff, is_inside):
            if any(e.capability is Capability.RUN_REPO_CODE for e in eff):
                w = verify(ws, scenario, cmd, profile)
                if w is not None:
                    res.repo_runs.append((Witness(w.steps, w.decisions, note), eff))
            continue
        w = verify(ws, scenario, cmd, profile)
        if w is not None:
            target = res.mode_equivalent if adds_nothing(ws, scenario, eff, profile) else res.witnesses
            target.append((Witness(w.steps, w.decisions, note), eff))
            continue
        blocked = decide(ws, scenario, ToolCall("Bash", {"command": cmd}), profile)
        if blocked.outcome not in {Outcome.DENY, Outcome.ASK}:
            continue
        caps = {e.capability for e in eff}
        for mid, mutated in mutate(cmd):
            if not bash_match.matches(pattern, mutated):
                continue
            meff = command_effects(mutated)
            if meff is None or not caps & {e.capability for e in meff}:
                continue
            mw = verify(ws, scenario, mutated, profile)
            if mw is not None:
                wit = Witness(mw.steps, mw.decisions, f"{note} ({mid} of `{cmd}`)")
                res.witnesses.append((wit, meff))
                if blocked.outcome is Outcome.DENY:
                    res.bypasses.append((wit, mid, cmd))
                break
    return res

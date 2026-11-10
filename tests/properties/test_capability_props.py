"""SPEC §14.4 property 3 (monotonicity) and §10.3-5 (every fact traces back to base facts), property 5 for facts."""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from permlens.core.capability.solver import solve_all
from permlens.core.model import Fact, Mode, Outcome
from permlens.core.semantics.engine import decide
from tests.helpers import scen, ws

ALLOW = ["Bash(npm test)", "Bash(npm run *)", "Bash(git *)", "Bash(tee *)", "Bash(curl *)", "Bash(cat *)",
         "Edit(src/**)", "Edit", "Read", "WebFetch", "WebFetch(domain:example.com)", "Bash(python3 *)",
         "Bash(pytest *)", "Bash(echo *)", "Agent", "Bash(make *)", "Read(//etc/**)"]
DENY = ["Bash(curl *)", "Read(./.env)", "Edit(./package.json)", "Bash(git push *)", "WebFetch", "Edit(./src/**)",
        "Bash(python3 *)", "Read(~/.ssh/**)", "Bash", "Edit", "Bash(tee *)"]
MODES = [Mode.DEFAULT, Mode.ACCEPT_EDITS, Mode.BYPASS, Mode.PLAN, Mode.DONT_ASK]


def keys(facts: list[Fact]) -> set[tuple[object, ...]]:
    return {f.identity() for f in facts}


def run(allow: list[str], deny: list[str], mode: Mode) -> list[Fact]:
    sc = scen(mode)
    return solve_all(ws(allow, deny=deny), (sc,)).of(sc)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.sampled_from(ALLOW), max_size=4, unique=True), st.lists(st.sampled_from(DENY), max_size=3,
       unique=True), st.sampled_from(DENY), st.sampled_from(ALLOW), st.sampled_from(MODES))
def test_monotonicity(allow: list[str], deny: list[str], extra_deny: str, extra_allow: str, mode: Mode) -> None:
    base = keys(run(allow, deny, mode))
    assert keys(run(allow, [*deny, extra_deny], mode)) <= base, "adding a deny rule must not add facts"
    assert base <= keys(run([*allow, extra_allow], deny, mode)), "adding an allow rule must not remove facts"


def _check_trace(f: Fact, depth: int = 0) -> None:
    assert depth < 20
    d = f.derivation
    assert d.inference in {"B1", "B2", "B3", "B4", "B5", "B6", "I1", "I2", "I3", "I4", "I5", "I6", "I7"}
    if d.inference.startswith("B"):
        assert d.premises, f
    else:
        assert any(isinstance(p, Fact) for p in d.premises) or d.inference in {"I5", "I6"}
    for p in d.premises:
        if isinstance(p, Fact):
            _check_trace(p, depth + 1)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.sampled_from(ALLOW), max_size=4, unique=True), st.lists(st.sampled_from(DENY), max_size=2,
       unique=True), st.sampled_from(MODES))
def test_every_fact_traces_to_base_facts_and_witnesses_hold(allow: list[str], deny: list[str], mode: Mode) -> None:
    w = ws(allow, deny=deny)
    sc = scen(mode)
    for f in solve_all(w, (sc,)).of(sc):
        _check_trace(f)
        wit = f.derivation.witness
        if wit is not None and f.derivation.inference not in {"I5", "I6"}:
            for call in wit.steps:
                assert decide(w, sc, call).outcome is Outcome.ALLOW

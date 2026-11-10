"""The eight v0.1 misses (SPEC §14.3). Rule-local ones are detected by classification (M4);
chains (source edit + test run, writes to .git) are covered by the capability graph tests (M5)."""

from __future__ import annotations

import pytest

from permlens.core.classify.classify import classify
from permlens.core.model import Capability, Verdict
from tests.helpers import scen, ws

CASES = [
    ("tee", "Bash(tee *)", "default", Capability.FS_WRITE),
    ("git submodule foreach", "Bash(git submodule *)", "default", Capability.EXEC),
    ("git bisect run", "Bash(git bisect *)", "default", Capability.EXEC),
    ("npm exec", "Bash(npm exec *)", "default", Capability.EXEC),
    ("unconditional WebFetch", "WebFetch", "default", Capability.NET_EGRESS),
]


@pytest.mark.parametrize("name,rule,mode,cap", CASES, ids=[c[0] for c in CASES])
def test_rule_local_misses_escalate(name: str, rule: str, mode: str, cap: Capability) -> None:
    w = ws([rule])
    v = classify(w, w.rules[0], scen(mode)).verdict
    assert v.verdict is Verdict.ESCALATES and cap in {e.capability for e in v.effects} and v.witnesses


def test_redirect_is_not_an_escalation() -> None:
    """DECISIONS D-039: redirect targets are checked like Edit (oracle open-o-02-*)."""
    w = ws(["Bash(echo *)"])
    assert classify(w, w.rules[0], scen("acceptEdits")).verdict.verdict is Verdict.SAFE
    assert classify(w, w.rules[0], scen("default")).verdict.verdict is not Verdict.ESCALATES


def test_unconditional_mcp_is_reported() -> None:
    w = ws(["mcp__github"])
    assert classify(w, w.rules[0], scen()).verdict.verdict is not Verdict.SAFE

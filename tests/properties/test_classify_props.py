"""SPEC §14.4 property 5 (witness soundness) and property 6 (classification is total)."""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from permlens.core.classify.classify import classify, classify_all
from permlens.core.model import Mode, Outcome, RuleEffect, Verdict
from permlens.core.semantics.engine import decide
from tests.helpers import scen, ws

PROGRAMS = ["git", "npm", "curl", "python3", "find", "tee", "echo", "cat", "make", "xargs", "env", "tar", "sed",
            "mytool", "", "sudo", "awk", "docker", "npx", "ls"]
TAILS = ["", " *", "*", ":*", " run *", " -c *", " status", " * x", " push *", " -exec *"]
OTHER = ["Read", "Edit", "Write", "WebFetch", "WebFetch(domain:example.com)", "WebFetch(domain:*)", "Agent",
         "mcp__gh", "mcp__gh__get_*", "mcp__*", "Read(//etc/**)", "Edit(src/**)", "Read(~/.ssh/**)", "WebSearch",
         "Bash", "Bash(*)", "PowerShell", "Glob(src/**)", "Bash(command:rm *)", "Bash(git:* push)", "TodoWrite"]
bash_rule = st.tuples(st.sampled_from(PROGRAMS), st.sampled_from(TAILS)).map(lambda t: f"Bash({(t[0] + t[1]).strip()})")
rule = st.one_of(bash_rule, st.sampled_from(OTHER))
modes = st.sampled_from(list(Mode))


@settings(max_examples=250, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(rule, min_size=1, max_size=4), st.lists(rule, max_size=2), st.lists(rule, max_size=2), modes)
def test_classification_is_total_and_witnesses_are_sound(allow: list[str], ask: list[str], deny: list[str],
                                                         mode: Mode) -> None:
    w = ws(allow, ask, deny)
    sc = scen(mode)
    for r in w.rules:
        if r.effect is not RuleEffect.ALLOW:
            continue
        c = classify(w, r, sc)
        assert c.verdict.verdict in set(Verdict)
        for wit in c.verdict.witnesses:
            assert len(wit.steps) == len(wit.decisions)
            for call in wit.steps:
                assert decide(w, sc, call).outcome is Outcome.ALLOW
        if c.verdict.verdict is Verdict.ESCALATES:
            assert c.verdict.witnesses, c.verdict
        for bypass, _mid, _orig in c.bypasses:
            assert decide(w, sc, bypass.steps[0]).outcome is Outcome.ALLOW
    assert len(classify_all(w, sc)) >= sum(1 for r in w.rules if r.effect is RuleEffect.ALLOW) - len(allow)

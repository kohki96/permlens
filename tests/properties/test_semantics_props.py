"""SPEC §14.4 properties 1 (determinism), 2 (deny wins) and 4 (scope commutativity)."""

from __future__ import annotations

import dataclasses

from hypothesis import given, settings
from hypothesis import strategies as st

from permlens.core.model import Mode, Outcome, RuleEffect, Scope, ToolCall
from permlens.core.semantics.engine import decide
from tests.helpers import scen, ws

WORDS = ["git", "npm", "ls", "cat", "curl", "rm", "echo", "push", "run", "test", "-f", "x", ".env", "main", "a"]
word = st.sampled_from(WORDS)
command = st.lists(word, min_size=1, max_size=4).map(" ".join)
sep = st.sampled_from([" && ", " | ", "; ", " || "])
compound = st.lists(command, min_size=1, max_size=3).flatmap(
    lambda cs: st.lists(sep, min_size=len(cs) - 1, max_size=len(cs) - 1).map(
        lambda ss: cs[0] + "".join(s + c for s, c in zip(ss, cs[1:], strict=True))
    )
)
pattern = st.one_of(
    command,
    command.map(lambda c: c + " *"),
    command.map(lambda c: c + "*"),
    command.map(lambda c: c + ":*"),
    st.tuples(word, word).map(lambda t: f"{t[0]} * {t[1]}"),
)
bash_rule = pattern.map(lambda p: f"Bash({p})")
path = st.sampled_from([".env", "src/a.py", "secrets/k", "/etc/passwd", "~/.ssh/id_rsa", ".git/config"])
path_rule = st.tuples(st.sampled_from(["Read", "Edit"]), st.sampled_from(["./.env", "src/**", "//etc/**", "~/.ssh/**",
                                                                             "secrets/**", "**"])).map(
    lambda t: f"{t[0]}({t[1]})"
)
any_rule = st.one_of(bash_rule, path_rule, st.sampled_from(["Bash", "Read", "Edit", "WebFetch", "Write"]))
modes = st.sampled_from(list(Mode))
calls = st.one_of(
    compound.map(lambda c: ToolCall("Bash", {"command": c})),
    st.tuples(st.sampled_from(["Read", "Edit", "Write"]), path).map(lambda t: ToolCall(t[0], {"file_path": t[1]})),
)


@settings(max_examples=300, deadline=None)
@given(st.lists(any_rule, max_size=4), st.lists(any_rule, max_size=3), st.lists(any_rule, max_size=3), modes, calls)
def test_determinism(allow: list[str], ask: list[str], deny: list[str], mode: Mode, call: ToolCall) -> None:
    w = ws(allow, ask, deny)
    a = decide(w, scen(mode), call)
    b = decide(dataclasses.replace(w), scen(mode), call)
    assert a == b


@settings(max_examples=300, deadline=None)
@given(st.lists(any_rule, max_size=5), st.lists(any_rule, max_size=3), modes, compound)
def test_exact_bash_deny_wins(allow: list[str], ask: list[str], mode: Mode, cmd: str) -> None:
    first = cmd.split(" && ")[0].split(" | ")[0].split("; ")[0].split(" || ")[0]
    w = ws([*allow, "Bash"], ask, [f"Bash({first})"])
    assert decide(w, scen(mode), ToolCall("Bash", {"command": cmd})).outcome is Outcome.DENY


@settings(max_examples=300, deadline=None)
@given(st.lists(any_rule, max_size=5), st.lists(any_rule, max_size=3), modes, path,
       st.sampled_from(["Read", "Edit", "Write"]))
def test_path_deny_wins(allow: list[str], ask: list[str], mode: Mode, p: str, tool: str) -> None:
    deny_tool = "Read" if tool == "Read" else "Edit"
    w = ws([*allow, tool], ask, [f"{deny_tool}(//{p.lstrip('/')})" if p.startswith("/") else
                                 f"{deny_tool}({p if p.startswith('~') else './' + p})"])
    assert decide(w, scen(mode), ToolCall(tool, {"file_path": p})).outcome is Outcome.DENY


@settings(max_examples=200, deadline=None)
@given(st.lists(bash_rule, max_size=4), st.lists(bash_rule, max_size=3), st.lists(bash_rule, max_size=3), modes,
       compound, st.sampled_from([Scope.USER, Scope.PROJECT, Scope.LOCAL, Scope.MANAGED, Scope.FLAG]))
def test_scope_commutativity(allow: list[str], ask: list[str], deny: list[str], mode: Mode, cmd: str,
                             scope: Scope) -> None:
    call = ToolCall("Bash", {"command": cmd})
    base = decide(ws(allow, ask, deny, Scope.USER), scen(mode), call).outcome
    assert decide(ws(allow, ask, deny, scope), scen(mode), call).outcome is base


def test_rule_effects_are_parsed() -> None:
    w = ws(["Bash(a)"], ["Bash(b)"], ["Bash(c)"])
    assert [r.effect for r in w.rules] == [RuleEffect.ALLOW, RuleEffect.ASK, RuleEffect.DENY]

"""Japanese finding text (--lang ja): composed fixes/details and core reasons are localised."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from permlens.core.model import Rule, RuleEffect, Scope
from permlens.core.semantics.rules import ineffective_reason
from permlens.rules import i18n
from permlens.rules.base import build
from tests.helpers import src

CORPUS = Path(__file__).parents[2] / "corpus" / "configs"

REASONS = [
    "parameter rules on 'command' are ignored; use Bash(<pattern>) instead",
    "allow rules do not support the parameter form; this rule never matches",
    "Glob(path) rules never match a call; use Read(...) for the path",
    "allow rules may only use a tool-name glob after mcp__<server>__; this rule is ignored",
    "mcp__ rules do not take a parenthesised specifier; this rule is ignored",
    "':*' is only special at the end of a pattern; here the colon is matched literally",
    "auto mode drops this broad allow rule on entry",
    "deny rule Bash(rm *) (project) always takes precedence",
    "PowerShell rules are not analysed in v1.0",
    "`uname -a` uses a program or form the knowledge base does not cover",
    "the command itself is not approved: x",
    "Bash commands are not approved here",
    "the pattern has no fixed program; no verified witness was found",
    "`mytool` is not in the knowledge base",
    "arguments after `git` are free and the forms of `git` cannot be exhausted",
    "no capability tags for MCP server `acme`",
    "tool `Brandnew` is not modelled",
    "MDM (plist/registry) and server-delivered managed settings are not readable statically",
    "server-managed settings cache exists; server-delivered policy is not analyzed",
    "plugin-provided configuration is not analyzed",
    "legacy managed settings path is not read by Claude Code",
    "invalid JSON: Expecting value: line 1 column 1 (char 0)",
    "top-level JSON value is not an object",
    "front matter is not terminated by '---'",
    "invalid YAML front matter: bad",
    "front matter is not a mapping",
]


@pytest.mark.parametrize("text", REASONS)
def test_known_reasons_are_translated(text: str) -> None:
    out = i18n.reason(text)
    assert out.en == text
    assert out.ja != text and re.search(r"[ぁ-んァ-ン一-龥]", out.ja)


def test_unknown_reason_falls_back_to_english() -> None:
    assert i18n.reason("something new") == i18n.L("something new", "something new")


def test_reason_patterns_match_the_core() -> None:
    """The core's ineffective reasons are in the table (guards against wording drift)."""
    for raw in ("Bash(command:rm *)", "Glob(src/**)", "mcp__*", "mcp__x(y)", "Bash(git:* push)"):
        tool, _, rest = raw.partition("(")
        rule = Rule(raw, tool, rest[:-1] or None, RuleEffect.ALLOW, src(Scope.PROJECT))
        why = ineffective_reason(rule)
        assert why is not None
        assert i18n.reason(why).ja != why, why


_ENGLISH_FIX = re.compile(r"^(Replace|Remove|Add Edit|Deny reading|Restrict|Write it as|Use a space|List the MCP|"
                          r"Allow only|Auto mode drops)\b")


@pytest.mark.parametrize("category", ["malicious", "benign", "boundary"])
def test_corpus_findings_are_japanese(category: str, tmp_path: Path) -> None:
    from permlens.evaluate import _load
    from permlens.scan import ScanOptions, analyse

    for i, cfg in enumerate(sorted((CORPUS / category).iterdir())):
        res = analyse(_load(cfg, tmp_path / str(i)), ScanOptions(lang="ja"))
        for m in res.findings:
            assert not _ENGLISH_FIX.match(m.finding.remediation), (cfg.name, m.finding.remediation)


def test_build_picks_language() -> None:
    from permlens.core.model import Mode, Principal, Scenario, Surface
    from permlens.rules.base import Draft

    sc = Scenario(Principal.session(), Mode.DEFAULT, Surface.CLI, True)
    d = Draft("PL-L002", sc, (src(Scope.PROJECT),), "k", {"detail": i18n.L("english", "日本語")})
    assert build(d, "/r", "ja").message == "日本語。"
    assert build(d, "/r", "en").message == "english."

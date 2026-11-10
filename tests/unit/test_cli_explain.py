from __future__ import annotations

from pathlib import Path

import pytest

from permlens.cli import UsageError, main, parse_call
from permlens.textsafe import clean, md

FIX = str(Path(__file__).parents[1] / "fixtures" / "vulnerable")


def test_explain_prints_basis(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "Bash(git push origin main)", FIX, "--no-user", "--mode", "default"]) == 0
    text = capsys.readouterr().out
    assert "→  ALLOW" in text and "S6" in text and ".claude/settings.json:4 [project]" in text


def test_explain_all_modes_and_principal(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "Read(.env)", FIX, "--no-user", "--all-modes"]) == 0
    assert capsys.readouterr().out.count("→  DENY") == 6
    assert main(["explain", "Bash(ls)", FIX, "--no-user", "--principal", "subagent:reviewer"]) == 0
    assert main(["explain", "Bash(ls)", FIX, "--no-user", "--principal", "bogus"]) == 2
    assert main(["explain", "Bash(ls)", "/nonexistent/path", "--no-user"]) == 2
    assert main(["explain", "Bash(ls)", FIX, "--no-user", "--profile", "nope"]) == 2


def test_parse_call() -> None:
    assert parse_call("Bash(git log)").args == {"command": "git log"}
    assert parse_call("WebFetch(https://x)").args == {"url": "https://x"}
    assert parse_call("mcp__gh__x").args == {}
    with pytest.raises(UsageError):
        parse_call("not a call(")


def test_text_sanitising() -> None:
    assert clean("a\x1b[31mb‮c\n") == "a\\x1b[31mb\\u202ec\\n"
    assert md("<img src=x>|`") == "\\<img src=x\\>\\|\\`"

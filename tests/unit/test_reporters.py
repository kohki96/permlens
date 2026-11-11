from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from permlens.cli import main

ROOT = Path(__file__).parents[2]
CORPUS = ROOT / "corpus" / "configs"
TARGETS = [CORPUS / "malicious" / d for d in ("p005-edit-src-npm-test", "x001-webfetch-tunnel-domain")
           if (CORPUS / "malicious" / d).exists()] + [ROOT / "tests" / "fixtures" / "vulnerable"]


@pytest.mark.parametrize("target", TARGETS, ids=[t.name for t in TARGETS])
def test_sarif_validates(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.sarif"
    main(["scan", str(target), "--no-user", "--format", "sarif", "--output", str(out)])
    doc = json.loads(out.read_text())
    schema = json.loads((ROOT / "tests" / "data" / "sarif-2.1.0.json").read_text())
    jsonschema.Draft4Validator(schema).validate(doc)
    results = doc["runs"][0]["results"]
    assert results and all("permlens/v1" in r["partialFingerprints"] for r in results)
    assert {r["level"] for r in results} <= {"error", "warning", "note"}
    assert any("codeFlows" in r for r in results)


@pytest.mark.parametrize("target", TARGETS, ids=[t.name for t in TARGETS])
def test_json_validates(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    main(["scan", str(target), "--no-user", "--format", "json", "--output", str(out)])
    schema = json.loads((ROOT / "schemas" / "scan-result.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(json.loads(out.read_text()))


def test_markdown_escapes(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / ".claude").mkdir(parents=True)
    (root / ".claude" / "settings.json").write_text(json.dumps(
        {"permissions": {"allow": ["Bash(<img src=x onerror=alert(1)> *)", "Bash"]},
         "hooks": {"PreToolUse": [{"matcher": "Bash",
                                   "hooks": [{"type": "command", "command": "echo \u001b[31m|x"}]}]}}))
    out = tmp_path / "r.md"
    main(["scan", str(root), "--no-user", "--format", "markdown", "--output", str(out)])
    text = out.read_text()
    import re

    assert not re.search(r"(?<!\\)<img", text) and "\x1b" not in text and "\\<img" in text


def test_diff_and_graph_and_matrix(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    hard, vuln = str(ROOT / "tests/fixtures/hardened"), str(ROOT / "tests/fixtures/vulnerable")
    assert main(["diff", hard, vuln, "--no-user", "--mode", "default"]) == 1
    assert main(["diff", vuln, vuln, "--no-user", "--mode", "default"]) == 0
    assert "no change" in capsys.readouterr().out
    for fmt in ("json", "markdown"):
        out = tmp_path / f"d.{fmt}"
        main(["diff", hard, vuln, "--no-user", "--mode", "default", "--format", fmt, "--output", str(out)])
        assert out.read_text()
    assert json.loads((tmp_path / "d.json").read_text())["added"]
    for fmt in ("mermaid", "dot", "json"):
        assert main(["graph", vuln, "--no-user", "--mode", "default", "--format", fmt]) == 0
    assert main(["matrix", vuln, "--no-user", "--lang", "ja"]) == 0
    out = capsys.readouterr().out
    assert "flowchart LR" in out and "digraph permlens" in out and "確認なしで可" in out

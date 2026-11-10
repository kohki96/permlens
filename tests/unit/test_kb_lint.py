from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import yaml

from permlens import kb
from permlens.cli import main


def test_bundled_kb_is_clean() -> None:
    assert kb.lint() == []


def test_bundled_kb_matches_json_schema() -> None:
    schema = json.loads((kb.kb_dir() / "schema.json").read_text())
    for path in sorted((kb.kb_dir() / "commands").glob("*.yaml")):
        jsonschema.validate(yaml.safe_load(path.read_text()), schema)


def test_lint_reports_errors(tmp_path: Path) -> None:
    (tmp_path / "commands").mkdir()
    (tmp_path / "commands" / "foo.yaml").write_text(
        "program: bar\ntags: [nope]\nforms:\n  - id: Bad\n    match: {weird: 1, args_regex: '('}\n"
        "    effects: [{capability: NOPE, paths: 'zzz'}]\n    witness_templates: ['{X}']\n"
    )
    (tmp_path / "commands" / "empty.yaml").write_text("program: empty\ntags: []\nforms: []\n")
    (tmp_path / "commands" / "broken.yaml").write_text("program: [\n")
    errs = "\n".join(kb.lint(tmp_path))
    for needle in ("file name", "unknown tag", "bad id", "unknown match key", "args_regex", "capability",
                   "bad paths", "placeholder", "at least one form", "YAML error"):
        assert needle in errs


def test_cli_kb(capsys: object) -> None:
    assert main(["kb", "lint"]) == 0
    assert main(["kb", "list"]) == 0
    assert main(["nope"]) == 2

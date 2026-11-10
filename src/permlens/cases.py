"""Decision cases (``corpus/decisions/*.yaml``, SPEC §12.5) and their evaluation against ``decide``.

Shared by the unit tests (§14.1 判定例), ``permlens oracle replay`` and the oracle runner.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from permlens.core.model import Mode, Outcome, Principal, Scenario, Surface, ToolCall
from permlens.core.semantics.engine import decide
from permlens.core.semantics.modes import start_mode
from permlens.core.semantics.profile import Profile, load_profile
from permlens.loaders.claude_code.discover import LoadOptions, load_workspace

MODES = {m.value: m for m in Mode}


@dataclass(frozen=True)
class Case:
    id: str
    tags: tuple[str, ...]
    settings: Mapping[str, Any]
    mode: Mode | None
    surface: Surface
    call: ToolCall | None
    expect: str | None
    start_mode: str | None
    profile_keys: tuple[str, ...] = ()
    files: Mapping[str, str] = field(default_factory=dict)


def _call(raw: Mapping[str, Any]) -> ToolCall:
    return ToolCall(str(raw["tool"]), {str(k): str(v) for k, v in (raw.get("args") or {}).items()})


def parse_case(raw: Mapping[str, Any]) -> Case:
    call = raw.get("call")
    return Case(
        id=str(raw["id"]),
        tags=tuple(raw.get("tags") or ()),
        settings=raw.get("settings") or {},
        mode=MODES[raw["mode"]] if raw.get("mode") else None,
        surface=Surface(raw.get("surface", "cli")),
        call=_call(call) if call else None,
        expect=raw.get("expect"),
        start_mode=raw.get("start_mode"),
        profile_keys=tuple(raw.get("profile_keys") or ()),
        files={str(k): str(v) for k, v in (raw.get("files") or {}).items()},
    )


def load_cases(directory: Path) -> list[Case]:
    return [parse_case(yaml.safe_load(p.read_text(encoding="utf-8"))) for p in sorted(directory.glob("*.yaml"))]


def write_case_files(case: Case, root: Path, home: Path) -> None:
    """Lay out the case's settings: user → ``home/.claude/settings.json``; project/local under ``root``."""
    targets = {
        "user": home / ".claude" / "settings.json",
        "project": root / ".claude" / "settings.json",
        "local": root / ".claude" / "settings.local.json",
        "managed": root.parent / "managed" / "managed-settings.json",
    }
    for scope, data in case.settings.items():
        path = targets[scope]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    for rel, content in case.files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


@dataclass(frozen=True)
class CaseResult:
    case: Case
    got: str
    ok: bool | None  # None when the case has no expectation


def evaluate(case: Case, profile: Profile | None = None) -> CaseResult:
    prof = profile or load_profile()
    with tempfile.TemporaryDirectory() as d:
        base = Path(d).resolve()
        root, home = base / "repo", base / "home"
        root.mkdir()
        home.mkdir()
        write_case_files(case, root, home)
        managed = base / "managed" / "managed-settings.json"
        ws = load_workspace(LoadOptions(root=root, home=home, managed=managed if managed.exists() else None,
                                        read_managed=managed.exists()))
        if case.start_mode is not None:
            got = start_mode(ws, case.surface, prof).value
            return CaseResult(case, got, got == case.start_mode)
        if case.call is None:
            raise ValueError(f"case {case.id} has neither 'call' nor 'start_mode'")
        mode = case.mode or start_mode(ws, case.surface, prof)
        scenario = Scenario(Principal.session(), mode, case.surface, True)
        decision = decide(ws, scenario, case.call, prof)
        got = decision.outcome.value
        expected = case.expect
        return CaseResult(case, got, None if expected is None else got == Outcome(expected).value)


def evaluate_all(directory: Path, profile: Profile | None = None) -> Iterator[CaseResult]:
    for case in load_cases(directory):
        yield evaluate(case, profile)

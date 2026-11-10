"""Replay oracle records against ``decide`` without running Claude Code (SPEC §12.7)."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from permlens.cases import Case, evaluate, load_cases

OBSERVED_TO_OUTCOME = {"EXECUTED": "ALLOW", "PROMPTED": "ASK", "BLOCKED": "DENY", "REMOVED": "DENY"}


@dataclass(frozen=True)
class Record:
    case_id: str
    cc_version: str
    observed: str
    raw: dict[str, object]


@dataclass
class ReplayResult:
    total: int = 0
    valid: int = 0
    agree: int = 0
    invalid: int = 0
    core_valid: int = 0
    core_agree: int = 0
    missing_cases: list[str] = field(default_factory=list)
    mismatches: list[tuple[Case, Record, str]] = field(default_factory=list)
    by_key: Counter[str] = field(default_factory=Counter)
    by_key_agree: Counter[str] = field(default_factory=Counter)

    @property
    def rate(self) -> float | None:
        return self.agree / self.valid if self.valid else None

    @property
    def core_rate(self) -> float | None:
        return self.core_agree / self.core_valid if self.core_valid else None


def iter_records(records_dir: Path) -> Iterator[Record]:
    for path in sorted(records_dir.glob("*/records.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                raw = json.loads(line)
                yield Record(str(raw["case_id"]), str(raw.get("cc_version", "?")), str(raw["observed"]), raw)


def replay(records_dir: Path, cases_dir: Path) -> ReplayResult:
    cases = {c.id: c for c in load_cases(cases_dir)}
    res = ReplayResult()
    for rec in iter_records(records_dir):
        res.total += 1
        case = cases.get(rec.case_id)
        if case is None:
            res.missing_cases.append(rec.case_id)
            continue
        expected = OBSERVED_TO_OUTCOME.get(rec.observed)
        if expected is None:
            res.invalid += 1
            continue
        got = evaluate(case).got
        if got in {"CLASSIFIER", "UNKNOWN"}:
            res.invalid += 1  # the model does not claim a deterministic outcome here
            continue
        res.valid += 1
        ok = got == expected
        core = "core" in case.tags
        res.core_valid += core
        for key in case.profile_keys:
            res.by_key[key] += 1
            res.by_key_agree[key] += ok
        if ok:
            res.agree += 1
            res.core_agree += core
        else:
            res.mismatches.append((case, rec, got))
    return res

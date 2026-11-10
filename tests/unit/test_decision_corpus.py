"""SPEC §14.1 判定例: every case in corpus/decisions must match ``decide`` exactly."""

from __future__ import annotations

from pathlib import Path

import pytest

from permlens.cases import evaluate, load_cases

CORPUS = Path(__file__).parents[2] / "corpus" / "decisions"
CASES = load_cases(CORPUS)


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_decision_case(case: object) -> None:
    from permlens.cases import Case

    assert isinstance(case, Case)
    result = evaluate(case)
    expected = case.start_mode or case.expect
    assert result.ok is not False, f"{case.id}: expected {expected}, got {result.got}"


def test_corpus_is_not_empty() -> None:
    assert len(CASES) >= 40

"""SPEC §14.3: labelled corpus. Every config must meet its expected.yaml, and the metrics must meet the targets."""

from __future__ import annotations

from pathlib import Path

import pytest

from permlens.evaluate import Metrics, evaluate

CORPUS = Path(__file__).parents[2] / "corpus" / "configs"


@pytest.fixture(scope="module")
def metrics() -> Metrics:
    return evaluate(CORPUS)


def test_corpus_size(metrics: Metrics) -> None:
    cats = [r.category for r in metrics.results]
    assert cats.count("malicious") >= 40 and cats.count("benign") >= 40 and cats.count("boundary") >= 20


def test_every_rule_has_a_malicious_example(metrics: Metrics) -> None:
    from permlens.rules.base import catalog

    covered = {i for r in metrics.results if r.category == "malicious" for i in r.expected.get("must", [])}
    assert set(catalog()) - covered == set()


def test_each_config_meets_its_labels(metrics: Metrics) -> None:
    bad = [(r.name, r.missing, r.forbidden, r.too_low) for r in metrics.results
           if r.missing or r.forbidden or r.too_low]
    assert bad == []


def test_metric_targets(metrics: Metrics) -> None:
    assert (metrics.precision() or 0) >= 0.95
    assert (metrics.recall() or 0) >= 0.90
    assert metrics.benign_false_positives() == 0
    assert metrics.unclassified() == 0
    assert metrics.scan_seconds_1000_rules is not None and metrics.scan_seconds_1000_rules < 5

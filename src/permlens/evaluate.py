"""Corpus evaluation (SPEC §14.3): run permlens over ``corpus/configs`` and compute the metrics.

Labels come from ``expected.yaml`` (written from attack scenarios before looking at permlens output).
"""

from __future__ import annotations

import shutil
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from permlens.core.model import SEVERITY_ORDER, Mode, Severity, Verdict
from permlens.loaders.claude_code.discover import LoadOptions, load_workspace
from permlens.scan import ScanOptions, ScanResult, analyse

HIGH_PLUS = {Severity.HIGH, Severity.CRITICAL}


@dataclass
class ConfigResult:
    name: str
    category: str
    expected: dict[str, Any]
    found: dict[str, Severity]
    missing: list[str]
    forbidden: list[str]
    too_low: list[str]
    high_ids: list[str]
    verdicts: Counter[Verdict]
    unclassified: int
    oracle_confirmed: bool


@dataclass
class Metrics:
    results: list[ConfigResult] = field(default_factory=list)
    scan_seconds_1000_rules: float | None = None

    def _sel(self, oracle_only: bool) -> list[ConfigResult]:
        return [r for r in self.results if r.oracle_confirmed] if oracle_only else self.results

    def precision(self, oracle_only: bool = False) -> float | None:
        """HIGH+ findings that the labels call for, over all HIGH+ findings (malicious configs)."""
        rs = [r for r in self._sel(oracle_only) if r.category == "malicious"]
        total = sum(len(r.high_ids) for r in rs)
        good = sum(sum(1 for i in r.high_ids if i in r.expected.get("must", [])) for r in rs)
        return good / total if total else None

    def recall(self, oracle_only: bool = False) -> float | None:
        rs = self._sel(oracle_only)
        total = sum(len(r.expected.get("must", [])) for r in rs)
        got = total - sum(len(r.missing) for r in rs)
        return got / total if total else None

    def benign_false_positives(self) -> int:
        return sum(len(r.high_ids) for r in self.results if r.category in {"benign", "boundary"})

    def unclassified(self) -> int:
        return sum(r.unclassified for r in self.results)

    def unverified_share(self) -> float | None:
        c: Counter[Verdict] = Counter()
        for r in self.results:
            c.update(r.verdicts)
        total = sum(c.values())
        return c[Verdict.UNVERIFIED] / total if total else None


def _load(config: Path, home: Path) -> Any:
    user = config / "user-settings.json"
    if user.exists():
        (home / ".claude").mkdir(parents=True, exist_ok=True)
        shutil.copy(user, home / ".claude" / "settings.json")
    return load_workspace(LoadOptions(root=config, home=home, read_managed=False))


def run_config(config: Path, category: str) -> tuple[ConfigResult, ScanResult]:
    expected = yaml.safe_load((config / "expected.yaml").read_text(encoding="utf-8")) or {}
    modes = tuple(Mode(m) for m in expected.get("modes") or ())
    with tempfile.TemporaryDirectory() as d:
        ws = _load(config, Path(d))
        res = analyse(ws, ScanOptions(modes=modes))
    found: dict[str, Severity] = {}
    for m in res.findings:
        cur = found.get(m.finding.id)
        if cur is None or SEVERITY_ORDER.index(m.finding.severity) > SEVERITY_ORDER.index(cur):
            found[m.finding.id] = m.finding.severity
    must = list(expected.get("must") or [])
    must_not = list(expected.get("must_not") or [])
    too_low = [i for i, s in (expected.get("min_severity") or {}).items()
               if i in found and SEVERITY_ORDER.index(found[i]) < SEVERITY_ORDER.index(Severity(s))]
    high_ids = sorted({m.finding.id for m in res.findings if m.finding.severity in HIGH_PLUS})
    verdicts = Counter(res.verdict_summary())
    rules = sum(1 for r in ws.rules if r.effect.value == "allow")
    return ConfigResult(
        name=config.name, category=category, expected=expected, found=found,
        missing=[i for i in must if i not in found], forbidden=[i for i in must_not if i in found], too_low=too_low,
        high_ids=high_ids, verdicts=verdicts, unclassified=max(0, rules - sum(verdicts.values())),
        oracle_confirmed=bool(expected.get("oracle_confirmed")),
    ), res


def evaluate(corpus: Path) -> Metrics:
    m = Metrics()
    for category in ("malicious", "benign", "boundary"):
        for config in sorted((corpus / category).glob("*/")):
            if (config / "expected.yaml").exists():
                m.results.append(run_config(config, category)[0])
    m.scan_seconds_1000_rules = speed()
    return m


def speed(n: int = 1000) -> float:
    """Scan time for a settings file with ``n`` allow rules (SPEC §14.3 速度)."""
    import json

    progs = ["git", "npm", "make", "cargo", "python3", "curl", "ls", "cat", "echo", "mytool", "docker", "tee"]
    rules = [f"Bash({progs[i % len(progs)]} sub{i} *)" if i % 3 else f"Bash({progs[i % len(progs)]} exact{i})"
             for i in range(n)]
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / ".claude").mkdir()
        (root / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": rules}}))
        ws = load_workspace(LoadOptions(root=root, home=None, read_managed=False))
        t0 = time.perf_counter()
        analyse(ws, ScanOptions(modes=(Mode.DEFAULT,)))
        return time.perf_counter() - t0


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x * 100:.1f}%"


def report(m: Metrics) -> str:
    cats = Counter(r.category for r in m.results)
    lines = [
        "# 評価結果(SPEC §14.3)", "",
        f"コーパス: 悪性 {cats['malicious']} 件 / 良性 {cats['benign']} 件 / 境界 {cats['boundary']} 件", "",
        "| 指標 | 値 | 目標 |", "| --- | --- | --- |",
        f"| 検出の適合率(HIGH 以上) | {_pct(m.precision())} | 95% 以上 |",
        f"| 検出の再現率 | {_pct(m.recall())} | 90% 以上 |",
        f"| 良性・境界での HIGH 以上の検出 | {m.benign_false_positives()} 件 | 0 件 |",
        f"| 分類されなかった allow ルール | {m.unclassified()} 件 | 0 件 |",
        f"| UNVERIFIED の割合 | {_pct(m.unverified_share())} | 報告のみ |",
        f"| ルール 1,000 件のスキャン時間 | {m.scan_seconds_1000_rules:.2f} 秒 | 5 秒以内 |"
        if m.scan_seconds_1000_rules is not None else "| ルール 1,000 件のスキャン時間 | 未計測 | 5 秒以内 |",
        "",
        f"`oracle_confirmed: true` の部分集合: 適合率 {_pct(m.precision(True))}、再現率 {_pct(m.recall(True))}"
        f"({sum(1 for r in m.results if r.oracle_confirmed)} 件)", "",
        "## 期待と一致しなかった設定", "",
    ]
    bad = [r for r in m.results if r.missing or r.forbidden or r.too_low or
           (r.category != "malicious" and r.high_ids)]
    if not bad:
        lines.append("なし。")
    else:
        lines += ["| 設定 | 種類 | 見逃し | 出てはならない検出 | 重大度不足 | HIGH 以上 |",
                  "| --- | --- | --- | --- | --- | --- |"]
        lines += [f"| `{r.name}` | {r.category} | {', '.join(r.missing) or '—'} | {', '.join(r.forbidden) or '—'} | "
                  f"{', '.join(r.too_low) or '—'} | {', '.join(r.high_ids) or '—'} |" for r in bad]
    return "\n".join(lines) + "\n"

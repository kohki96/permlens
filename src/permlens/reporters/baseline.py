"""Baselines: suppress known findings by fingerprint (SPEC §13.2)."""

from __future__ import annotations

import json
from pathlib import Path

from permlens.scan import ScanResult


def load(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("fingerprints", []) if isinstance(data, dict) else data
    return {str(x["fingerprint"] if isinstance(x, dict) else x) for x in items}


def apply_baseline(res: ScanResult, path: Path) -> None:
    known = load(path)
    res.findings = [m for m in res.findings if m.finding.fingerprint not in known]


def write_baseline(results: list[ScanResult], path: Path) -> None:
    items = sorted(({"fingerprint": m.finding.fingerprint, "id": m.finding.id, "title": m.finding.title}
                    for r in results for m in r.findings), key=lambda x: (x["id"], x["fingerprint"]))
    path.write_text(json.dumps({"version": 1, "fingerprints": items}, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")

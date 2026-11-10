"""JSON output (SPEC §13.5). Shape is pinned by schemas/scan-result.schema.json."""

from __future__ import annotations

import json
import os
from typing import Any

from permlens import __version__
from permlens.core.model import Decision, Derivation, Fact, Source, Witness
from permlens.scan import ScanResult

SCHEMA_VERSION = "1"


def _rel(path: str, root: str) -> str:
    return os.path.relpath(path, root) if path.startswith(root) else path


def source(s: Source, root: str) -> dict[str, Any]:
    return {"path": _rel(s.path, root), "line": s.line, "scope": s.scope.value, "pointer": s.pointer,
            "repo_shipped": s.repo_shipped}


def decision(d: Decision) -> list[dict[str, Any]]:
    return [{"step": b.step, "detail": b.detail, "rule": b.rule.raw if b.rule else None,
             "profile_key": b.profile_key, "confidence": b.confidence.value} for b in d.basis]


def witness(w: Witness | None) -> list[dict[str, Any]]:
    if w is None:
        return []
    return [{"tool": c.tool, "args": dict(c.args), "outcome": d.outcome.value, "basis": decision(d)}
            for c, d in zip(w.steps, w.decisions, strict=True)]


def derivation(d: Derivation | None, depth: int = 0) -> dict[str, Any]:
    if d is None or depth > 12:
        return {}
    prem: list[Any] = []
    for p in d.premises:
        if isinstance(p, Fact):
            prem.append({"fact": fact_key(p), "derivation": derivation(p.derivation, depth + 1)})
        else:
            prem.append({"basis": str(p)})
    return {"inference": d.inference, "premises": prem, "witness": witness(d.witness)}


def fact_key(f: Fact) -> dict[str, Any]:
    return {"principal": f.principal.label(), "capability": f.capability.value, "contained": f.contained,
            "paths": None if f.paths is None else ("*" if f.paths.any else list(f.paths.patterns)),
            "hosts": None if f.hosts is None else ("*" if f.hosts.any else list(f.hosts.patterns))}


def result(res: ScanResult) -> dict[str, Any]:
    root = res.workspace.root
    scen_index = {sc: i for i, sc in enumerate(res.scenarios)}
    a = res.profile.agreement
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "permlens", "version": __version__},
        "profile": {"name": res.profile.name, "applies_to": res.profile.applies_to,
                    "agreement": {"rate": a.rate, "cases": a.cases}},
        "workspace": {"root": root, "trusted": res.options.trusted,
                      "files": sorted({_rel(r.source.path, root) for r in res.workspace.rules}),
                      "issues": [{"kind": i.kind, "message": i.message, **source(i.source, root)}
                                 for i in res.workspace.issues]},
        "scenarios": [{"principal": {"kind": s.principal.kind, "name": s.principal.name, "via": list(s.principal.via)},
                       "mode": s.mode.value, "surface": s.surface.value} for s in res.scenarios],
        "rule_verdicts": [{"rule": v.rule.raw, "verdict": v.verdict.value, "scenario": scen_index.get(v.scenario, i),
                           "reason": v.reason, "source": source(v.rule.source, root),
                           "effects": [e.capability.value for e in v.effects]} for i, v in res.verdicts],
        "facts": [{**fact_key(f), "derivation": derivation(f.derivation)} for f in res.facts],
        "findings": [{"id": m.finding.id, "title": m.finding.title, "severity": m.finding.severity.value,
                      "confidence": m.finding.confidence.value, "fingerprint": m.finding.fingerprint,
                      "scenarios": sorted(m.scenarios), "capability": m.finding.capability.value
                      if m.finding.capability else None, "message": m.finding.message,
                      "witness": witness(m.finding.witness), "derivation": derivation(m.finding.derivation),
                      "sources": [source(s, root) for s in m.finding.sources],
                      "remediation": m.finding.remediation, "references": list(m.finding.references)}
                     for m in res.findings],
        "summary": {"by_severity": dict(res.severity_counts()),
                    "by_verdict": {k.value: v for k, v in res.verdict_summary().items()}},
    }


def render_many(results: list[ScanResult]) -> str:
    docs = [result(r) for r in results]
    return json.dumps(docs[0] if len(docs) == 1 else docs, ensure_ascii=False, indent=2)

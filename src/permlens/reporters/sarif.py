"""SARIF 2.1.0 output for GitHub code scanning (SPEC §13.6)."""

from __future__ import annotations

import json
import os
from typing import Any

from permlens import __version__
from permlens.core.model import Severity, Source
from permlens.rules.base import catalog, messages
from permlens.scan import ScanResult
from permlens.textsafe import clean

LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note",
         Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0",
                     Severity.INFO: "1.0"}
HELP_BASE = "https://github.com/kohki96/permlens/blob/main/docs/rules/"


def _uri(path: str, root: str) -> str:
    rel = os.path.relpath(path, root) if path.startswith(root) else path
    return rel.replace(os.sep, "/")


def _location(s: Source, root: str) -> dict[str, Any]:
    loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": _uri(s.path, root),
                                                                     "uriBaseId": "%SRCROOT%"}}}
    if s.line:
        loc["physicalLocation"]["region"] = {"startLine": s.line}
    return loc


def _rules() -> list[dict[str, Any]]:
    msgs = messages("en")
    out: list[dict[str, Any]] = []
    for rid, meta in sorted(catalog().items()):
        sev = str(meta["severity"])
        level_sev = Severity(sev) if sev in {s.value for s in Severity} else Severity.HIGH
        out.append({
            "id": rid,
            "name": rid.replace("-", ""),
            "shortDescription": {"text": msgs[rid]["title"]},
            "helpUri": f"{HELP_BASE}{rid}.md",
            "defaultConfiguration": {"level": LEVEL[level_sev]},
            "properties": {"tags": ["security", *list(meta.get("references") or [])],
                           "security-severity": SECURITY_SEVERITY[level_sev]},
        })
    return out


def _result(res: ScanResult, i: int) -> dict[str, Any]:
    m = res.findings[i]
    f, root = m.finding, res.workspace.root
    r: dict[str, Any] = {
        "ruleId": f.id,
        "level": LEVEL[f.severity],
        "message": {"text": clean(f"{f.message} Fix: {f.remediation}")},
        "partialFingerprints": {"permlens/v1": f.fingerprint},
        "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "confidence": f.confidence.value,
                       "scenarios": [res.scenarios[j].label() for j in m.scenarios]},
    }
    if f.sources:
        r["locations"] = [_location(f.sources[0], root)]
        if len(f.sources) > 1:
            r["relatedLocations"] = [{"id": n, **_location(s, root)} for n, s in enumerate(f.sources[1:], 1)]
    else:
        r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": ".claude/settings.json",
                                                                     "uriBaseId": "%SRCROOT%"}}}]
    if f.witness is not None:
        steps = []
        for call, d in zip(f.witness.steps, f.witness.decisions, strict=True):
            rule = d.basis[-1].rule
            loc = _location(rule.source, root) if rule is not None else r["locations"][0]
            loc = {**loc, "message": {"text": clean(f"{call.render()} → {d.outcome.value}")}}
            steps.append({"location": loc})
        r["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
    return r


def document(results: list[ScanResult]) -> dict[str, Any]:
    runs = []
    for res in results:
        runs.append({
            "tool": {"driver": {"name": "permlens", "version": __version__, "semanticVersion": __version__,
                                "informationUri": "https://github.com/kohki96/permlens", "rules": _rules()}},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": "file://" + res.workspace.root.rstrip("/") + "/"}},
            "results": [_result(res, i) for i in range(len(res.findings))],
            "properties": {"profile": res.profile.name,
                           "agreement": res.profile.agreement.rate},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}


def render(results: list[ScanResult]) -> str:
    return json.dumps(document(results), ensure_ascii=False, indent=2)

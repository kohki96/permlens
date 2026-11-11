"""``permlens diff BASE HEAD``: capabilities that a configuration change makes reachable (SPEC §13.1)."""

from __future__ import annotations

from dataclasses import dataclass

from permlens.core.model import Capability, Fact, Severity
from permlens.rules.base import base_severity
from permlens.scan import ScanResult

FactKey = tuple[str, str, str, bool]


@dataclass(frozen=True)
class FactRow:
    key: FactKey
    fact: Fact
    severity: Severity

    def cells(self) -> tuple[str, str, str]:
        scen, cap, target, contained = self.key
        what = f"{cap}({target})" + (" sandboxed" if contained else "")
        return scen, what, self.fact.derivation.inference


def _target(f: Fact) -> str:
    if f.paths is not None:
        return "*" if f.paths.any else ",".join(sorted(f.paths.patterns))
    if f.hosts is not None:
        return "*" if f.hosts.any else ",".join(sorted(f.hosts.patterns))
    return ""


def rows(res: ScanResult) -> dict[FactKey, FactRow]:
    out: dict[FactKey, FactRow] = {}
    sol = res.solution
    if sol is None:
        return out
    for sc, facts in sol.facts.items():
        if sc.principal.kind != "session":
            continue
        for f in facts:
            key = (f"{sc.principal.label()}@{sc.mode.value}", f.capability.value, _target(f), f.contained)
            any_t = bool((f.paths and f.paths.any) or (f.hosts and f.hosts.any))
            sev = base_severity(f.capability, contained=f.contained, any_target=any_t)
            if f.capability in {Capability.INGEST_UNTRUSTED, Capability.RUN_REPO_CODE}:
                sev = Severity.INFO
            out.setdefault(key, FactRow(key, f, sev))
    return out


def compare(base: ScanResult, head: ScanResult) -> tuple[list[FactRow], list[FactRow]]:
    b, h = rows(base), rows(head)
    added = [h[k] for k in sorted(set(h) - set(b))]
    removed = [b[k] for k in sorted(set(b) - set(h))]
    return added, removed

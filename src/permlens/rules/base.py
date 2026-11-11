"""Finding construction: catalog, messages, severity (SPEC §11.2), confidence and fingerprints (§7)."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from permlens.core.model import (
    CONFIDENCE_ORDER,
    Capability,
    Confidence,
    Derivation,
    Fact,
    Finding,
    Scenario,
    Severity,
    Source,
    Witness,
    shift_severity,
    weakest,
)
from permlens.rules.i18n import pick
from permlens.textsafe import clean


def _rules_dir() -> Path:
    return Path(str(resources.files("permlens") / "rules"))


@cache
def catalog() -> Mapping[str, Mapping[str, Any]]:
    data = yaml.safe_load((_rules_dir() / "catalog.yaml").read_text(encoding="utf-8"))
    return dict(data["rules"])


@cache
def messages(lang: str) -> Mapping[str, Mapping[str, str]]:
    name = "ja" if lang == "ja" else "en"
    return dict(yaml.safe_load((_rules_dir() / "messages" / f"{name}.yaml").read_text(encoding="utf-8")))


class _Safe(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def render(template: str, values: Mapping[str, object]) -> str:
    return template.format_map(_Safe({k: clean(str(v)) for k, v in values.items()}))


def base_severity(cap: Capability | None, contained: bool = False, any_target: bool = False,
                  outside_workdir: bool = False, exfil_any_host: bool | None = None) -> Severity:
    """SPEC §11.2 table."""
    if exfil_any_host is not None:
        return Severity.HIGH if exfil_any_host else Severity.MEDIUM
    if cap is Capability.CONFIG_WRITE or (cap is Capability.EXEC and not contained):
        return Severity.HIGH
    if cap is Capability.EXEC and contained:
        return Severity.MEDIUM
    if cap is Capability.FS_WRITE and (outside_workdir or any_target):
        return Severity.MEDIUM
    if cap is Capability.NET_EGRESS and any_target:
        return Severity.MEDIUM
    return Severity.LOW


def adjust(sev: Severity, repo_shipped: bool, only_user_invocable_skill: bool) -> Severity:
    """Raise one step for repository-shipped configuration, lower one for user-only skills; net ±1 at most."""
    steps = (1 if repo_shipped else 0) - (1 if only_user_invocable_skill else 0)
    return shift_severity(sev, max(-1, min(1, steps)))


def fingerprint(rule_id: str, root: str, sources: tuple[Source, ...], key: str, principal: str,
                capability: Capability | None) -> str:
    rel = os.path.relpath(sources[0].path, root) if sources and sources[0].path.startswith(root) else (
        sources[0].path if sources else "")
    raw = "|".join([rule_id, rel, key, principal, capability.value if capability else ""])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def witness_confidence(w: Witness | None) -> list[Confidence]:
    if w is None:
        return []
    return [b.confidence for d in w.decisions for b in d.basis]


def derivation_confidence(d: Derivation | None) -> list[Confidence]:
    if d is None:
        return []
    out = witness_confidence(d.witness)
    for p in d.premises:
        if isinstance(p, Fact):
            out += derivation_confidence(p.derivation)
    return out


@dataclass
class Draft:
    """Everything needed to build a Finding; ``values`` fill the message templates."""

    id: str
    scenario: Scenario
    sources: tuple[Source, ...]
    key: str
    values: dict[str, object] = field(default_factory=dict)
    capability: Capability | None = None
    severity: Severity | None = None
    witness: Witness | None = None
    derivation: Derivation | None = None
    extra_confidence: tuple[Confidence, ...] = ()


def build(d: Draft, root: str, lang: str) -> Finding:
    meta = catalog()[d.id]
    msg = messages(lang)[d.id]
    cap_conf = Confidence(meta.get("confidence_cap", "MODEL"))
    if meta.get("heuristic"):
        conf = Confidence.HEURISTIC
    else:
        involved = [*witness_confidence(d.witness), *derivation_confidence(d.derivation), *d.extra_confidence]
        conf = weakest([*involved, cap_conf]) if involved else min(cap_conf, Confidence.MODEL,
                                                                   key=CONFIDENCE_ORDER.index)
    sev = d.severity
    if sev is None:
        raw = str(meta["severity"])
        sev = Severity(raw) if raw in {s.value for s in Severity} else Severity.LOW
    values = {"principal": d.scenario.principal.label(), "mode": d.scenario.mode.value,
              **{k: pick(v, lang) for k, v in d.values.items()}}
    if "witness" not in values and d.witness is not None:
        values["witness"] = " → ".join(c.render() for c in d.witness.steps)
    if "capability" not in values and d.capability is not None:
        values["capability"] = d.capability.value
    remediation = render(msg["remediation"], values)
    if remediation.strip() in {"{fix}", ""}:
        remediation = render(str(values.get("fix", "")), {})
    return Finding(
        id=d.id,
        title=msg["title"],
        severity=sev,
        confidence=conf,
        scenario=d.scenario,
        capability=d.capability,
        message=render(msg["message"], values),
        witness=d.witness,
        derivation=d.derivation,
        sources=d.sources,
        remediation=remediation,
        references=tuple(meta.get("references") or ()),
        fingerprint=fingerprint(d.id, root, d.sources, d.key, d.scenario.principal.name, d.capability),
    )

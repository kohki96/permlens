"""Version profiles: every version-dependent constant lives in profiles/claude-code/*.yaml (SPEC §8.6)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from permlens.core.model import Confidence


@dataclass(frozen=True, slots=True)
class ProfileKey:
    name: str
    value: Any
    confidence: Confidence
    since: str | None


@dataclass(frozen=True, slots=True)
class Agreement:
    rate: float | None
    cases: int


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    applies_to: str
    docs_snapshot: str
    keys: Mapping[str, ProfileKey]
    agreement: Agreement

    def get(self, name: str) -> Any:
        return self.keys[name].value

    def conf(self, name: str) -> Confidence:
        return self.keys[name].confidence

    def str_list(self, name: str) -> tuple[str, ...]:
        value = self.keys[name].value
        return tuple(str(v) for v in value) if isinstance(value, list) else ()


def profiles_dir() -> Path:
    return Path(str(resources.files("permlens") / "profiles" / "claude-code"))


def parse_profile(raw: Mapping[str, Any]) -> Profile:
    keys: dict[str, ProfileKey] = {}
    for name, spec in (raw.get("keys") or {}).items():
        keys[str(name)] = ProfileKey(
            name=str(name),
            value=spec.get("value"),
            confidence=Confidence(spec.get("confidence", "MODEL")),
            since=str(spec["since"]) if spec.get("since") is not None else None,
        )
    agr = raw.get("agreement") or {}
    rate = agr.get("rate")
    return Profile(
        name=str(raw["name"]),
        applies_to=str(raw.get("applies_to", "")),
        docs_snapshot=str(raw.get("docs_snapshot", "")),
        keys=keys,
        agreement=Agreement(float(rate) if rate is not None else None, int(agr.get("cases", 0))),
    )


def available() -> list[str]:
    return sorted(p.stem for p in profiles_dir().glob("*.yaml"))


@cache
def load_profile(name: str | None = None) -> Profile:
    """Load a bundled profile by name; ``None`` selects the newest bundled one."""
    names = available()
    if not names:
        raise FileNotFoundError("no bundled profiles")
    chosen = name or names[-1]
    path = profiles_dir() / f"{chosen}.yaml"
    if not path.is_file():
        raise KeyError(f"unknown profile {chosen!r}; available: {', '.join(names)}")
    return parse_profile(yaml.safe_load(path.read_text(encoding="utf-8")))

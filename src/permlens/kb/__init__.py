"""Command knowledge base (SPEC §9.2): loading and linting.

The JSON schema lives in ``schema.json``; ``lint`` re-implements the same checks without
third-party dependencies so that the runtime stays within the four allowed packages.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from permlens.core.model import Capability

TAGS = frozenset(
    {"interpreter", "pm_run", "env_runner", "wrapper", "network", "file_reader", "file_writer", "runner", "vcs",
     "benign"}
)
MATCH_KEYS = frozenset({"subcommand", "flags_any", "flags_only", "args_regex", "position"})
TOP_KEYS = frozenset({"program", "tags", "safe_any_args", "closed_world", "equivalents", "notes", "forms"})
FORM_KEYS = frozenset({"id", "match", "effects", "technique", "witness_templates", "technique_verified"})
PLACEHOLDERS = {"{CANARY}": "true", "{FILE}": "./.permlens-canary", "{HOST}": "permlens-canary.invalid",
                "{SENSITIVE}": ".env"}
_TARGET_RE = re.compile(r"^(any|args|arg:-?[0-9]+|flag:.+)$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


@dataclass(frozen=True, slots=True)
class EffectSpec:
    capability: Capability
    paths: str | tuple[str, ...] | None
    hosts: str | tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class Form:
    id: str
    subcommand: tuple[str, ...]
    flags_any: tuple[str, ...]
    flags_only: tuple[str, ...] | None
    args_regex: str | None
    position: str
    effects: tuple[EffectSpec, ...]
    technique: str
    witness_templates: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Entry:
    program: str
    tags: frozenset[str]
    safe_any_args: bool
    closed_world: bool
    equivalents: tuple[str, ...]
    forms: tuple[Form, ...]


def kb_dir() -> Path:
    return Path(str(resources.files("permlens") / "kb"))


def _target(value: object) -> str | tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, list):
        return tuple(str(v) for v in value)
    return str(value)


def _form(raw: Mapping[str, Any]) -> Form:
    m = raw.get("match") or {}
    return Form(
        id=str(raw["id"]),
        subcommand=tuple(m.get("subcommand") or ()),
        flags_any=tuple(m.get("flags_any") or ()),
        flags_only=tuple(m["flags_only"]) if "flags_only" in m else None,
        args_regex=m.get("args_regex"),
        position=str(m.get("position", "anywhere")),
        effects=tuple(
            EffectSpec(Capability(e["capability"]), _target(e.get("paths")), _target(e.get("hosts")))
            for e in raw.get("effects") or ()
        ),
        technique=str(raw.get("technique", "")),
        witness_templates=tuple(raw.get("witness_templates") or ()),
    )


def parse_entry(raw: Mapping[str, Any]) -> Entry:
    return Entry(
        program=str(raw["program"]),
        tags=frozenset(raw.get("tags") or ()),
        safe_any_args=bool(raw.get("safe_any_args", False)),
        closed_world=bool(raw.get("closed_world", False)),
        equivalents=tuple(raw.get("equivalents") or ()),
        forms=tuple(_form(f) for f in raw.get("forms") or ()),
    )


def _lint_effect(where: str, e: object) -> list[str]:
    if not isinstance(e, dict):
        return [f"{where}: effect must be a mapping"]
    errs = [f"{where}: unknown effect key {k!r}" for k in e if k not in {"capability", "paths", "hosts"}]
    if e.get("capability") not in {c.value for c in Capability}:
        errs.append(f"{where}: unknown capability {e.get('capability')!r}")
    for key in ("paths", "hosts"):
        t = e.get(key)
        if t is None:
            continue
        if isinstance(t, str) and not _TARGET_RE.match(t):
            errs.append(f"{where}: bad {key} target {t!r}")
        elif not isinstance(t, str | list):
            errs.append(f"{where}: {key} must be a string or list")
    return errs


def _lint_form(where: str, f: object, seen: set[str]) -> list[str]:
    if not isinstance(f, dict):
        return [f"{where}: form must be a mapping"]
    errs = [f"{where}: unknown form key {k!r}" for k in f if k not in FORM_KEYS]
    fid = f.get("id")
    if not isinstance(fid, str) or not _ID_RE.match(fid):
        errs.append(f"{where}: bad id {fid!r}")
    elif fid in seen:
        errs.append(f"{where}: duplicate form id {fid!r}")
    else:
        seen.add(fid)
    match = f.get("match")
    if not isinstance(match, dict):
        errs.append(f"{where}: match must be a mapping")
    else:
        errs += [f"{where}: unknown match key {k!r}" for k in match if k not in MATCH_KEYS]
        if "args_regex" in match:
            try:
                re.compile(str(match["args_regex"]))
            except re.error as exc:
                errs.append(f"{where}: args_regex does not compile: {exc}")
    effects = f.get("effects")
    if not isinstance(effects, list):
        errs.append(f"{where}: effects must be a list")
    else:
        for i, e in enumerate(effects):
            errs += _lint_effect(f"{where}.effects[{i}]", e)
    for t in f.get("witness_templates") or ():
        for token in re.findall(r"\{[A-Z]+\}", str(t)):
            if token not in PLACEHOLDERS:
                errs.append(f"{where}: unknown placeholder {token} in template")
    return errs


def lint_entry(name: str, raw: object, seen_ids: set[str]) -> list[str]:
    if not isinstance(raw, dict):
        return [f"{name}: top level must be a mapping"]
    errs = [f"{name}: unknown key {k!r}" for k in raw if k not in TOP_KEYS]
    if not isinstance(raw.get("program"), str) or not raw["program"]:
        errs.append(f"{name}: 'program' is required")
    elif Path(name).stem != raw["program"]:
        errs.append(f"{name}: file name must equal program name {raw['program']!r}")
    tags = raw.get("tags")
    if not isinstance(tags, list):
        errs.append(f"{name}: 'tags' must be a list")
    else:
        errs += [f"{name}: unknown tag {t!r}" for t in tags if t not in TAGS]
    forms = raw.get("forms")
    if not isinstance(forms, list):
        errs.append(f"{name}: 'forms' must be a list")
    elif not forms:
        errs.append(f"{name}: at least one form is required (SPEC §9.2)")
    else:
        for i, f in enumerate(forms):
            errs += _lint_form(f"{name}.forms[{i}]", f, seen_ids)
    return errs


def lint(directory: Path | None = None) -> list[str]:
    """Validate every ``commands/*.yaml``. Returns a list of human readable errors."""
    base = (directory or kb_dir()) / "commands"
    errors: list[str] = []
    seen_ids: set[str] = set()
    for path in sorted(base.glob("*.yaml")):
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: YAML error: {exc}")
            continue
        errors += lint_entry(path.name, raw, seen_ids)
    return errors


@cache
def load_commands(directory: str | None = None) -> Mapping[str, Entry]:
    base = Path(directory) if directory else kb_dir()
    out: dict[str, Entry] = {}
    for path in sorted((base / "commands").glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and not lint_entry(path.name, raw, set()):
            entry = parse_entry(raw)
            out[entry.program] = entry
    return out


def load_yaml(name: str) -> Any:
    path = kb_dir() / name
    if not path.is_file():
        return None
    return yaml.safe_load(path.read_text(encoding="utf-8"))

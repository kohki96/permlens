"""Start mode and default scenarios (SPEC §8.2)."""

from __future__ import annotations

from permlens.core.model import Mode, Principal, Scenario, Scope, Surface, Workspace
from permlens.core.semantics.profile import Profile
from permlens.core.semantics.rules import settings_by_precedence

_MODE_BY_NAME = {m.value: m for m in Mode}


def _disabled(ws: Workspace, key: str) -> bool:
    """``permissions.<key>``; ``disableAutoMode`` is also accepted at top level (DECISIONS D-004)."""
    return any(s.value == "disable" for k in (f"permissions.{key}", key) for s in ws.settings_for(k))


def builtin_start_mode(ws: Workspace, surface: Surface, profile: Profile) -> Mode:
    if _disabled(ws, "disableAutoMode"):
        return Mode.DEFAULT
    builtin = profile.get("builtin_start_mode") or {}
    name = builtin.get(surface.value, "default") if isinstance(builtin, dict) else "default"
    return _MODE_BY_NAME.get(str(name), Mode.DEFAULT)


def start_mode(ws: Workspace, surface: Surface, profile: Profile, requested: Mode | None = None) -> Mode:
    mode = requested if requested is not None else _configured_mode(ws, surface, profile)
    if mode is Mode.BYPASS and _disabled(ws, "disableBypassPermissionsMode"):
        mode = Mode.DEFAULT
    if mode is Mode.AUTO and _disabled(ws, "disableAutoMode"):
        mode = Mode.DEFAULT
    return mode


def _configured_mode(ws: Workspace, surface: Surface, profile: Profile) -> Mode:
    ignored = set(profile.str_list("project_mode_ignored"))
    for s in settings_by_precedence(ws, "permissions.defaultMode"):
        name = s.value if isinstance(s.value, str) else None
        mode = _MODE_BY_NAME.get(name or "")
        if mode is None:
            continue
        if s.source.scope in {Scope.PROJECT, Scope.LOCAL} and mode.value in ignored:
            if mode is Mode.BYPASS:
                return Mode.DEFAULT
            return builtin_start_mode(ws, surface, profile)  # 'auto' falls through to the built-in default
        return mode
    return builtin_start_mode(ws, surface, profile)


def ignored_mode_settings(ws: Workspace, profile: Profile) -> list[tuple[str, object]]:
    """project/local defaultMode values that do not take effect (PL-P010)."""
    ignored = set(profile.str_list("project_mode_ignored"))
    return [
        (s.source.path, s.value)
        for s in ws.settings_for("permissions.defaultMode")
        if s.source.scope in {Scope.PROJECT, Scope.LOCAL} and s.value in ignored
    ]


def default_modes(ws: Workspace, surface: Surface, profile: Profile, all_modes: bool,
                  requested: tuple[Mode, ...] = ()) -> tuple[Mode, ...]:
    if all_modes:
        return tuple(Mode)
    if requested:
        return requested
    modes: list[Mode] = []
    for m in (start_mode(ws, surface, profile), Mode.DEFAULT, Mode.ACCEPT_EDITS):
        if m not in modes:
            modes.append(m)
    return tuple(modes)


def scenarios(ws: Workspace, surface: Surface, profile: Profile, trusted: bool, all_modes: bool = False,
              requested: tuple[Mode, ...] = ()) -> tuple[Scenario, ...]:
    modes = default_modes(ws, surface, profile, all_modes, requested)
    principals = [Principal.session()]
    principals += [Principal("subagent", a.name, ("session",)) for a in ws.subagents]
    principals += [Principal("skill", s.name, ("session",)) for s in ws.skills]
    return tuple(Scenario(p, m, surface, trusted) for p in principals for m in modes)

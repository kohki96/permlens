"""Discover Claude Code configuration files and assemble a :class:`Workspace` (SPEC §6).

The loader is read-only: it never executes files and never calls external commands.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from permlens.core.model import (
    Hook,
    HostSet,
    LoadIssue,
    McpServer,
    PathSet,
    Rule,
    SandboxConfig,
    Scope,
    Setting,
    Skill,
    Source,
    Subagent,
    Workspace,
)
from permlens.loaders.claude_code._util import IssueSink, file_source, parse_json, read_text
from permlens.loaders.claude_code.agents import load_agent
from permlens.loaders.claude_code.mcp import parse_servers
from permlens.loaders.claude_code.settings import load_settings
from permlens.loaders.claude_code.skills import load_skill

# Precedence order used wherever a single value wins (SPEC §8.2).
SCOPE_PRECEDENCE: tuple[Scope, ...] = (Scope.MANAGED, Scope.FLAG, Scope.LOCAL, Scope.PROJECT, Scope.USER)


def default_managed_dir(platform: str | None = None) -> Path:
    plat = platform or sys.platform
    if plat == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if plat.startswith("win"):
        return Path("C:/Program Files/ClaudeCode")  # DECISIONS D-002: ProgramData is a legacy path that is not read
    return Path("/etc/claude-code")


@dataclass
class LoadOptions:
    root: Path
    home: Path | None = None  # None => --no-user
    managed: Path | None = None  # explicit managed-settings.json
    read_managed: bool = True
    extra_settings: tuple[Path, ...] = ()
    platform: str | None = None


@dataclass
class _Acc:
    rules: list[Rule] = field(default_factory=list)
    settings: list[Setting] = field(default_factory=list)
    hooks: list[Hook] = field(default_factory=list)
    mcp: list[McpServer] = field(default_factory=list)
    agents: dict[str, Subagent] = field(default_factory=dict)
    skills: dict[str, Skill] = field(default_factory=dict)
    sink: IssueSink = field(default_factory=IssueSink)


def _config_dir(home: Path) -> Path:
    env = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(env) if env else home / ".claude"


def _load_settings_file(acc: _Acc, path: Path, scope: Scope, shipped: bool) -> None:
    tf = read_text(path, scope, shipped, acc.sink)
    if tf is None:
        return
    data = parse_json(tf, scope, shipped, acc.sink)
    if data is None:
        return
    sf = load_settings(data, tf, scope, shipped, acc.sink)
    acc.rules.extend(sf.rules)
    acc.settings.extend(sf.settings)
    acc.hooks.extend(sf.hooks)
    if scope is Scope.MANAGED and "mcpServers" in data:
        acc.mcp.extend(parse_servers(data["mcpServers"], tf, scope, shipped, acc.sink, "/mcpServers"))


def _load_mcp_file(acc: _Acc, path: Path, scope: Scope, shipped: bool, project_root: Path | None) -> None:
    tf = read_text(path, scope, shipped, acc.sink)
    if tf is None:
        return
    data = parse_json(tf, scope, shipped, acc.sink)
    if data is None:
        return
    acc.mcp.extend(parse_servers(data.get("mcpServers"), tf, scope, shipped, acc.sink, "/mcpServers"))
    projects = data.get("projects")
    if project_root is not None and isinstance(projects, dict):
        entry = projects.get(str(project_root))
        if isinstance(entry, dict):
            base = f"/projects/{project_root}/mcpServers"
            acc.mcp.extend(parse_servers(entry.get("mcpServers"), tf, Scope.LOCAL, False, acc.sink, base))


def _load_agents(acc: _Acc, directory: Path, scope: Scope, shipped: bool) -> None:
    if not directory.is_dir():
        return
    for path in sorted(directory.glob("*.md")):
        tf = read_text(path, scope, shipped, acc.sink)
        agent = load_agent(tf, scope, shipped, acc.sink) if tf else None
        # project definitions win over user definitions with the same name (SPEC §6)
        if agent is not None and (agent.name not in acc.agents or scope is Scope.PROJECT):
            acc.agents[agent.name] = agent


def _load_skills(acc: _Acc, directory: Path, scope: Scope, shipped: bool) -> None:
    if not directory.is_dir():
        return
    for path in sorted(directory.glob("*/SKILL.md")):
        tf = read_text(path, scope, shipped, acc.sink)
        skill = load_skill(tf, scope, shipped, acc.sink) if tf else None
        if skill is not None and (skill.name not in acc.skills or scope is Scope.PROJECT):
            acc.skills[skill.name] = skill


def _winning(settings: list[Setting], key: str) -> Setting | None:
    for scope in SCOPE_PRECEDENCE:
        for s in settings:
            if s.key == key and s.source.scope is scope:
                return s
    return None


def _str_list(value: object) -> tuple[str, ...]:
    return tuple(str(v) for v in value) if isinstance(value, list) else ()


def _union(settings: list[Setting], key: str) -> tuple[tuple[str, ...], list[Source]]:
    values: list[str] = []
    sources: list[Source] = []
    for s in settings:
        if s.key == key:
            for v in _str_list(s.value):
                if v not in values:
                    values.append(v)
            sources.append(s.source)
    return tuple(values), sources


def build_sandbox(settings: list[Setting]) -> SandboxConfig:
    enabled = _winning(settings, "sandbox.enabled")
    auto = _winning(settings, "sandbox.autoAllowBashIfSandboxed")
    writes, _ = _union(settings, "sandbox.filesystem.allowWrite")
    deny_read, _ = _union(settings, "sandbox.filesystem.denyRead")
    domains, _ = _union(settings, "sandbox.network.allowedDomains")
    excluded, _ = _union(settings, "sandbox.excludedCommands")
    return SandboxConfig(
        enabled=bool(enabled.value) if enabled else False,
        auto_allow_bash=bool(auto.value) if auto else True,
        write_paths=PathSet(writes, False),
        deny_read=PathSet(deny_read, False),
        allowed_domains=HostSet(tuple(d for d in domains if d != "*"), "*" in domains),
        excluded_commands=excluded,
        source=enabled.source if enabled else None,
    )


def _load_managed(acc: _Acc, opts: LoadOptions) -> None:
    """managed-settings.json, then managed-settings.d/*.json alphabetically, plus managed-mcp.json (D-002)."""
    managed = opts.managed or default_managed_dir(opts.platform) / "managed-settings.json"
    _load_settings_file(acc, managed, Scope.MANAGED, False)
    dropins = managed.parent / "managed-settings.d"
    if dropins.is_dir():
        for path in sorted(dropins.glob("*.json")):
            if not path.name.startswith("."):
                _load_settings_file(acc, path, Scope.MANAGED, False)
    _load_mcp_file(acc, managed.parent / "managed-mcp.json", Scope.MANAGED, False, None)
    plat = opts.platform or sys.platform
    if opts.managed is None and plat.startswith("win"):
        legacy = Path("C:/ProgramData/ClaudeCode/managed-settings.json")
        if legacy.is_file():
            acc.sink.add("legacy_managed_path", "legacy managed settings path is not read by Claude Code",
                         file_source(Scope.MANAGED, str(legacy), False))
    if opts.managed is None:
        src = file_source(Scope.MANAGED, "(MDM / registry / server-managed settings)", False)
        acc.sink.add("unanalyzed_surface", "MDM (plist/registry) and server-delivered managed settings are not "
                     "readable statically", src)


def _remote_settings_issue(acc: _Acc, home: Path) -> None:
    cache = _config_dir(home) / "remote-settings.json"
    if cache.is_file():
        acc.sink.add("unanalyzed_surface", "server-managed settings cache exists; server-delivered policy is not "
                     "analyzed", file_source(Scope.MANAGED, str(cache), False))


def _plugin_issues(acc: _Acc) -> list[LoadIssue]:
    out: list[LoadIssue] = []
    for s in acc.settings:
        if s.key == "enabledPlugins" and s.value:
            out.append(LoadIssue("unanalyzed_plugins", "plugin-provided configuration is not analyzed", s.source))
    return out


def load_workspace(opts: LoadOptions) -> Workspace:
    """Assemble a Workspace from the files described in SPEC §6. Never raises on bad input files."""
    acc = _Acc()
    root = opts.root.resolve()
    if opts.read_managed:
        _load_managed(acc, opts)
    for extra in opts.extra_settings:
        _load_settings_file(acc, extra, Scope.FLAG, False)
    _load_settings_file(acc, root / ".claude" / "settings.local.json", Scope.LOCAL, False)
    _load_settings_file(acc, root / ".claude" / "settings.json", Scope.PROJECT, True)
    _load_mcp_file(acc, root / ".mcp.json", Scope.PROJECT, True, None)
    _load_agents(acc, root / ".claude" / "agents", Scope.PROJECT, True)
    _load_skills(acc, root / ".claude" / "skills", Scope.PROJECT, True)
    if opts.home is not None:
        cfg = _config_dir(opts.home)
        _load_settings_file(acc, cfg / "settings.json", Scope.USER, False)
        _load_mcp_file(acc, opts.home / ".claude.json", Scope.USER, False, root)
        _load_agents(acc, cfg / "agents", Scope.USER, False)
        _load_skills(acc, cfg / "skills", Scope.USER, False)
        _remote_settings_issue(acc, opts.home)

    extra_dirs, _ = _union(acc.settings, "permissions.additionalDirectories")
    issues = [*acc.sink.issues, *_plugin_issues(acc)]
    return Workspace(
        root=str(root),
        home=str(opts.home.resolve()) if opts.home is not None else None,
        rules=tuple(acc.rules),
        settings=tuple(acc.settings),
        hooks=tuple(acc.hooks),
        mcp_servers=tuple(acc.mcp),
        sandbox=build_sandbox(acc.settings),
        subagents=tuple(acc.agents.values()),
        skills=tuple(acc.skills.values()),
        additional_dirs=extra_dirs,
        issues=tuple(issues),
    )


def find_workspaces(root: Path) -> list[Path]:
    """``--recursive``: every directory below ``root`` that has a ``.claude`` directory."""
    found: list[Path] = []
    for dirpath, dirnames, _ in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", ".venv"}]
        if ".claude" in dirnames:
            found.append(Path(dirpath))
    return found


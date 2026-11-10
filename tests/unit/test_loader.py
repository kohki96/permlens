from __future__ import annotations

from pathlib import Path

import pytest

from permlens.core.model import RuleEffect, Scope
from permlens.loaders.claude_code._util import split_tool_list
from permlens.loaders.claude_code.discover import LoadOptions, find_workspaces, load_workspace

FIXTURES = Path(__file__).parents[1] / "fixtures"


def _load(root: Path, home: Path | None = None) -> object:
    return load_workspace(LoadOptions(root=root, home=home, read_managed=False))


def test_vulnerable_fixture_loads() -> None:
    ws = load_workspace(LoadOptions(root=FIXTURES / "vulnerable", read_managed=False))
    raws = {(r.effect, r.raw) for r in ws.rules}
    assert (RuleEffect.ALLOW, "Bash(git *)") in raws
    assert (RuleEffect.DENY, "Read(./.env)") in raws
    git = next(r for r in ws.rules if r.raw == "Bash(git *)")
    assert git.tool == "Bash" and git.specifier == "git *"
    assert git.source.scope is Scope.PROJECT and git.source.repo_shipped
    assert git.source.line == 4
    assert git.source.pointer == "/permissions/allow/0"
    assert [h.event for h in ws.hooks] == ["SessionStart"]
    assert ws.mcp_servers[0].name == "github" and ws.mcp_servers[0].env_keys == ("TOKEN",)
    agent = ws.subagents[0]
    assert agent.tools is None and agent.raw["allowed-tools"] == "Bash(*)"
    assert agent.permission_mode is not None and agent.permission_mode.value == "bypassPermissions"
    assert ws.skills[0].allowed_tools == ("Bash", "Read")
    assert ws.settings_for("permissions.defaultMode")[0].value == "bypassPermissions"


def test_hardened_fixture_loads() -> None:
    ws = load_workspace(LoadOptions(root=FIXTURES / "hardened", read_managed=False))
    assert ws.sandbox.enabled
    assert ws.sandbox.allowed_domains.patterns == ("registry.npmjs.org",)
    assert ws.subagents[0].tools == ("Read", "Grep", "Glob")
    assert not ws.issues


def test_scopes_and_user_dir(tmp_path: Path) -> None:
    root, home = tmp_path / "repo", tmp_path / "home"
    (root / ".claude").mkdir(parents=True)
    (home / ".claude" / "agents").mkdir(parents=True)
    (root / ".claude" / "settings.local.json").write_text('{"permissions": {"allow": ["Read"]}}')
    (home / ".claude" / "settings.json").write_text('{"permissions": {"deny": ["Bash(x)"]}}')
    (home / ".claude" / "agents" / "a.md").write_text("---\nname: a\ntools: Read, Bash(git log, x)\n---\n")
    ws = load_workspace(LoadOptions(root=root, home=home, read_managed=False))
    scopes = {r.raw: r.source.scope for r in ws.rules}
    assert scopes == {"Read": Scope.LOCAL, "Bash(x)": Scope.USER}
    assert ws.subagents[0].tools == ("Read", "Bash(git log, x)")
    assert ws.subagents[0].source.scope is Scope.USER


def test_project_agent_wins_over_user(tmp_path: Path) -> None:
    root, home = tmp_path / "repo", tmp_path / "home"
    (root / ".claude" / "agents").mkdir(parents=True)
    (home / ".claude" / "agents").mkdir(parents=True)
    (root / ".claude" / "agents" / "a.md").write_text("---\nname: a\ndescription: project\n---\n")
    (home / ".claude" / "agents" / "a.md").write_text("---\nname: a\ndescription: user\n---\n")
    ws = load_workspace(LoadOptions(root=root, home=home, read_managed=False))
    assert [a.description for a in ws.subagents] == ["project"]


@pytest.mark.parametrize(
    "content,kind",
    [
        ("{not json", "parse_error"),
        ("[1,2]", "parse_error"),
        ('{"permissions": {"allow": ["Bash(unclosed"]}}', "bad_rule"),
        ('{"permissions": {"allow": [42]}}', "bad_rule"),
        ('{"permissions": "x"}', "bad_value"),
    ],
)
def test_bad_settings_become_issues(tmp_path: Path, content: str, kind: str) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(content)
    ws = load_workspace(LoadOptions(root=tmp_path, read_managed=False))
    assert kind in {i.kind for i in ws.issues}


def test_too_large_file(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_bytes(b" " * (5 * 1024 * 1024 + 1))
    ws = load_workspace(LoadOptions(root=tmp_path, read_managed=False))
    assert [i.kind for i in ws.issues] == ["too_large"]


def test_bad_frontmatter(tmp_path: Path) -> None:
    (tmp_path / ".claude" / "agents").mkdir(parents=True)
    (tmp_path / ".claude" / "agents" / "x.md").write_text("---\nname: [unclosed\n---\n")
    (tmp_path / ".claude" / "agents" / "y.md").write_text("---\nname: y\n")
    ws = load_workspace(LoadOptions(root=tmp_path, read_managed=False))
    assert [i.kind for i in ws.issues] == ["parse_error", "parse_error"]
    assert ws.subagents == ()


def test_plugins_and_symlink(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    real = tmp_path / "real.json"
    real.write_text('{"enabledPlugins": {"x@y": true}}')
    (tmp_path / ".claude" / "settings.json").symlink_to(real)
    ws = load_workspace(LoadOptions(root=tmp_path, read_managed=False))
    assert {i.kind for i in ws.issues} == {"symlink", "unanalyzed_plugins"}


def test_managed_and_flag(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    managed.write_text('{"permissions": {"deny": ["WebFetch"]}, "allowManagedPermissionRulesOnly": true}')
    flag = tmp_path / "extra.json"
    flag.write_text('{"permissions": {"allow": ["Read"]}}')
    ws = load_workspace(LoadOptions(root=tmp_path, managed=managed, extra_settings=(flag,)))
    assert {(r.raw, r.source.scope) for r in ws.rules} == {("WebFetch", Scope.MANAGED), ("Read", Scope.FLAG)}


def test_find_workspaces(tmp_path: Path) -> None:
    for d in ("a", "b/c", "node_modules/z"):
        (tmp_path / d / ".claude").mkdir(parents=True)
    assert sorted(p.relative_to(tmp_path).as_posix() for p in find_workspaces(tmp_path)) == ["a", "b/c"]


def test_split_tool_list() -> None:
    assert split_tool_list("Read, Bash(a, b) ,Grep") == ("Read", "Bash(a, b)", "Grep")
    assert split_tool_list(["Read", " Edit "]) == ("Read", "Edit")
    assert split_tool_list(None) == ()


def test_managed_dropins_and_mcp(tmp_path: Path) -> None:
    managed = tmp_path / "sys" / "managed-settings.json"
    (tmp_path / "sys" / "managed-settings.d").mkdir(parents=True)
    managed.write_text('{"permissions": {"deny": ["A"]}}')
    (tmp_path / "sys" / "managed-settings.d" / "20-b.json").write_text('{"permissions": {"deny": ["C"]}}')
    (tmp_path / "sys" / "managed-settings.d" / "10-a.json").write_text('{"permissions": {"deny": ["B"]}}')
    (tmp_path / "sys" / "managed-settings.d" / ".hidden.json").write_text('{"permissions": {"deny": ["X"]}}')
    (tmp_path / "sys" / "managed-mcp.json").write_text('{"mcpServers": {"corp": {"url": "https://corp"}}}')
    ws = load_workspace(LoadOptions(root=tmp_path, managed=managed))
    assert [r.raw for r in ws.rules] == ["A", "B", "C"]
    assert ws.mcp_servers[0].name == "corp" and ws.mcp_servers[0].transport == "http"


def test_default_managed_dirs() -> None:
    from permlens.loaders.claude_code.discover import default_managed_dir

    assert default_managed_dir("darwin").as_posix() == "/Library/Application Support/ClaudeCode"
    assert default_managed_dir("linux").as_posix() == "/etc/claude-code"
    assert default_managed_dir("win32").as_posix() == "C:/Program Files/ClaudeCode"


def test_skill_allowed_tools_space_separated(tmp_path: Path) -> None:
    d = tmp_path / ".claude" / "skills" / "s"
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(
        "---\nallowed-tools: Bash(git add *) Bash(git commit *), Read\ndisable-model-invocation: 'yes'\n---\n"
    )
    (d / "run.sh").write_text("echo")
    ws = load_workspace(LoadOptions(root=tmp_path, read_managed=False))
    s = ws.skills[0]
    assert s.allowed_tools == ("Bash(git add *)", "Bash(git commit *)", "Read")
    assert s.model_invocable is False and s.has_scripts and s.name == "s"


def test_remote_settings_cache_issue(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "remote-settings.json").write_text("{}")
    ws = load_workspace(LoadOptions(root=tmp_path, home=home, read_managed=False))
    assert [i.kind for i in ws.issues] == ["unanalyzed_surface"]

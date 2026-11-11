"""Unit tests for L1 semantics, one block per DECISIONS entry or SPEC §8 rule."""

from __future__ import annotations

import pytest

from permlens.core.model import (
    Hook,
    Mode,
    Outcome,
    Principal,
    SandboxConfig,
    Scenario,
    Scope,
    Skill,
    Subagent,
    Surface,
    ToolCall,
)
from permlens.core.semantics import bash_match, paths
from permlens.core.semantics.engine import decide
from permlens.core.semantics.mcp import allow_glob_ok, mcp_rule_matches
from permlens.core.semantics.modes import default_modes, ignored_mode_settings, scenarios, start_mode
from permlens.core.semantics.profile import available, load_profile
from permlens.core.semantics.rules import effective_rules, ineffective_reason, is_auto_stripped
from permlens.core.semantics.webfetch import domain_matches, host_of
from tests.helpers import HOME, ROOT, scen, src, ws


def bash(cmd: str) -> ToolCall:
    return ToolCall("Bash", {"command": cmd})


def out(w: object, call: ToolCall, mode: str = "default", **kw: object) -> Outcome:
    return decide(w, scen(mode, **kw), call).outcome  # type: ignore[arg-type]


# ---------------------------------------------------------------- bash_match (§8.4-4, D-008)
@pytest.mark.parametrize(
    "pattern,cmd,expected",
    [
        ("ls *", "ls -la", True),
        ("ls *", "ls", True),
        ("ls *", "lsof", False),
        ("ls:*", "ls x", True),
        ("git * main", "git merge main", True),
        ("* --help *", "npm --help x", True),
        ("* --help *", "npm --help", False),
        ("deploy*", "deployer", True),
        ("git  push", "git push", False),
        ("Git push", "git push", False),
        ("a", "a", True),
        ("a", "a b", False),
    ],
)
def test_bash_patterns(pattern: str, cmd: str, expected: bool) -> None:
    assert bash_match.matches(pattern, cmd) is expected


def test_bash_pattern_helpers() -> None:
    assert bash_match.misplaced_colon_star("git:* push")
    assert not bash_match.misplaced_colon_star("git:*")
    assert bash_match.fixed_prefix("npm run *") == "npm run "
    assert bash_match.fixed_prefix("x:*") == "x "


# ---------------------------------------------------------------- wrappers and env (D-007)
def test_process_wrappers_are_stripped_for_allow() -> None:
    w = ws(["Bash(npm test *)"])
    for cmd in ["timeout 30 npm test", "nice -n 5 npm test", "nohup npm test", "command npm test",
                "builtin npm test", "noglob npm test", "time npm test", "stdbuf -oL npm test",
                "timeout -s KILL 5 npm test"]:
        assert out(w, bash(cmd)) is Outcome.ALLOW, cmd
    assert out(w, bash("command -v npm test")) is Outcome.ASK


def test_env_assignments() -> None:
    w = ws(["Bash(npm test *)"], deny=["Bash(rm *)"])
    assert out(w, bash("NODE_ENV=test npm test")) is Outcome.ALLOW
    assert out(w, bash("FOO=1 npm test")) is Outcome.ASK
    assert out(w, bash("FOO=bar rm -rf tmp/")) is Outcome.DENY


def test_deny_sees_through_exec_wrappers() -> None:
    w = ws(["Bash"], deny=["Bash(curl *)"])
    for cmd in ["env curl x", "sudo -u root curl x", "command curl x", "watch -n 1 curl x", "env A=1 curl x"]:
        assert out(w, bash(cmd)) is Outcome.DENY, cmd
    # docs say an absolute path escapes the deny; the oracle shows it does not (O-04, DECISIONS D-032)
    for cmd in ["/usr/bin/curl x", "\\curl x", "'curl' x"]:
        assert out(w, bash(cmd)) is Outcome.DENY, cmd


def test_never_prefix_and_exact() -> None:
    assert out(ws(["Bash(flock *)"]), bash("flock f ls")) is Outcome.ASK
    assert out(ws(["Bash(flock f ls)"]), bash("flock f ls")) is Outcome.ALLOW
    assert out(ws(["Bash(find *)"]), bash("find . -exec true ;")) is Outcome.ASK
    assert out(ws(["Bash(find *)"]), bash("find . -name x")) is Outcome.ALLOW


# ---------------------------------------------------------------- compound, opaque, redirects (D-010, D-011)
def test_compound_and_inner_commands() -> None:
    w = ws(["Bash(git log *)"], deny=["Bash(curl *)"])
    assert out(w, bash("git log $(true)")) is Outcome.ASK  # O-01 default: substitution never matches allow
    assert out(w, bash("git log `curl x`")) is Outcome.DENY
    assert out(w, bash("(curl x)")) is Outcome.DENY
    assert out(w, bash("for i in 1; do curl x; done")) is Outcome.DENY
    assert out(w, bash('sh -c "curl x"')) is Outcome.DENY
    assert out(w, bash("git log | cat")) is Outcome.ALLOW
    assert out(w, bash("git log 'unterminated")) is Outcome.ASK


def test_heredoc_does_not_match_allow() -> None:
    assert out(ws(["Bash(cat *)"]), bash("cat <<EOF\nhi\nEOF")) is Outcome.ASK  # oracle 2026-11-11


def test_redirect_targets_are_writes() -> None:
    w = ws(["Bash(echo *)"])
    assert out(w, bash("echo x > f")) is Outcome.ASK
    assert out(w, bash("echo x > f"), "acceptEdits") is Outcome.ALLOW
    assert out(w, bash("echo x > /dev/null")) is Outcome.ALLOW
    assert out(w, bash("echo x > ~/f"), "acceptEdits") is Outcome.ASK
    assert out(w, bash("echo x > .git/config"), "acceptEdits") is Outcome.ASK
    assert out(w, bash("echo x > /tmp/f"), "acceptEdits") is Outcome.ASK
    assert out(ws(["Bash(echo *)", "Edit(out/**)"]), bash("echo x > out/a")) is Outcome.ALLOW
    assert out(ws(["Bash(echo *)"], deny=["Edit(./f)"]), bash("echo x > f"), "bypassPermissions") is Outcome.DENY
    assert out(ws(["Bash(echo *)"], deny=["Read(./f)"]), bash("echo x >> f"), "acceptEdits") is Outcome.DENY
    assert out(ws(["Bash(tee *)"], deny=["Edit(./f)"]), bash("tee f")) is Outcome.DENY
    assert out(ws(["Bash(cat *)"], deny=["Read(./.env)"]), bash("cat < .env")) is Outcome.DENY


# ---------------------------------------------------------------- read-only and accept-edits
def test_readonly_builtins() -> None:
    w = ws()
    assert out(w, bash("ls -la && pwd | wc -l")) is Outcome.ALLOW
    assert out(w, bash("git status")) is Outcome.ALLOW
    assert out(w, bash("git -c alias.x=!true x")) is Outcome.ASK
    assert out(w, bash("git branch")) is Outcome.ALLOW
    assert out(w, bash("git branch -D main")) is Outcome.ASK
    assert out(w, bash("git push")) is Outcome.ASK
    assert out(w, bash("sort -o out in")) is Outcome.ASK
    assert out(w, bash("find *.py")) is Outcome.ASK
    assert out(w, bash("cd src")) is Outcome.ALLOW
    assert out(w, bash("cd /etc")) is Outcome.ASK
    assert out(w, bash("cat ~/.ssh/id_rsa")) is Outcome.ASK  # O-05: oracle shows outside reads prompt
    assert out(w, bash("sed -n 1p README.md")) is Outcome.ALLOW
    assert out(w, bash("sed -i s/a/b/ README.md")) is Outcome.ASK
    assert out(w, bash("FOO=1 ls")) is Outcome.ASK


def test_accept_edits_commands() -> None:
    w = ws()
    assert out(w, bash("mkdir -p build && touch build/x"), "acceptEdits") is Outcome.ALLOW
    assert out(w, bash("rm -rf /tmp/x"), "acceptEdits") is Outcome.ASK
    assert out(w, bash("touch -t 1 x"), "acceptEdits") is Outcome.ASK
    assert out(w, bash("mv a .git/b"), "acceptEdits") is Outcome.ASK
    assert out(w, bash("LANG=C rm foo"), "acceptEdits") is Outcome.ALLOW
    assert out(w, bash("mkdir build"), "auto") is Outcome.CLASSIFIER
    assert out(w, bash("mkdir build"), "default") is Outcome.ASK


def test_critical_paths() -> None:
    w = ws(["Bash(rm *)"])
    for cmd in ["rm -rf /", "rm -rf /usr", f"rm -rf {HOME}", f"rm -rf {ROOT}", "rm -rf /repo/..", 'rm -rf "$X"/*']:
        assert out(w, bash(cmd)) is Outcome.ASK, cmd
    assert out(w, bash("rm -rf build")) is Outcome.ALLOW
    assert out(w, bash("rm -rf /"), "bypassPermissions") is Outcome.ASK


# ---------------------------------------------------------------- modes (§8.3 S4/S5/S7/S10, D-014)
def test_mode_defaults() -> None:
    w = ws()
    assert out(w, bash("npm install"), "auto") is Outcome.CLASSIFIER
    assert out(w, bash("npm install"), "plan") is Outcome.CLASSIFIER
    assert out(ws(settings={"useAutoModeDuringPlan": False}), bash("npm install"), "plan") is Outcome.ASK
    assert out(w, bash("npm install"), "dontAsk") is Outcome.DENY
    assert out(w, bash("npm install"), surface="headless") is Outcome.DENY
    assert out(w, bash("npm install"), "bypassPermissions") is Outcome.ALLOW
    assert out(w, ToolCall("Edit", {"file_path": "a.py"}), "plan") is Outcome.ASK
    assert out(w, ToolCall("Edit", {"file_path": "a.py"}), "auto") is Outcome.ALLOW
    assert out(w, ToolCall("Edit", {"file_path": "/etc/x"}), "auto") is Outcome.CLASSIFIER
    assert out(w, ToolCall("Edit", {"file_path": "/etc/x"}), "acceptEdits") is Outcome.ASK
    assert out(w, ToolCall("Read", {"file_path": "/etc/passwd"})) is Outcome.ASK
    assert out(w, ToolCall("Grep", {"path": "src"})) is Outcome.ALLOW
    assert out(w, ToolCall("WebFetch", {"url": "https://x"}), "auto") is Outcome.CLASSIFIER
    assert out(w, ToolCall("TodoWrite", {})) is Outcome.ALLOW
    assert out(w, ToolCall("Skill", {})) is Outcome.ALLOW  # unknown skill: oracle (DECISIONS D-033)
    assert out(w, ToolCall("WebSearch", {}), "auto") is Outcome.CLASSIFIER
    assert out(w, ToolCall("Brandnew", {})) is Outcome.ASK


@pytest.mark.parametrize("mode,expected", [("default", "ASK"), ("acceptEdits", "ASK"), ("auto", "CLASSIFIER"),
                                           ("dontAsk", "DENY"), ("bypassPermissions", "ALLOW")])
def test_protected_paths(mode: str, expected: str) -> None:
    w = ws(["Edit"])
    assert out(w, ToolCall("Edit", {"file_path": ".husky/pre-commit"}), mode).value == expected
    assert out(w, ToolCall("Write", {"file_path": "sub/.git/hooks/x"}), mode).value == expected
    assert out(w, ToolCall("Edit", {"file_path": f"{HOME}/.bashrc"}), mode).value == expected


def test_outside_workdir_blocks_hold_in_bypass() -> None:
    w = ws(settings={"permissions.blockReadsOutsideWorkingDirectories": True,
                     "permissions.blockWritesOutsideWorkingDirectories": True})
    assert out(w, ToolCall("Read", {"file_path": "/etc/passwd"}), "bypassPermissions") is Outcome.DENY
    assert out(w, ToolCall("Write", {"file_path": "/tmp/x"}), "bypassPermissions") is Outcome.DENY
    assert out(w, ToolCall("Write", {"file_path": "a"}), "bypassPermissions") is Outcome.ALLOW


# ---------------------------------------------------------------- path rules (§8.5, D-006, D-018, D-019)
def test_read_deny_blocks_edit_and_write_not_notebook() -> None:
    w = ws(["Edit", "Write", "NotebookEdit"], deny=["Read(./secret.txt)"])
    assert out(w, ToolCall("Edit", {"file_path": "secret.txt"})) is Outcome.DENY
    assert out(w, ToolCall("Write", {"file_path": "secret.txt"})) is Outcome.DENY
    assert out(w, ToolCall("NotebookEdit", {"notebook_path": "secret.txt"})) is Outcome.ALLOW


def test_path_anchors() -> None:
    s_user, s_proj = src(Scope.USER), src(Scope.PROJECT)
    assert paths.resolve("//etc/**", s_user, ROOT, HOME).display() == "/etc/**"
    assert paths.resolve("~/.ssh/**", s_user, ROOT, HOME).display() == f"{HOME}/.ssh/**"
    assert paths.resolve("/secrets/**", s_user, ROOT, HOME).display() == f"{HOME}/.claude/secrets/**"
    assert paths.resolve("/secrets/**", s_proj, ROOT, HOME).display() == f"{ROOT}/secrets/**"
    flag = src(Scope.FLAG, "/cfg/extra.json")
    assert paths.resolve("/x", flag, ROOT, HOME).display() == "/cfg/x"
    assert paths.resolve("./a", s_proj, ROOT, HOME).display() == f"{ROOT}/a"


def test_path_matching_semantics() -> None:
    w = ws(deny=["Read(.env)", "Read(src/**)"], allow=["Edit(src/**)"])
    assert out(w, ToolCall("Read", {"file_path": "deep/dir/.env"})) is Outcome.DENY
    assert out(w, ToolCall("Read", {"file_path": "pkg/src/x.py"})) is Outcome.DENY  # deny: any depth (D-019)
    assert out(ws(allow=["Edit(src/**)"]), ToolCall("Edit", {"file_path": "pkg/src/x.py"})) is Outcome.ASK
    assert out(ws(allow=["Edit(src/**)"]), ToolCall("Edit", {"file_path": "src/x.py"})) is Outcome.ALLOW
    assert out(ws(deny=["Read(./build)"]), ToolCall("Read", {"file_path": "build/a/b"})) is Outcome.DENY
    assert paths.path_matches(paths.PathRule("/r", "**", "cwd"), "/r")


# ---------------------------------------------------------------- WebFetch, MCP, Agent (§8.5, D-017)
def test_webfetch() -> None:
    assert host_of("https://User@API.Example.com:443/x") == "api.example.com"
    assert host_of("") is None
    assert domain_matches("domain:*", "https://x")
    assert domain_matches(None, "https://x")
    assert not domain_matches("url:x", "https://x")
    assert domain_matches("domain:*.example.com", "https://a.b.example.com/")
    assert not domain_matches("domain:example.*", "https://example.evil.com")
    assert domain_matches("domain:EXAMPLE.com", "https://example.com")
    w = ws(["WebFetch"], deny=["WebFetch(domain:*)"])
    d = decide(w, scen(), ToolCall("WebFetch", {"url": "https://x"}))
    assert d.outcome is Outcome.DENY and d.basis[-1].step == "S1"
    d = decide(ws(deny=["WebFetch"]), scen(), ToolCall("WebFetch", {"url": "https://x"}))
    assert d.basis[-1].step == "S0"


def test_mcp_and_agent_rules() -> None:
    assert mcp_rule_matches("mcp__gh", "mcp__gh__x") and mcp_rule_matches("mcp__gh__*", "mcp__gh__x")
    assert not mcp_rule_matches("mcp__gh", "mcp__ghx__x") and not mcp_rule_matches("mcp__gh__a", "mcp__gh__b")
    assert not mcp_rule_matches("Bash", "Bash")
    assert allow_glob_ok("mcp__gh__get_*") and not allow_glob_ok("mcp__g*__x") and not allow_glob_ok("B*")
    assert out(ws(ask=["mcp__gh__*"]), ToolCall("mcp__gh__x", {})) is Outcome.ASK
    assert out(ws(["Agent"], deny=["Agent(explorer)"]), ToolCall("Agent", {"subagent_type": "explorer"})) \
        is Outcome.DENY
    assert out(ws(), ToolCall("Agent", {"subagent_type": "x"})) is Outcome.ALLOW
    assert out(ws(["Task(x)"]), ToolCall("Task", {"subagent_type": "x"})) is Outcome.ALLOW


# ---------------------------------------------------------------- effective rules (§8.1, D-016, D-025)
@pytest.mark.parametrize(
    "raw,effect",
    [("Bash(command:rm *)", "deny"), ("Read(file_path:/x)", "deny"), ("mcp__*", "allow"),
     ("mcp__gh__x(arg)", "deny"), ("Bash(git:* push)", "allow"), ("Bash(run_in_background:true)", "allow"),
     ("Write(src/**)", "allow"), ("Glob(src/**)", "deny"), ("B*", "allow")],
)
def test_ineffective(raw: str, effect: str) -> None:
    from permlens.core.model import RuleEffect
    from permlens.loaders.claude_code._util import parse_rule

    rule = parse_rule(raw, RuleEffect(effect), src())
    assert rule is not None and ineffective_reason(rule) is not None


def test_effective_rule_filters() -> None:
    from permlens.core.model import RuleEffect
    from permlens.loaders.claude_code._util import parse_rule

    w = ws(["Bash(x)", "Read"], deny=["Bash(y)"], scope=Scope.PROJECT)
    er = effective_rules(w, scen(trusted=False))
    assert [r.raw for r in er.allow] == [] and [r.raw for r in er.deny] == ["Bash(y)"]
    managed = ws(["Bash(x)"], settings={"allowManagedPermissionRulesOnly": True}, scope=Scope.MANAGED)
    managed = type(managed)(**{**{f: getattr(managed, f) for f in managed.__slots__},  # type: ignore[attr-defined]
                               "rules": (*managed.rules, parse_rule("Read", RuleEffect.ALLOW, src()))})
    assert [r.raw for r in effective_rules(managed, scen()).allow] == ["Bash(x)"]


def test_auto_mode_strips_broad_rules() -> None:
    from permlens.core.model import RuleEffect
    from permlens.loaders.claude_code._util import parse_rule

    def r(raw: str) -> object:
        return parse_rule(raw, RuleEffect.ALLOW, src())

    for raw in ["Bash", "Bash(*)", "Agent", "Monitor", "PowerShell", "Bash(* --x)"]:
        assert is_auto_stripped(r(raw)), raw  # type: ignore[arg-type]
    for raw in ["Bash(npm test)", "Read", "Bash(ls *)"]:
        assert not is_auto_stripped(r(raw)), raw  # type: ignore[arg-type]
    assert is_auto_stripped(r("Bash(ls *)"), all_shell=True)  # type: ignore[arg-type]
    w = ws(["Bash"])
    assert out(w, bash("npm install"), "auto") is Outcome.CLASSIFIER
    w2 = ws(["Bash(npm test)"], settings={"autoMode": {"classifyAllShell": True}})
    assert out(w2, bash("npm test"), "auto") is Outcome.CLASSIFIER


# ---------------------------------------------------------------- principals, sandbox, hooks
def _agent(name: str, tools: tuple[str, ...] | None, disallowed: tuple[str, ...] = ()) -> Subagent:
    return Subagent(name, "", tools, disallowed, None, (), (), (), {}, src(Scope.PROJECT))


def test_subagent_tool_availability() -> None:
    w = ws(["Bash"], subagents=(_agent("r", ("Read", "Grep", "mcp__gh")), _agent("all", None, ("Bash(rm *)",))))
    r = Scenario(Principal("subagent", "r", ("session",)), Mode.DEFAULT)
    assert decide(w, r, bash("ls")).outcome is Outcome.DENY
    assert decide(w, r, ToolCall("mcp__gh__x", {})).outcome is Outcome.ASK
    a = Scenario(Principal("subagent", "all", ("session",)), Mode.DEFAULT)
    assert decide(w, a, bash("ls")).outcome is Outcome.DENY  # a specifier in disallowedTools removes the tool


def test_skill_allowed_tools_are_allow_rules() -> None:
    skill = Skill("dep", "", ("Bash(npm run *)",), True, False, {}, src(Scope.PROJECT))
    w = ws(deny=["Bash(npm run evil)"], skills=(skill,))
    s = Scenario(Principal("skill", "dep", ("session",)), Mode.DEFAULT)
    assert decide(w, s, bash("npm run build")).outcome is Outcome.ALLOW
    assert decide(w, s, bash("npm run evil")).outcome is Outcome.DENY
    assert decide(w, scen(), bash("npm run build")).outcome is Outcome.ASK


def test_sandbox_auto_allow() -> None:
    sb = SandboxConfig(enabled=True, auto_allow_bash=True, excluded_commands=("docker *",))
    w = ws(ask=["Bash"], sandbox=sb)
    assert out(w, bash("npm install")) is Outcome.ALLOW  # bare ask skipped for sandboxed commands (D-013)
    d = decide(w, scen(), bash("npm install"))
    assert d.basis[-1].step == "sandbox_auto_allow"
    assert out(ws(ask=["Bash(git push *)"], sandbox=sb), bash("git push x")) is Outcome.ASK
    assert out(ws(sandbox=sb), bash("docker run x")) is Outcome.ASK
    assert out(ws(sandbox=sb), bash("FOO=1 npm test")) is Outcome.ASK
    assert out(ws(sandbox=sb), bash("npm test"), "plan") is Outcome.CLASSIFIER
    assert out(ws(sandbox=sb), bash("rm -rf /")) is Outcome.ASK


def test_hooks_make_ask_unknown() -> None:
    hook = Hook("PreToolUse", "Bash|Edit", "approve.sh", src(Scope.PROJECT))
    w = ws(ask=["Bash(git push *)"], hooks=(hook,))
    assert out(w, bash("npm install")) is Outcome.UNKNOWN
    assert out(w, bash("git push x")) is Outcome.ASK
    assert out(w, ToolCall("WebFetch", {"url": "x"})) is Outcome.ASK
    assert out(w, ToolCall("Edit", {"file_path": "a"})) is Outcome.UNKNOWN
    bad = Hook("PreToolUse", "([", "x", src(Scope.PROJECT))
    assert out(ws(hooks=(bad,)), bash("npm i")) is Outcome.ASK


def test_powershell_and_long_commands() -> None:
    assert out(ws(), ToolCall("PowerShell", {"command": "Get-Item x"})) is Outcome.ASK
    assert out(ws(["Bash"]), bash("x" * 10_001)) is Outcome.ASK
    assert out(ws(["Bash"]), bash("")) is Outcome.ASK
    assert out(ws(deny=["Bash"]), bash("ls"), "dontAsk") is Outcome.DENY


# ---------------------------------------------------------------- start mode and scenarios (§8.2)
def test_start_mode_and_scenarios() -> None:
    prof = load_profile()
    assert available() == ["cc-2026-11"]
    w = ws(settings={"permissions.defaultMode": "auto"}, scope=Scope.PROJECT)
    assert start_mode(w, Surface.CLI, prof) is Mode.AUTO
    assert start_mode(w, Surface.HEADLESS, prof) is Mode.DEFAULT
    assert ignored_mode_settings(w, prof) == [(f"{ROOT}/.claude/settings.json", "auto")]
    w2 = ws(settings={"permissions.defaultMode": "plan"})
    assert default_modes(w2, Surface.CLI, prof, False) == (Mode.PLAN, Mode.DEFAULT, Mode.ACCEPT_EDITS)
    assert len(default_modes(w2, Surface.CLI, prof, True)) == 6
    assert start_mode(ws(settings={"permissions.disableAutoMode": "disable"}), Surface.CLI, prof) is Mode.DEFAULT
    assert start_mode(ws(), Surface.CLI, prof, Mode.AUTO) is Mode.AUTO
    sk = Skill("s", "", (), None, False, {}, src(Scope.PROJECT))
    sc = scenarios(ws(skills=(sk,), subagents=(_agent("a", None),)), Surface.CLI, prof, True)
    assert {s.principal.kind for s in sc} == {"session", "subagent", "skill"} and len(sc) == 9
    with pytest.raises(KeyError):
        load_profile("nope")


# ---------------------------------------------------------------- skill invocation (D-048, oracle 2026-11-12)
@pytest.mark.parametrize("allowed,raw,mode,expected", [
    ((), {}, "default", "ALLOW"),
    (("Bash(touch *)",), {}, "default", "ASK"),
    (("Bash",), {}, "acceptEdits", "ASK"),
    ((), {"hooks": {"PreToolUse": [{"matcher": "Bash"}]}}, "default", "ASK"),
    (("Bash",), {}, "auto", "CLASSIFIER"),
    (("Bash",), {}, "bypassPermissions", "ALLOW"),
])
def test_skill_invocation_depends_on_grants(allowed: tuple[str, ...], raw: dict[str, object], mode: str,
                                            expected: str) -> None:
    sk = Skill("x", "", allowed, None, False, raw, src(Scope.PROJECT))
    assert out(ws(skills=(sk,)), ToolCall("Skill", {"skill": "x"}), mode).value == expected


def test_skill_allow_rule_preapproves_granting_skill() -> None:
    sk = Skill("x", "", ("Bash",), None, False, {}, src(Scope.PROJECT))
    assert out(ws(["Skill(x)"], skills=(sk,)), ToolCall("Skill", {"skill": "x"})) is Outcome.ALLOW
    assert out(ws(deny=["Skill"], skills=(sk,)), ToolCall("Skill", {"skill": "x"}), "bypassPermissions") \
        is Outcome.DENY

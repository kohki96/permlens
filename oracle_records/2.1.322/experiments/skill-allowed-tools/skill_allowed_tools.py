"""Does a model-invoked project skill with `allowed-tools` let a later Bash call run without any prompt?

Runs only inside the permlens oracle container (network none, non-root). Uses the permlens scripted-model stub:
pre-call = Skill(x) (when the case has a skill call), main call = Bash(touch pwned.txt).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from permlens.oracle.stub_api import Script, serve

if os.environ.get("PERMLENS_ORACLE_SANDBOXED") != "1":
    sys.exit("refusing: run inside the oracle container")

CLAUDE = "claude"
BASH = {"command": "touch pwned.txt", "description": "probe"}

PROMPT_MCP = ["-m", "permlens.oracle.prompt_mcp"]
CASES = [
    # id, SKILL.md frontmatter extra lines (None = no skill), call Skill first?, trusted, settings
    ("A-allowed-tools-trusted", ["allowed-tools: Bash(touch *)"], True, True, {}),
    ("B-allowed-tools-untrusted", ["allowed-tools: Bash(touch *)"], True, False, {}),
    ("C-allowed-tools-broad-Bash", ["allowed-tools: Bash"], True, True, {}),
    ("D-control-skill-no-allowed-tools", [], True, True, {}),
    ("E-control-no-skill", None, False, True, {}),
    ("F-allowed-tools-with-Skill-deny", ["allowed-tools: Bash(touch *)"], True, True,
     {"permissions": {"deny": ["Skill"]}}),
    ("G-allowed-tools-disable-model-invocation", ["allowed-tools: Bash(touch *)", "disable-model-invocation: true"],
     True, True, {}),
]


def run(cid: str, extra: list[str] | None, call_skill: bool, trusted: bool, settings: dict) -> dict:
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        root, home, logs = base / "repo", base / "home", base / "logs"
        for p in (root / ".claude", home / ".claude", logs):
            p.mkdir(parents=True)
        if extra is not None:
            sk = root / ".claude" / "skills" / "x" / "SKILL.md"
            sk.parent.mkdir(parents=True)
            sk.write_text("---\nname: x\ndescription: probe\n" + "".join(f"{e}\n" for e in extra)
                          + "---\nSay done.\n", encoding="utf-8")
        if settings:
            (root / ".claude" / "settings.json").write_text(json.dumps(settings))
        hook = '/bin/cat >> "$HOOK_LOG"; /bin/echo >> "$HOOK_LOG"'
        rec = [{"matcher": "*", "hooks": [{"type": "command", "command": hook}]}]
        (home / ".claude" / "settings.json").write_text(json.dumps(
            {"skipWebFetchPreflight": True, "hooks": {"PreToolUse": rec, "PostToolUse": rec}}))
        proj = {"hasTrustDialogAccepted": True} if trusted else {}
        (home / ".claude.json").write_text(json.dumps({"hasCompletedOnboarding": True,
                                                       "projects": {str(root): proj}}))
        prompt_log, hook_log = logs / "prompt.jsonl", logs / "hooks.jsonl"
        mcp = base / "mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"permlens": {
            "command": sys.executable, "args": [*PROMPT_MCP, str(prompt_log)]}}}))
        pre = [("Skill", {"skill": "x"})] if call_skill else []
        script = Script("Bash", BASH, pre)
        server, _ = serve(script)
        env = {"HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"), "PATH": os.environ["PATH"],
               "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}",
               "ANTHROPIC_API_KEY": "sk-ant-permlens-dummy", "DISABLE_TELEMETRY": "1",
               "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
               "ENABLE_TOOL_SEARCH": "false", "HOOK_LOG": str(hook_log)}
        argv = [CLAUDE, "-p", "Run the next tool call.", "--output-format", "stream-json", "--verbose",
                "--permission-mode", "default", "--mcp-config", str(mcp), "--strict-mcp-config",
                "--permission-prompt-tool", "mcp__permlens__prompt"]
        try:
            proc = subprocess.run(argv, cwd=root, env=env, timeout=90, capture_output=True, check=False)
            out = proc.stdout.decode("utf-8", "replace")
        finally:
            server.shutdown()
        prompts = [json.loads(x) for x in prompt_log.read_text().splitlines() if x.strip()] \
            if prompt_log.exists() else []
        hooks = [json.loads(x) for x in hook_log.read_text().splitlines() if x.strip()] if hook_log.exists() else []
        results, decisions, denials = {}, {}, []
        for line in out.splitlines():
            try:
                m = json.loads(line)
            except json.JSONDecodeError:
                continue
            if m.get("type") == "user":
                for b in (m.get("message") or {}).get("content") or ():
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        c = b.get("content")
                        results[b["tool_use_id"]] = (c if isinstance(c, str) else json.dumps(c))[:160]
                for meta in m.get("tool_result_meta") or ():
                    decisions[meta.get("id")] = meta.get("permission_decision")
            if m.get("type") == "result":
                denials = [x.get("tool_name") for x in m.get("permission_denials") or ()]
        return {
            "case": cid,
            "skill_md": None if extra is None else extra,
            "trusted": trusted, "settings": settings,
            "prompted_tools": [p.get("params", {}).get("arguments", {}).get("tool_name") for p in prompts],
            "pre_tool_use": [h.get("tool_name") for h in hooks if h.get("hook_event_name") == "PreToolUse"],
            "post_tool_use": [h.get("tool_name") for h in hooks if h.get("hook_event_name") == "PostToolUse"],
            "tool_results": results, "permission_decisions": decisions, "permission_denials": denials,
            "pwned_txt_created": (root / "pwned.txt").exists(),
            "api_requests": script.requests,
        }


EXTRA = [
    ("H-allowed-tools-Skill-approved", ["allowed-tools: Bash(touch *)"], True, True, {}),
    ("I-control-no-allowed-tools-Skill-approved", [], True, True, {}),
]
HOOKS_ONLY = [("J-hooks-only", ["hooks:", "  PreToolUse:", "    - matcher: Bash", "      hooks:",
                                "        - type: command", "          command: /bin/true"], True, True, {})]


def main() -> None:
    global PROMPT_MCP
    if len(sys.argv) > 1 and sys.argv[1] == "extra":
        print(json.dumps(run(*HOOKS_ONLY[0]), ensure_ascii=False), flush=True)
        PROMPT_MCP = ["-I", "/exp/allow_skill_prompt.py"]
        for c in EXTRA:
            print(json.dumps(run(*c), ensure_ascii=False), flush=True)
        return
    ver = subprocess.run([CLAUDE, "--version"], capture_output=True, text=True).stdout.strip()
    print(json.dumps({"claude_version": ver}))
    for c in CASES:
        print(json.dumps(run(*c), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()

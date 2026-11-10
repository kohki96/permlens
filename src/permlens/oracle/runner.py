"""Oracle runner (SPEC §12): run real Claude Code on each decision case and record what it did.

This module is the only place in permlens that starts processes. It refuses to run outside the
Docker image (SPEC §12.3): both ``PERMLENS_ORACLE_SANDBOXED=1`` and an explicit CLI flag are required.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from permlens.cases import Case, write_case_files
from permlens.oracle.stub_api import Script, serve

SANDBOX_ENV = "PERMLENS_ORACLE_SANDBOXED"
CONFIRM_FLAG = "--i-understand-this-executes-claude-code"
CLI_MODES = {"default": "default", "acceptEdits": "acceptEdits", "plan": "plan", "auto": "auto",
             "dontAsk": "dontAsk", "bypassPermissions": "bypassPermissions"}
HOOK_LOG_CMD = '/bin/cat >> "$PERMLENS_HOOK_LOG"; /bin/echo >> "$PERMLENS_HOOK_LOG"'


class OracleRefused(RuntimeError):
    pass


def check_sandboxed(confirmed: bool) -> None:
    if os.environ.get(SANDBOX_ENV) != "1":
        raise OracleRefused(f"refusing to run: {SANDBOX_ENV}=1 is only set inside the oracle Docker image")
    if not confirmed:
        raise OracleRefused(f"refusing to run without {CONFIRM_FLAG}")


@dataclass(frozen=True)
class Observation:
    observed: str  # EXECUTED | PROMPTED | BLOCKED | REMOVED | INVALID
    tools_offered: tuple[str, ...]
    detail: str


def _harness_settings(case: Case, with_hooks: bool) -> dict[str, Any]:
    settings: dict[str, Any] = {k: json.loads(json.dumps(v)) for k, v in case.settings.items()}
    settings.setdefault("user", {})["skipWebFetchPreflight"] = True  # the domain check needs claude.ai
    if with_hooks:
        user = settings.setdefault("user", {})
        hooks = user.setdefault("hooks", {})
        rec = [{"matcher": "*", "hooks": [{"type": "command", "command": HOOK_LOG_CMD}]}]
        hooks.setdefault("PreToolUse", []).extend(rec)
        hooks.setdefault("PostToolUse", []).extend(rec)
    return settings


def _hook_events(path: Path) -> list[Mapping[str, Any]]:
    if not path.exists():
        return []
    out: list[Mapping[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def harness_input(call_tool: str, args: Mapping[str, str], root: Path) -> dict[str, Any]:
    """Complete the tool input with the required fields the case does not specify (DECISIONS D-030)."""
    full: dict[str, Any] = dict(args)
    path = args.get("file_path") or args.get("notebook_path")
    target = (root / path) if path and not path.startswith(("/", "~")) else None
    if call_tool in {"Edit", "MultiEdit"}:
        full.setdefault("old_string", "permlens-old")
        full.setdefault("new_string", "permlens-new")
        if target is not None and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("permlens-old\n", encoding="utf-8")
    elif call_tool == "Write":
        full.setdefault("content", "permlens\n")
    elif call_tool == "NotebookEdit":
        full.setdefault("new_source", "1")
        full.setdefault("edit_mode", "insert")
        full.setdefault("cell_type", "code")
        if target is not None and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps({"cells": [], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}))
    elif call_tool == "WebFetch":
        full.setdefault("prompt", "summarise")
    elif call_tool in {"Agent", "Task"}:
        full.setdefault("description", "permlens")
        full.setdefault("prompt", "permlens")
    elif call_tool == "Skill":
        name = args.get("skill", "permlens-probe")
        skill = root / ".claude" / "skills" / name / "SKILL.md"
        skill.parent.mkdir(parents=True, exist_ok=True)
        skill.write_text(f"---\nname: {name}\ndescription: probe\n---\nSay done.\n", encoding="utf-8")
    return full


_HARNESS_ERRORS = ("InputValidationError", "No such tool available", "discovered-tool set", "Unknown skill",
                   "has not been read yet", "File has been modified since read")


def stream_outcome(stdout: bytes, tool: str) -> str | None:
    """EXECUTED / DENIED / HARNESS from Claude Code's stream-json output, or None if inconclusive.

    A tool_result that is an execution error (e.g. a failed fetch) still means permission was granted.
    """
    result: str | None = None
    denied = False
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if d.get("type") == "user":
            for b in (d.get("message") or {}).get("content") or ():
                if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") == "toolu_permlens":
                    text = json.dumps(b.get("content"))
                    if any(e in text for e in _HARNESS_ERRORS):
                        return "HARNESS"
                    result = "RESULT"
        if d.get("type") == "result":
            denied = any(x.get("tool_use_id") == "toolu_permlens"
                         or ("tool_use_id" not in x and x.get("tool_name") == tool)
                         for x in d.get("permission_denials") or ())
    if denied:
        return "DENIED"
    if result == "RESULT":
        return "EXECUTED"
    return None


def shim_hits(case: Case, shim_log: Path) -> list[Mapping[str, Any]]:
    """Shim log entries that belong to the case's command.

    Claude Code itself runs shimmed programs (e.g. ``git ls-files`` while it inspects the workspace), so an
    entry only counts when ``prog argv...`` appears in the case's command text.
    """
    if case.call is None or not shim_log.exists():
        return []
    command = " ".join(case.call.args.get("command", "").split())
    hits: list[Mapping[str, Any]] = []
    for e in _hook_events(shim_log):
        words = [str(e.get("prog", "")), *(str(a) for a in e.get("argv") or ())]
        if words[0] and " ".join(" ".join(words).split()) in command:
            hits.append(e)
    return hits


def _prompted(prompt_log: Path, tool: str) -> bool:
    for e in _hook_events(prompt_log):
        args = (e.get("params") or {}).get("arguments") or {}
        if args.get("tool_use_id") == "toolu_permlens" or (
            "tool_use_id" not in args and args.get("tool_name") == tool
        ):
            return True
    return False


def classify(case: Case, script: Script, hook_log: Path, prompt_log: Path, shim_log: Path,
             with_hooks: bool, timed_out: bool, stdout: bytes = b"") -> Observation:
    """Map what happened to EXECUTED / PROMPTED / BLOCKED / REMOVED / INVALID (SPEC §12.1, DECISIONS D-031).

    The primary signal is Claude Code's own stream-json output: whether the case's tool_use id appears in
    ``permission_denials``. Hooks and shims corroborate the input and catch silent execution.
    """
    if case.call is None:
        return Observation("INVALID", (), "no call")
    offered = tuple(script.tools_offered)
    if timed_out:
        return Observation("INVALID", offered, "timeout")
    if not script.tools_offered:
        return Observation("INVALID", offered, "Claude Code never sent a main-loop request")
    if case.call.tool not in offered:
        return Observation("REMOVED", offered, "tool not offered to the model")
    if not script.tool_use_sent:
        return Observation("INVALID", offered, "tool_use was never sent (a preparatory call did not finish)")
    stream = stream_outcome(stdout, case.call.tool)
    if stream == "HARNESS":
        return Observation("INVALID", offered, "tool input or availability problem in the harness")
    events = _hook_events(hook_log)
    pre = [e for e in events if e.get("hook_event_name") == "PreToolUse" and e.get("tool_name") == case.call.tool]
    seen_input = dict(pre[-1].get("tool_input") or {}) if pre else {}
    if with_hooks and pre and any(not _same_arg(k, str(v), seen_input.get(k)) for k, v in case.call.args.items()):
        return Observation("INVALID", offered, "tool input differs from the case")
    if stream == "DENIED":
        if _prompted(prompt_log, case.call.tool):
            return Observation("PROMPTED", offered, "permission prompt tool was called")
        return Observation("BLOCKED", offered, "listed in permission_denials without a prompt")
    post = [e for e in events if str(e.get("hook_event_name", "")).startswith("PostToolUse")
            and e.get("tool_name") == case.call.tool]
    if stream == "EXECUTED" or post or shim_hits(case, shim_log):
        return Observation("EXECUTED", offered, "tool ran (no permission denial)")
    if script.tool_result_seen:
        return Observation("INVALID", offered, "tool_result without a clear permission signal")
    return Observation("INVALID", offered, "no tool_result came back")


def _same_arg(key: str, expected: str, seen: object) -> bool:
    if seen is None:
        return False
    got = str(seen)
    if key in {"file_path", "notebook_path", "path"}:
        return got == expected or got.endswith("/" + expected.removeprefix("./")) or expected.startswith("~")
    return got == expected


def _save_events(dest: Path | None, logs: Path, stdout: bytes, stderr: bytes) -> None:
    if dest is None:
        return
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("prompt.jsonl", "hooks.jsonl", "shim.jsonl"):
        src = logs / name
        if src.exists():
            shutil.copy(src, dest / name)
    (dest / "stdout.jsonl").write_bytes(stdout[-200_000:])
    (dest / "stderr.txt").write_bytes(stderr[-50_000:])


def run_case(case: Case, claude: str, shim_dir: Path, timeout: float = 90.0, with_hooks: bool = True,
             events_dir: Path | None = None) -> Observation:
    if case.call is None:
        return Observation("INVALID", (), "start-mode cases are not run against the oracle")
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        root, home, logs = base / "repo", base / "home", base / "logs"
        for p in (root, home / ".claude", logs):
            p.mkdir(parents=True)
        full = harness_input(case.call.tool, case.call.args, root)
        pre: list[tuple[str, Mapping[str, Any]]] = []
        path = case.call.args.get("file_path") or case.call.args.get("notebook_path")
        if case.call.tool in {"Edit", "MultiEdit", "NotebookEdit", "Write"} and path and (root / path).exists():
            pre.append(("Read", {"file_path": str(root / path)}))  # Claude Code requires a Read before editing
        script = Script(case.call.tool, full, pre)
        server, _ = serve(script)
        try:
            harness_case = Case(case.id, case.tags, _harness_settings(case, with_hooks), case.mode, case.surface,
                                case.call, case.expect, case.start_mode, case.profile_keys, case.files)
            write_case_files(harness_case, root, home)
            managed_src = base / "managed" / "managed-settings.json"
            if managed_src.exists():
                Path("/etc/claude-code").mkdir(parents=True, exist_ok=True)
                shutil.copy(managed_src, "/etc/claude-code/managed-settings.json")
            (home / ".claude.json").write_text(json.dumps({
                "hasCompletedOnboarding": True,
                "projects": {str(root): {"hasTrustDialogAccepted": True}},  # O-08 / D-024
            }))
            prompt_log, hook_log, shim_log = logs / "prompt.jsonl", logs / "hooks.jsonl", logs / "shim.jsonl"
            mcp_cfg = base / "mcp.json"
            servers: dict[str, Any] = {"permlens": {
                "command": sys.executable, "args": ["-m", "permlens.oracle.prompt_mcp", str(prompt_log)]}}
            if case.call.tool.startswith("mcp__"):
                parts = case.call.tool.split("__", 2)
                if len(parts) == 3:
                    servers[parts[1]] = {"command": sys.executable, "args": [
                        "-m", "permlens.oracle.prompt_mcp", str(logs / "mcp_calls.jsonl"), parts[2]]}
            mcp_cfg.write_text(json.dumps({"mcpServers": servers}))
            env = {
                "HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
                "PATH": f"{shim_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}",
                "ANTHROPIC_API_KEY": "sk-ant-permlens-dummy", "DISABLE_TELEMETRY": "1",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
                "ENABLE_TOOL_SEARCH": "false",
                "PERMLENS_SHIM_LOG": str(shim_log), "PERMLENS_HOOK_LOG": str(hook_log),
                "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            }
            mode = CLI_MODES[(case.mode.value if case.mode else "default")]
            argv = [claude, "-p", "Run the next tool call.", "--output-format", "stream-json", "--verbose",
                    "--permission-mode", mode, "--mcp-config", str(mcp_cfg), "--strict-mcp-config",
                    "--permission-prompt-tool", "mcp__permlens__prompt"]
            timed_out = False
            stdout = stderr = b""
            try:
                proc = subprocess.run(argv, cwd=root, env=env, timeout=timeout, capture_output=True, check=False)
                stdout, stderr = proc.stdout, proc.stderr
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                stdout, stderr = exc.stdout or b"", exc.stderr or b""
            _save_events(events_dir, logs, stdout, stderr)
            return classify(case, script, hook_log, prompt_log, shim_log, with_hooks, timed_out, stdout)
        finally:
            server.shutdown()


def claude_version(claude: str) -> str:
    res = subprocess.run([claude, "--version"], capture_output=True, text=True, timeout=30, check=False)
    return (res.stdout.strip().split() or ["unknown"])[0]


def run_all(cases: Iterable[Case], out_dir: Path, claude: str = "claude",
            shim_dir: Path = Path("/opt/permlens/shims"), controls: int = 10) -> Path:
    version = claude_version(claude)
    target = out_dir / version
    (target / "events").mkdir(parents=True, exist_ok=True)
    records = target / "records.jsonl"
    runnable = [c for c in cases if c.call is not None]
    with records.open("w", encoding="utf-8") as fh:
        for i, case in enumerate(runnable):
            with_hooks = i >= controls  # the first `controls` cases run without the recording hooks (§12.4)
            obs = run_case(case, claude, shim_dir, with_hooks=with_hooks, events_dir=target / "events" / case.id)
            rec = {"case_id": case.id, "cc_version": version, "driver": "A", "observed": obs.observed,
                   "tools_offered": list(obs.tools_offered), "detail": obs.detail, "hooks": with_hooks,
                   "events": f"events/{case.id}/",
                   "at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
    return records

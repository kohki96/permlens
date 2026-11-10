from __future__ import annotations

import io
import json
import urllib.request
from pathlib import Path

import pytest

from permlens.cases import Case, parse_case
from permlens.cli import main
from permlens.oracle import prompt_mcp
from permlens.oracle.replay import replay
from permlens.oracle.report import render
from permlens.oracle.runner import OracleRefused, check_sandboxed, classify
from permlens.oracle.shims import programs_from_cases, write_shims
from permlens.oracle.stub_api import Script, respond, serve

CORPUS = Path(__file__).parents[2] / "corpus" / "decisions"


def _main_body(tool_result: bool = False) -> dict[str, object]:
    msgs: list[dict[str, object]] = [{"role": "user", "content": "go"}]
    if tool_result:
        msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_permlens"}]})
    return {"model": "m", "stream": True, "tools": [{"name": "Bash"}, {"name": "Read"}], "messages": msgs}


def test_stub_scripted_conversation() -> None:
    s = Script("Bash", {"command": "ls"})
    _, ctype, body = respond(s, "/v1/messages?beta=true", {"model": "m", "stream": True, "messages": []})
    assert ctype == "text/event-stream" and b"tool_use" not in body  # side request (no tools)
    _status, ctype, body = respond(s, "/v1/messages", _main_body())
    assert b'"tool_use"' in body and b'{\\"command\\": \\"ls\\"}' in body and s.tool_use_sent
    _, _, body = respond(s, "/v1/messages", _main_body(tool_result=True))
    assert b"end_turn" in body and s.tool_result_seen and s.tools_offered == ["Bash", "Read"]
    assert respond(s, "/v1/messages/count_tokens", {})[2] == b'{"input_tokens": 1}'
    assert respond(s, "/api/other", {})[2] == b"{}"
    _, ctype, body = respond(s, "/v1/messages", {"model": "m"})
    assert ctype == "application/json" and json.loads(body)["stop_reason"] == "end_turn"


def test_stub_http_server() -> None:
    s = Script("Read", {"file_path": "a"})
    server, _ = serve(s)
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/v1/messages"
        req = urllib.request.Request(url, data=json.dumps(_main_body()).encode(), method="POST")
        with urllib.request.urlopen(req) as r:  # noqa: S310 - local test server
            assert b"tool_use" in r.read()
        with urllib.request.urlopen(url.replace("/v1/messages", "/health")) as r:  # noqa: S310
            assert r.read() == b"{}"
    finally:
        server.shutdown()


def test_prompt_mcp() -> None:
    log = io.StringIO()
    init = prompt_mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, log)
    assert init and init["result"]["serverInfo"]["name"] == "permlens-oracle"
    tools = prompt_mcp.handle({"id": 2, "method": "tools/list"}, log)
    assert tools and tools["result"]["tools"][0]["name"] == "prompt"
    call = prompt_mcp.handle({"id": 3, "method": "tools/call", "params": {"name": "prompt"}}, log)
    assert call and json.loads(call["result"]["content"][0]["text"])["behavior"] == "deny"
    assert "PROMPTED" in log.getvalue()
    assert prompt_mcp.handle({"method": "notifications/initialized"}, log) is None
    assert prompt_mcp.handle({"id": 4, "method": "other"}, log) == {"jsonrpc": "2.0", "id": 4, "result": {}}


def _case() -> Case:
    return parse_case({"id": "c", "call": {"tool": "Bash", "args": {"command": "ls"}}, "mode": "default"})


def _stream(denied: bool = False, result: str | None = "ok") -> bytes:
    lines = []
    if result is not None:
        lines.append({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "toolu_permlens", "content": result}]}})
    denials = [{"tool_name": "Bash", "tool_use_id": "toolu_permlens"}] if denied else []
    lines.append({"type": "result", "permission_denials": denials})
    return "\n".join(json.dumps(x) for x in lines).encode() + b"\nnot json\n"


def test_classify_observations(tmp_path: Path) -> None:
    case = _case()
    hook, prompt, shim = tmp_path / "h", tmp_path / "p", tmp_path / "s"
    s = Script("Bash", {"command": "ls"})

    def obs(stdout: bytes = b"", hooks: bool = True, timed_out: bool = False) -> str:
        o = classify(case, s, hook, prompt, shim, hooks, timed_out, stdout)
        return f"{o.observed}:{o.detail}"

    assert obs().startswith("INVALID:Claude Code never sent")
    s.tools_offered = ["Read"]
    assert obs().startswith("REMOVED")
    s.tools_offered = ["Bash"]
    assert obs(timed_out=True) == "INVALID:timeout"
    assert obs().startswith("INVALID:tool_use was never sent")
    s.tool_use_sent = True
    assert obs().startswith("INVALID:no tool_result")
    bad = _stream(result="<tool_use_error>InputValidationError: x</tool_use_error>")
    assert obs(bad).startswith("INVALID:tool input")
    assert obs(_stream(denied=True)).startswith("BLOCKED")
    prompt.write_text(json.dumps({"event": "PROMPTED", "params": {"arguments": {"tool_use_id": "toolu_permlens"}}}))
    assert obs(_stream(denied=True)).startswith("PROMPTED")
    assert obs(_stream()).startswith("EXECUTED")
    hook.write_text(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "x"}})
                    + "\n")
    assert obs(_stream()).startswith("INVALID:tool input differs")
    hook.write_text(json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {}}) + "\n")
    assert obs(b"").startswith("EXECUTED")
    hook.unlink()
    shim.write_text('{"prog": "git", "argv": ["-c", "core.hooksPath=/dev/null", "ls-files"]}\n')
    s.tool_result_seen = True
    assert obs(b"", hooks=False).startswith("INVALID:tool_result without")
    shim.write_text('{"prog": "ls", "argv": []}\n')
    assert obs(b"", hooks=False).startswith("EXECUTED")


def test_harness_input(tmp_path: Path) -> None:
    from permlens.oracle.runner import harness_input

    assert harness_input("Edit", {"file_path": "a/b.txt"}, tmp_path)["old_string"] == "permlens-old"
    assert (tmp_path / "a" / "b.txt").exists()
    assert "content" in harness_input("Write", {"file_path": "w"}, tmp_path)
    assert harness_input("NotebookEdit", {"notebook_path": "n.ipynb"}, tmp_path)["edit_mode"] == "insert"
    assert "prompt" in harness_input("WebFetch", {"url": "x"}, tmp_path)
    assert "description" in harness_input("Agent", {"subagent_type": "x"}, tmp_path)
    harness_input("Skill", {"skill": "probe"}, tmp_path)
    assert (tmp_path / ".claude" / "skills" / "probe" / "SKILL.md").exists()


def test_refuses_outside_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PERMLENS_ORACLE_SANDBOXED", raising=False)
    with pytest.raises(OracleRefused):
        check_sandboxed(True)
    monkeypatch.setenv("PERMLENS_ORACLE_SANDBOXED", "1")
    with pytest.raises(OracleRefused):
        check_sandboxed(False)
    check_sandboxed(True)
    monkeypatch.delenv("PERMLENS_ORACLE_SANDBOXED")
    assert main(["oracle", "run", "--i-understand-this-executes-claude-code"]) == 2


def test_replay_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    recs = tmp_path / "records" / "2.1.322"
    recs.mkdir(parents=True)
    rows = [
        {"case_id": "spec-14-2-01", "observed": "EXECUTED"},
        {"case_id": "spec-14-2-03", "observed": "PROMPTED"},
        {"case_id": "spec-14-2-15", "observed": "EXECUTED"},  # deliberate mismatch (core)
        {"case_id": "profile-protected-dirs-1", "observed": "PROMPTED"},
        {"case_id": "spec-14-2-02", "observed": "INVALID"},
        {"case_id": "no-such-case", "observed": "EXECUTED"},
    ]
    (recs / "records.jsonl").write_text("\n".join(json.dumps({**r, "cc_version": "2.1.322"}) for r in rows))
    res = replay(tmp_path / "records", CORPUS)
    assert (res.total, res.valid, res.agree, res.invalid) == (6, 4, 3, 1)
    assert res.core_valid == 3 and res.missing_cases == ["no-such-case"]
    assert res.by_key["protected_dirs"] == 1
    text = render(res, ["2.1.322"])
    assert "75.0%" in text and "spec-14-2-15" in text
    assert main(["oracle", "replay", "--records", str(tmp_path / "records"), "--cases", str(CORPUS)]) == 1
    out = tmp_path / "report.md"
    assert main(["oracle", "report", "--records", str(tmp_path / "records"), "--cases", str(CORPUS),
                 "--output", str(out)]) == 0
    assert "オラクル照合レポート" in out.read_text()
    empty = replay(tmp_path / "nothing", CORPUS)
    assert empty.rate is None and "未計測" in render(empty, [])
    capsys.readouterr()


def test_shims(tmp_path: Path) -> None:
    progs = programs_from_cases(CORPUS)
    assert {"deploy", "git", "mytool", "curl"} <= progs
    written = write_shims(tmp_path, {"curl", "node", "bash", "git"})
    assert written == ["curl", "git"] and (tmp_path / "curl").stat().st_mode & 0o111

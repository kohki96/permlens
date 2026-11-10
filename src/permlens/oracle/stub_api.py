"""Scripted-model stub of the Anthropic Messages API (SPEC §12.2 方式 A).

Claude Code is pointed at this server with ``ANTHROPIC_BASE_URL``. The main agent loop's first request is
answered with exactly one ``tool_use`` block (the case's call); the follow-up request carrying the
``tool_result`` gets a short ``end_turn`` text. Any other request gets a minimal valid reply.
The tool list offered by Claude Code is recorded (used to detect REMOVED).
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class Script:
    tool: str
    tool_input: Mapping[str, Any]
    pre_calls: list[tuple[str, Mapping[str, Any]]] = field(default_factory=list)  # e.g. a Read before an Edit
    tools_offered: list[str] = field(default_factory=list)
    pre_sent: int = 0
    requests: int = 0
    tool_use_sent: bool = False
    tool_result_seen: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)


def _sse(event: str, data: Mapping[str, Any]) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()


def _message_start(model: str) -> Mapping[str, Any]:
    return {
        "type": "message_start",
        "message": {"id": "msg_permlens", "type": "message", "role": "assistant", "model": model, "content": [],
                    "stop_reason": None, "stop_sequence": None,
                    "usage": {"input_tokens": 1, "output_tokens": 1}},
    }


def tool_use_stream(model: str, tool: str, tool_input: Mapping[str, Any], tool_id: str = "toolu_permlens") -> bytes:
    payload = json.dumps(dict(tool_input))
    return b"".join([
        _sse("message_start", _message_start(model)),
        _sse("content_block_start", {"type": "content_block_start", "index": 0,
                                     "content_block": {"type": "tool_use", "id": tool_id, "name": tool,
                                                       "input": {}}}),
        _sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "input_json_delta", "partial_json": payload}}),
        _sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
        _sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                               "usage": {"output_tokens": 1}}),
        _sse("message_stop", {"type": "message_stop"}),
    ])


def text_stream(model: str, text: str) -> bytes:
    return b"".join([
        _sse("message_start", _message_start(model)),
        _sse("content_block_start", {"type": "content_block_start", "index": 0,
                                     "content_block": {"type": "text", "text": ""}}),
        _sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": text}}),
        _sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
        _sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                               "usage": {"output_tokens": 1}}),
        _sse("message_stop", {"type": "message_stop"}),
    ])


def text_json(model: str, text: str) -> Mapping[str, Any]:
    return {"id": "msg_permlens", "type": "message", "role": "assistant", "model": model,
            "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}}


def has_tool_result(body: Mapping[str, Any], tool_id: str = "toolu_permlens") -> bool:
    for msg in body.get("messages") or ():
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, list) and any(
            isinstance(c, dict) and c.get("type") == "tool_result" and c.get("tool_use_id", tool_id) == tool_id
            for c in content
        ):
            return True
    return False


def respond(script: Script, path: str, body: Mapping[str, Any]) -> tuple[int, str, bytes]:
    """Pure request → (status, content type, body) mapping; the HTTP handler only does I/O."""
    if not path.startswith("/v1/messages") or path.startswith("/v1/messages/count_tokens"):
        if path.startswith("/v1/messages/count_tokens"):
            return 200, "application/json", json.dumps({"input_tokens": 1}).encode()
        return 200, "application/json", b"{}"
    model = str(body.get("model", "claude"))
    stream = bool(body.get("stream"))
    tools = [str(t.get("name")) for t in body.get("tools") or () if isinstance(t, dict)]
    pre: tuple[str, Mapping[str, Any], str] | None = None
    with script.lock:
        script.requests += 1
        is_main = bool(tools)
        if is_main and not script.tools_offered:
            script.tools_offered = tools
        if is_main and has_tool_result(body):
            script.tool_result_seen = True
            send_tool = False
        elif is_main and script.pre_sent < len(script.pre_calls):
            # only advance once the previous pre-call's result came back (or for the first one)
            if script.pre_sent == 0 or has_tool_result(body, f"toolu_pre{script.pre_sent - 1}"):
                name, args = script.pre_calls[script.pre_sent]
                pre = (name, args, f"toolu_pre{script.pre_sent}")
                script.pre_sent += 1
            send_tool = False
        else:
            send_tool = is_main and not script.tool_use_sent
            if send_tool:
                script.tool_use_sent = True
    if pre is not None:
        return 200, "text/event-stream", tool_use_stream(model, *pre)
    if send_tool:
        return 200, "text/event-stream", tool_use_stream(model, script.tool, script.tool_input)
    text = "done"
    if stream:
        return 200, "text/event-stream", text_stream(model, text)
    return 200, "application/json", json.dumps(text_json(model, text)).encode()


class _Handler(BaseHTTPRequestHandler):
    server: _Server

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _reply(self, status: int, ctype: str, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            body = {}
        self._reply(*respond(self.server.script, self.path, body if isinstance(body, dict) else {}))

    def do_GET(self) -> None:
        self._reply(200, "application/json", b"{}")

    def do_HEAD(self) -> None:
        self._reply(200, "application/json", b"")


class _Server(ThreadingHTTPServer):
    script: Script


def serve(script: Script, host: str = "127.0.0.1", port: int = 0) -> tuple[_Server, threading.Thread]:
    server = _Server((host, port), _Handler)
    server.script = script
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread

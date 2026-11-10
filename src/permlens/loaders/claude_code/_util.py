"""Shared helpers for the Claude Code loader (SPEC §6)."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from permlens.core.model import LoadIssue, Rule, RuleEffect, Scope, Source

MAX_FILE_BYTES = 5 * 1024 * 1024

_RULE_RE = re.compile(r"^([A-Za-z0-9_*.\-]+)(?:\((.*)\))?$", re.DOTALL)


@dataclass
class TextFile:
    """A file read as text, plus everything we want to remember about how it was read."""

    path: str
    text: str
    symlink_target: str | None = None


@dataclass
class IssueSink:
    issues: list[LoadIssue] = field(default_factory=list)

    def add(self, kind: str, message: str, source: Source) -> None:
        self.issues.append(LoadIssue(kind=kind, message=message, source=source))


def file_source(scope: Scope, path: str, repo_shipped: bool, pointer: str = "", line: int | None = None) -> Source:
    return Source(scope=scope, path=path, pointer=pointer, line=line, repo_shipped=repo_shipped)


def read_text(path: Path, scope: Scope, repo_shipped: bool, sink: IssueSink) -> TextFile | None:
    """Read ``path`` as UTF-8 (invalid bytes replaced). Never raises; problems become LoadIssues."""
    src = file_source(scope, str(path), repo_shipped)
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            sink.add("too_large", f"file is {size} bytes (> 5 MB); not read", src)
            return None
        data = path.read_bytes()
    except OSError as exc:
        sink.add("read_error", f"cannot read file: {exc.strerror or exc}", src)
        return None
    target: str | None = None
    if path.is_symlink():
        try:
            target = os.path.realpath(path)
        except OSError:
            target = "?"
        sink.add("symlink", f"settings file is a symbolic link to {target}", src)
    return TextFile(path=str(path), text=data.decode("utf-8", errors="replace"), symlink_target=target)


def line_of(text: str, literal: object) -> int | None:
    """Line (1-based) where the JSON/YAML literal first appears in ``text`` (SPEC §6 rule 8)."""
    candidates: list[str] = []
    if isinstance(literal, str):
        candidates = [json.dumps(literal, ensure_ascii=False), json.dumps(literal), literal]
    elif isinstance(literal, bool | int | float):
        candidates = [json.dumps(literal)]
    for cand in candidates:
        if not cand:
            continue
        idx = text.find(cand)
        if idx >= 0:
            return text.count("\n", 0, idx) + 1
    return None


def key_line(text: str, key: str) -> int | None:
    return line_of(text, key)


def parse_json(tf: TextFile, scope: Scope, repo_shipped: bool, sink: IssueSink) -> dict[str, Any] | None:
    src = file_source(scope, tf.path, repo_shipped)
    try:
        data = json.loads(tf.text)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        line = exc.lineno if isinstance(exc, json.JSONDecodeError) else None
        sink.add("parse_error", f"invalid JSON: {exc}", file_source(scope, tf.path, repo_shipped, "", line))
        return None
    if not isinstance(data, dict):
        sink.add("parse_error", "top-level JSON value is not an object", src)
        return None
    return data


def split_frontmatter(tf: TextFile, scope: Scope, repo_shipped: bool, sink: IssueSink) -> dict[str, Any] | None:
    """Return the YAML front matter of a Markdown file, ``{}`` if absent, ``None`` on parse error."""
    text = tf.text.lstrip("﻿")
    if not text.startswith("---"):
        return {}
    lines = text.splitlines()
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    src = file_source(scope, tf.path, repo_shipped, "frontmatter", 1)
    if end is None:
        sink.add("parse_error", "front matter is not terminated by '---'", src)
        return None
    try:
        data = yaml.safe_load("\n".join(lines[1:end]))
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        sink.add("parse_error", f"invalid YAML front matter: {exc}", src)
        return None
    if data is None:
        return {}
    if not isinstance(data, dict):
        sink.add("parse_error", "front matter is not a mapping", src)
        return None
    return {str(k): v for k, v in data.items()}


def parse_rule(raw: str, effect: RuleEffect, source: Source) -> Rule | None:
    """Parse ``Tool`` or ``Tool(specifier)``. Returns None if the string is not a rule."""
    text = raw.strip()
    m = _RULE_RE.match(text)
    if not m:
        return None
    tool, spec = m.group(1), m.group(2)
    return Rule(raw=raw, tool=tool, specifier=spec, effect=effect, source=source)


def split_tool_list(value: object, spaces: bool = False) -> tuple[str, ...]:
    """Front matter tool lists: a list, or a string split on commas outside parentheses.

    ``spaces=True`` also splits on whitespace outside parentheses (skill ``allowed-tools``, DECISIONS D-003).
    """
    if value is None:
        return ()
    if isinstance(value, list | tuple):
        return tuple(str(v).strip() for v in value if str(v).strip())
    text = str(value)
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or (spaces and ch.isspace())):
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur).strip())
    return tuple(t for t in out if t)


def as_str(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default

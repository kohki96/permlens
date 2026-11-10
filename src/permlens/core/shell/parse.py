"""Shell command parsing with tree-sitter-bash (SPEC §9.1).

Unparseable or dynamic constructs are reported, never guessed away.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

import tree_sitter as ts
import tree_sitter_bash

SEPARATORS = ("&&", "||", ";", "|", "|&", "&", "\n")

# Node types that make a simple command opaque, keyed by the name used in the profile.
_OPAQUE_NODES = {
    "command_substitution": "command_substitution",
    "process_substitution": "process_substitution",
    "subshell": "subshell",
    "heredoc_redirect": "heredoc",
    "herestring_redirect": "heredoc",
}
_DYNAMIC_NODES = frozenset(
    {"simple_expansion", "expansion", "command_substitution", "process_substitution", "arithmetic_expansion"}
)
_GLOB_CHARS = frozenset("*?[")


@dataclass(frozen=True, slots=True)
class Redirect:
    op: str
    target: str


@dataclass(frozen=True, slots=True)
class SimpleCommand:
    raw: str
    argv: tuple[str, ...]
    dynamic: tuple[bool, ...]
    env_prefix: tuple[tuple[str, str], ...]
    redirects: tuple[Redirect, ...]
    opaque: frozenset[str]
    inner: tuple[str, ...]

    @property
    def program(self) -> str:
        """Base name of argv[0] (``/usr/bin/curl`` -> ``curl``)."""
        if not self.argv:
            return ""
        return self.argv[0].rsplit("/", 1)[-1]

    def file_writes(self) -> tuple[str, ...]:
        return tuple(r.target for r in self.redirects if r.op in {">", ">>", ">|", "&>", "&>>", "2>", "2>>"}
                     and r.target != "/dev/null")


@dataclass(frozen=True, slots=True)
class ParsedCommand:
    raw: str
    segments: tuple[SimpleCommand, ...]
    operators: tuple[str, ...]
    parse_ok: bool


@lru_cache(maxsize=1)
def _parser() -> ts.Parser:
    return ts.Parser(ts.Language(tree_sitter_bash.language()))


def _text(node: ts.Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _has_error(node: ts.Node) -> bool:
    return node.has_error or node.is_missing


def _unquote_word(node: ts.Node, src: bytes) -> tuple[str, bool]:
    """Return the word with quotes removed and whether it is dynamic (expansions or globs)."""
    t = node.type
    text = _text(node, src)
    if t == "raw_string":
        return text[1:-1], False
    if t == "string":
        dyn = any(c.type in _DYNAMIC_NODES for c in _walk(node))
        return text[1:-1], dyn
    if t == "ansi_c_string":
        return text[2:-1], True
    if t == "concatenation":
        parts = [_unquote_word(c, src) for c in node.named_children]
        if not parts:
            return text, True
        return "".join(p for p, _ in parts), any(d for _, d in parts)
    if t in _DYNAMIC_NODES:
        return text, True
    if t == "word":
        unescaped = _unescape(text)
        return unescaped, any(ch in _GLOB_CHARS for ch in text if ch != "\\") and "\\" not in text
    if t == "number":
        return text, False
    return text, True


def _unescape(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _walk(node: ts.Node) -> list[ts.Node]:
    out: list[ts.Node] = []
    stack = [node]
    while stack:
        n = stack.pop()
        out.append(n)
        stack.extend(reversed(n.children))
    return out


def _redirects(nodes: list[ts.Node], src: bytes) -> list[Redirect]:
    out: list[Redirect] = []
    for r in nodes:
        if r.type in {"heredoc_redirect", "herestring_redirect"}:
            out.append(Redirect("<<", ""))
            continue
        if r.type != "file_redirect":
            continue
        op = ""
        target = ""
        for c in r.children:
            if c.type == "file_descriptor" or not c.is_named:
                op += _text(c, src)
            else:
                target = _unquote_word(c, src)[0]
        out.append(Redirect(op, target))
    return out


def _inner_commands(node: ts.Node, src: bytes, argv: list[str]) -> list[str]:
    inner: list[str] = []
    for n in _walk(node):
        if n is node:
            continue
        if n.type in {"command_substitution", "process_substitution"}:
            body = _text(n, src)
            if body.startswith("`"):
                inner.append(body.strip("`"))
            else:
                inner.append(body[2:-1] if body.endswith(")") else body)
    prog = argv[0].rsplit("/", 1)[-1] if argv else ""
    if prog in {"sh", "bash", "zsh", "dash", "ksh", "fish"} and "-c" in argv[1:]:
        idx = argv.index("-c", 1)
        if idx + 1 < len(argv):
            inner.append(argv[idx + 1])
    return inner


def _simple(cmd: ts.Node, src: bytes, extra_redirects: list[ts.Node], raw: str) -> SimpleCommand:
    argv: list[str] = []
    dyn: list[bool] = []
    env: list[tuple[str, str]] = []
    redirect_nodes = list(extra_redirects)
    opaque: set[str] = set()
    for child in cmd.named_children:
        if child.type == "variable_assignment":
            name = child.child_by_field_name("name")
            value = child.child_by_field_name("value")
            env.append((_text(name, src) if name else "", _unquote_word(value, src)[0] if value else ""))
        elif child.type == "command_name":
            word = child.named_children[0] if child.named_children else child
            w, d = _unquote_word(word, src)
            argv.append(w)
            dyn.append(d)
        elif child.type in {"file_redirect", "heredoc_redirect", "herestring_redirect"}:
            redirect_nodes.append(child)
        else:
            w, d = _unquote_word(child, src)
            argv.append(w)
            dyn.append(d)
    for n in _walk(cmd) + redirect_nodes:
        if n.type in _OPAQUE_NODES:
            opaque.add(_OPAQUE_NODES[n.type])
        if n.type == "command_substitution" and _text(n, src).startswith("`"):
            opaque.add("backticks")
    redirects = _redirects(redirect_nodes, src)
    if any(r.op in {">", ">>", ">|", "&>", "&>>", "2>", "2>>", "1>", "1>>"} and r.target != "/dev/null"
           for r in redirects):
        opaque.add("file_redirect")
    return SimpleCommand(
        raw=raw.strip(),
        argv=tuple(argv),
        dynamic=tuple(dyn),
        env_prefix=tuple(env),
        redirects=tuple(redirects),
        opaque=frozenset(opaque),
        inner=tuple(_inner_commands(cmd, src, argv)),
    )


def _opaque_segment(node: ts.Node, src: bytes, kind: str) -> SimpleCommand:
    """A subshell or compound statement: not a simple command, but its nested commands are kept in ``inner``."""
    raw = _text(node, src)
    inner = [_text(n, src).strip() for n in _walk(node) if n.type == "command" and n is not node]
    return SimpleCommand(raw.strip(), (), (), (), (), frozenset({kind}), tuple(i for i in inner if i))


class _Collector:
    def __init__(self, src: bytes) -> None:
        self.src = src
        self.segments: list[SimpleCommand] = []
        self.operators: list[str] = []

    def visit(self, node: ts.Node, redirects: list[ts.Node]) -> None:
        t = node.type
        if t in {"program", "list", "pipeline"}:
            named = [c for c in node.children if c.is_named and c.type != "comment"]
            for c in node.children:
                if c.is_named and c.type != "comment":
                    # `a | b > f` redirects only the last command of the pipeline; `{ a; b; } > f` is compound
                    self.visit(c, redirects if c is named[-1] else [])
                elif not c.is_named and _text(c, self.src).strip() in SEPARATORS:
                    self.operators.append(_text(c, self.src).strip() or "\n")
            return
        if t == "redirected_statement":
            body = node.child_by_field_name("body")
            rs = [c for c in node.named_children if c is not body]
            if body is None:
                self.segments.append(_opaque_segment(node, self.src, "heredoc"))
            else:
                self.visit(body, [*redirects, *rs])
            return
        if t == "command":
            self.segments.append(_simple(node, self.src, redirects, _text(node, self.src)))
            return
        if t == "subshell":
            self.segments.append(_opaque_segment(node, self.src, "subshell"))
            return
        if t == "negated_command":
            for c in node.named_children:
                self.visit(c, redirects)
            return
        # compound statements (if/for/while/case/functions/test/declarations...) are not simple commands
        self.segments.append(_opaque_segment(node, self.src, f"compound:{t}"))


@lru_cache(maxsize=4096)
def parse(command: str) -> ParsedCommand:
    src = command.encode("utf-8")
    tree = _parser().parse(src)
    root = tree.root_node
    col = _Collector(src)
    col.visit(root, [])
    ok = not _has_error(root)
    if not ok:
        whole = SimpleCommand(command.strip(), (), (), (), (), frozenset({"parse_error"}), ())
        return ParsedCommand(command, (whole,), (), False)
    return ParsedCommand(command, tuple(col.segments), tuple(col.operators), True)

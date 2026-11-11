"""Localised finding text (``--lang``).

Findings are built before the output language is known, so texts that the checks compose (fixes, details,
reasons) are stored as :class:`L` values carrying both languages; :func:`pick` chooses one when the finding
is rendered. Reasons and load-issue messages come from the core and the loaders in English; :func:`reason`
translates the known ones and leaves anything else in English.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class L:
    en: str
    ja: str

    def __str__(self) -> str:
        return self.en


def pick(value: object, lang: str) -> object:
    if isinstance(value, L):
        return value.ja if lang == "ja" else value.en
    return value


def join(parts: list[L], sep_en: str, sep_ja: str, end_en: str = "", end_ja: str = "") -> L:
    return L(sep_en.join(p.en for p in parts) + end_en, sep_ja.join(p.ja for p in parts) + end_ja)


Rewrite = Callable[[re.Match[str]], str]

# English reason / load-issue text (core, loaders) → Japanese. Matched with fullmatch, first hit wins.
_REASONS: list[tuple[re.Pattern[str], Rewrite]] = [(re.compile(p), f) for p, f in [
    # core/semantics/rules.py: ineffective_reason
    (r"parameter rules on '(.+)' are ignored; use (.+) instead",
     lambda m: f"'{m[1]}' に対するパラメータ形式のルールは無視されます。代わりに {m[2]} を使ってください"),
    (r"allow rules do not support the parameter form; this rule never matches",
     lambda m: "allow ルールはパラメータ形式に対応していないため、このルールはどの呼び出しにも一致しません"),
    (r"(.+)\(path\) rules never match a call; use (.+) for the path",
     lambda m: f"{m[1]}(パス) のルールはどの呼び出しにも一致しません。パスの指定には {m[2]} を使ってください"),
    (r"allow rules may only use a tool-name glob after mcp__<server>__; this rule is ignored",
     lambda m: "allow ルールでツール名のワイルドカードを使えるのは mcp__<server>__ の後だけです。"
               "このルールは無視されます"),
    (r"mcp__ rules do not take a parenthesised specifier; this rule is ignored",
     lambda m: "mcp__ のルールは括弧付きの指定を受け付けません。このルールは無視されます"),
    (r"':\*' is only special at the end of a pattern; here the colon is matched literally",
     lambda m: "':*' が特別な意味を持つのはパターンの末尾だけです。ここではコロンが文字どおりに照合されます"),
    # core/classify/classify.py
    (r"auto mode drops this broad allow rule on entry",
     lambda m: "auto モードに入ると、この広い allow ルールは外されます"),
    (r"(deny|ask) rule (.+) \((\w+)\) always takes precedence",
     lambda m: f"{m[1]} ルール {m[2]}({m[3]})が常に優先されます"),
    (r"PowerShell rules are not analysed in v1\.0",
     lambda m: "PowerShell のルールは v1.0 では解析しません"),
    (r"`(.+)` uses a program or form the knowledge base does not cover",
     lambda m: f"`{m[1]}` は知識ベースにないプログラムか形式を使っています"),
    (r"the command itself is not approved: (.+)",
     lambda m: f"コマンド自体が承認されません: {m[1]}"),
    (r"Bash commands are not approved here",
     lambda m: "ここでは Bash のコマンドが承認されません"),
    (r"the pattern has no fixed program; no verified witness was found",
     lambda m: "パターンにプログラム名が固定されておらず、確認済みの証人も見つかりませんでした"),
    (r"`(.+)` is not in the knowledge base",
     lambda m: f"`{m[1]}` は知識ベースにありません"),
    (r"arguments after `(.+)` are free and the forms of `(.+)` cannot be exhausted",
     lambda m: f"`{m[1]}` より後ろの引数が自由で、`{m[2]}` の形式を網羅できません"),
    (r"no capability tags for MCP server `(.+)`",
     lambda m: f"MCP サーバー `{m[1]}` の能力タグがありません"),
    (r"tool `(.+)` is not modelled",
     lambda m: f"ツール `{m[1]}` はモデル化していません"),
    # loaders
    (r"MDM \(plist/registry\) and server-delivered managed settings are not readable statically",
     lambda m: "MDM(plist やレジストリ)とサーバー配信の管理設定は、静的には読めません"),
    (r"server-managed settings cache exists; server-delivered policy is not analyzed",
     lambda m: "サーバー管理設定のキャッシュがあります。サーバー配信のポリシーは解析しません"),
    (r"plugin-provided configuration is not analyzed",
     lambda m: "プラグインが提供する設定は解析しません"),
    (r"legacy managed settings path is not read by Claude Code",
     lambda m: "旧来の管理設定のパスは Claude Code に読まれません"),
    (r"invalid JSON: (.+)", lambda m: f"JSON として不正です: {m[1]}"),
    (r"top-level JSON value is not an object", lambda m: "JSON の最上位がオブジェクトではありません"),
    (r"front matter is not terminated by '---'", lambda m: "front matter が '---' で閉じられていません"),
    (r"invalid YAML front matter: (.+)", lambda m: f"front matter の YAML が不正です: {m[1]}"),
    (r"front matter is not a mapping", lambda m: "front matter がマッピングではありません"),
]]


def reason(text: str) -> L:
    for pat, rewrite in _REASONS:
        m = pat.fullmatch(text)
        if m:
            return L(text, rewrite(m))
    return L(text, text)

"""Neutralise configuration-derived text before printing it (SPEC §16 coding rule 4).

Malicious settings must not be able to inject terminal escape sequences or Markdown/HTML structure
into permlens output.
"""

from __future__ import annotations

import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|#!])")


def clean(text: str) -> str:
    """Replace control characters (incl. ESC, bidi overrides) with visible ``\\xNN`` / ``\\uNNNN`` escapes."""

    def repl(m: re.Match[str]) -> str:
        cp = ord(m.group())
        return f"\\x{cp:02x}" if cp < 0x100 else f"\\u{cp:04x}"

    return _CONTROL.sub(repl, text).replace("\n", "\\n").replace("\t", "\\t")


def md(text: str) -> str:
    """``clean`` plus escaping of Markdown/HTML metacharacters, for Markdown and SARIF message text."""
    return _MD_SPECIAL.sub(r"\\\1", clean(text))

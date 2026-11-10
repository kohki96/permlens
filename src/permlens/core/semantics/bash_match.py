"""Bash permission pattern matching (SPEC §8.4 rule 4)."""

from __future__ import annotations

import re
from functools import lru_cache


def has_wildcard(pattern: str) -> bool:
    return "*" in pattern


def misplaced_colon_star(pattern: str) -> bool:
    """``:*`` anywhere but at the end is taken literally and never matches as intended (SPEC §8.1)."""
    body = pattern[:-2] if pattern.endswith(":*") else pattern
    return ":*" in body


def _translate(fragment: str) -> str:
    return ".*".join(re.escape(part) for part in fragment.split("*"))


@lru_cache(maxsize=8192)
def compile_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a ``Bash(...)`` specifier to a regex over the whole (single) command string."""
    p = pattern
    if p.endswith(":*"):
        p = p[:-2] + " *"
    if p.endswith(" *"):
        prefix = p[:-2]
        # The trailing " *" also matches "nothing" only when it is the rule's only wildcard (DECISIONS D-008).
        tail = r"(?:\s.*)?" if "*" not in prefix else r"\s.*"
        return re.compile(rf"^{_translate(prefix)}{tail}$", re.DOTALL)
    return re.compile(rf"^{_translate(p)}$", re.DOTALL)


def matches(pattern: str, command: str) -> bool:
    return compile_pattern(pattern).match(command) is not None


def fixed_prefix(pattern: str) -> str:
    """The literal text before the first wildcard (used to pick candidate programs, SPEC §9.4)."""
    p = pattern[:-2] + " *" if pattern.endswith(":*") else pattern
    return p.split("*", 1)[0]

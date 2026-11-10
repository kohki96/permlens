"""WebFetch ``domain:`` rules (SPEC §8.5)."""

from __future__ import annotations

import re
from functools import lru_cache

_URL_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]*)")


def host_of(url: str) -> str | None:
    """Host part of a URL (no urllib: SPEC §16 rule 2 forbids it outside the oracle)."""
    m = _URL_RE.match(url.strip())
    host = m.group(1) if m else ""
    return host.lower().rstrip(".") or None


@lru_cache(maxsize=2048)
def _compile(domain: str) -> re.Pattern[str]:
    d = domain.lower()
    if d.startswith("*."):
        rest = d[2:]
        return re.compile(r"^(?:[^.]+\.)+" + _segment_glob(rest) + "$")
    return re.compile("^" + _segment_glob(d) + "$")


def _segment_glob(text: str) -> str:
    return "[^.]*".join(re.escape(p) for p in text.split("*"))


def domain_matches(specifier: str | None, url: str) -> bool:
    """``specifier`` is the text inside ``WebFetch(...)``; None means an unconditional rule."""
    if specifier is None:
        return True
    if not specifier.startswith("domain:"):
        return False
    domain = specifier[len("domain:"):].strip()
    if domain == "*":
        return True
    host = host_of(url)
    return host is not None and _compile(domain).match(host) is not None

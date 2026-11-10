"""Path rule anchors and gitignore-style matching (SPEC §8.5)."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from functools import lru_cache

import pathspec

from permlens.core.model import Scope, Source


@dataclass(frozen=True, slots=True)
class PathRule:
    """A path specifier resolved to a base directory plus a gitignore pattern relative to it."""

    base: str
    pattern: str
    anchor: str  # "root" | "home" | "settings" | "cwd"

    def display(self) -> str:
        return posixpath.join(self.base, self.pattern)


def _norm(p: str) -> str:
    return posixpath.normpath(p) if p else p


def settings_base(source: Source, root: str, home: str | None) -> str:
    """Base directory for ``/path`` rules: the directory the settings file is anchored to."""
    if source.scope is Scope.USER:
        return posixpath.join(home or "~", ".claude")
    if source.scope is Scope.FLAG and source.path:
        return posixpath.dirname(source.path)  # --settings file: its own directory (DECISIONS D-018)
    return root


_SINGLE_DIR = re.compile(r"^[^/*?\[]+/\*\*$")


def resolve(spec: str, source: Source, root: str, home: str | None, any_depth_dirs: bool = False) -> PathRule:
    """Resolve a rule's path specifier to (base, pattern).

    ``any_depth_dirs``: deny/ask rules match a relative single-directory pattern such as ``src/**`` at any
    depth, while allow rules only match it directly below the current directory (DECISIONS D-019).
    """
    if spec.startswith("//"):
        return PathRule("/", spec[2:] or "**", "root")
    if spec == "~" or spec.startswith("~/"):
        return PathRule(home or "~", spec[2:] or "**", "home")
    if spec.startswith("/"):
        return PathRule(settings_base(source, root, home), spec[1:] or "**", "settings")
    rel = spec[2:] if spec.startswith("./") else spec
    if any_depth_dirs and not spec.startswith("./") and _SINGLE_DIR.match(rel):
        rel = "**/" + rel
    return PathRule(root, rel or "**", "cwd")


@lru_cache(maxsize=4096)
def _spec(pattern: str) -> pathspec.PathSpec:  # type: ignore[type-arg]
    return pathspec.PathSpec.from_lines("gitignore", [pattern])  # pathspec>=1 name for gitwildmatch


def abspath(path: str, root: str, home: str | None) -> str:
    if path.startswith("~/") or path == "~":
        path = posixpath.join(home or "~", path[2:])
    elif not path.startswith("/"):
        path = posixpath.join(root, path)
    return _norm(path)


def under(path: str, directory: str) -> bool:
    directory = _norm(directory)
    return path == directory or path.startswith(directory.rstrip("/") + "/")


def path_matches(rule: PathRule, path: str) -> bool:
    """``path`` must already be absolute and normalised."""
    if not under(path, rule.base):
        return False
    rel = posixpath.relpath(path, rule.base) if path != rule.base else "."
    if rel == ".":
        return rule.pattern in {"**", "*"}
    pat = rule.pattern
    # a rule naming a directory also covers everything below it
    if _spec(pat).match_file(rel):
        return True
    return bool(not pat.endswith("*") and _spec(pat.rstrip("/") + "/**").match_file(rel))

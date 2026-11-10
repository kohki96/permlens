"""Skill definitions: ``.claude/skills/*/SKILL.md`` (SPEC §6)."""

from __future__ import annotations

from pathlib import Path

from permlens.core.model import Scope, Skill
from permlens.loaders.claude_code._util import (
    IssueSink,
    TextFile,
    as_str,
    file_source,
    split_frontmatter,
    split_tool_list,
)

# Front matter that stops the model from invoking a skill on its own (confirmed in M0, see DECISIONS).
_DISABLE_MODEL_FIELDS = ("disable-model-invocation",)


_TRUE = {"true", "yes", "on", "1"}
_FALSE = {"false", "no", "off", "0"}


def parse_bool(value: object) -> bool | None:
    """Skill booleans accept true/false/yes/no/on/off/1/0 in any case (DECISIONS D-022)."""
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    return None


def _model_invocable(fm: dict[str, object]) -> bool | None:
    for key in _DISABLE_MODEL_FIELDS:
        if key in fm:
            flag = parse_bool(fm[key])
            return None if flag is None else not flag
    return None


def _has_scripts(skill_dir: Path) -> bool:
    try:
        return any(p.is_file() and p.name != "SKILL.md" for p in skill_dir.rglob("*"))
    except OSError:
        return False


def load_skill(tf: TextFile, scope: Scope, shipped: bool, sink: IssueSink) -> Skill | None:
    fm = split_frontmatter(tf, scope, shipped, sink)
    if fm is None:
        return None
    skill_dir = Path(tf.path).parent
    return Skill(
        name=as_str(fm.get("name")) or skill_dir.name,
        description=as_str(fm.get("description")),
        allowed_tools=split_tool_list(fm.get("allowed-tools"), spaces=True),
        model_invocable=_model_invocable(fm),
        has_scripts=_has_scripts(skill_dir),
        raw=dict(fm),
        source=file_source(scope, tf.path, shipped, "frontmatter", 1),
    )

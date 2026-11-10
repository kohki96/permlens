"""Property 7 (SPEC §14.4): arbitrary bytes never make the loader raise."""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from permlens.loaders.claude_code.discover import LoadOptions, load_workspace

FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".claude/agents/a.md",
    ".claude/skills/s/SKILL.md",
]

json_ish = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=8), c, max_size=3),
    max_leaves=10,
)


def _run(files: dict[str, bytes]) -> None:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for rel, data in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        load_workspace(LoadOptions(root=root, home=root / "home", read_managed=False))


@settings(max_examples=150, deadline=None)
@given(st.sampled_from(FILES), st.binary(max_size=300))
def test_arbitrary_bytes(rel: str, data: bytes) -> None:
    _run({rel: data})


@settings(max_examples=150, deadline=None)
@given(st.sampled_from(FILES), json_ish)
def test_arbitrary_json_shapes(rel: str, value: object) -> None:
    import json

    if rel.endswith(".md"):
        import yaml

        body = "---\n" + yaml.safe_dump({"permissionMode": value, "tools": value, "hooks": value,
                                         "mcpServers": value, "allowed-tools": value}) + "---\n"
        _run({rel: body.encode()})
    else:
        doc = {"permissions": value, "hooks": value, "mcpServers": value, "sandbox": value}
        _run({rel: json.dumps(doc).encode()})

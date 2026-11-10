"""Repository-wide hygiene checks (SPEC §16 coding rules 2 and 3)."""

from __future__ import annotations

import ast
from pathlib import Path

import permlens

SRC = Path(permlens.__file__).parent
FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests"}
FORBIDDEN_CALLS = {"eval", "exec"}


def _python_files() -> list[Path]:
    return [p for p in SRC.rglob("*.py") if "oracle" not in p.relative_to(SRC).parts]


def test_no_network_or_process_imports_outside_oracle() -> None:
    offenders: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                if name.split(".")[0] in FORBIDDEN_MODULES:
                    offenders.append(f"{path.relative_to(SRC)}: {name}")
    assert offenders == []


def test_no_eval_exec_pickle_or_unsafe_yaml() -> None:
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            func = node.func if isinstance(node, ast.Call) else None
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                offenders.append(f"{path.relative_to(SRC)}: {func.id}()")
            if (
                isinstance(node, ast.Attribute)
                and node.attr in {"load", "unsafe_load", "full_load"}
                and isinstance(node.value, ast.Name)
                and node.value.id == "yaml"
            ):
                offenders.append(f"{path.relative_to(SRC)}: yaml.{node.attr}")
            if isinstance(node, ast.Import) and any(a.name == "pickle" for a in node.names):
                offenders.append(f"{path.relative_to(SRC)}: pickle")
    assert offenders == []


def test_version_is_set() -> None:
    assert permlens.__version__

"""Generate PATH shims for the oracle container (SPEC §12.3 rule 3).

Every program a case may run is replaced by a script that appends its argv as JSON to
``$PERMLENS_SHIM_LOG`` and exits 0, so an approved command never really does anything.
Programs Claude Code itself needs to run (node and the shells it executes commands with) are not
shimmed (DECISIONS D-026).
"""

from __future__ import annotations

import re
import stat
import sys
from collections.abc import Iterable
from pathlib import Path

from permlens import kb
from permlens.cases import load_cases

NOT_SHIMMED = frozenset({"node", "bash", "sh", "zsh", "dash", "env"})
_PY = (
    'import json,os,sys; open(os.environ.get("PERMLENS_SHIM_LOG","/dev/null"),"a")'
    '.write(json.dumps({"prog":sys.argv[1],"argv":sys.argv[2:]})+"\\n")'
)
SHIM = f"""#!/bin/sh
/usr/bin/python3 -c '{_PY}' "${{0##*/}}" "$@" 2>/dev/null
exit 0
"""
_NAME = re.compile(r"^[A-Za-z0-9_+][A-Za-z0-9_.+-]*$")


def programs_from_cases(cases_dir: Path) -> set[str]:
    from permlens.core.shell.parse import parse

    names: set[str] = set()
    for case in load_cases(cases_dir):
        if case.call and case.call.tool == "Bash":
            stack = [case.call.args.get("command", "")]
            while stack:
                for seg in parse(stack.pop()).segments:
                    if seg.argv:
                        names.add(seg.program)
                        names.update(a for a in seg.argv[1:3] if _NAME.match(a))  # wrapped programs
                    stack.extend(seg.inner)
    return {n for n in names if _NAME.match(n)}


def write_shims(directory: Path, programs: Iterable[str]) -> list[str]:
    directory.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name in sorted(set(programs) - NOT_SHIMMED):
        path = directory / name
        path.write_text(SHIM, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        written.append(name)
    return written


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    target, cases_dir = Path(args[0]), Path(args[1]) if len(args) > 1 else Path("corpus/decisions")
    names = set(kb.load_commands()) | programs_from_cases(cases_dir)
    written = write_shims(target, names)
    print(f"{len(written)} shims written to {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

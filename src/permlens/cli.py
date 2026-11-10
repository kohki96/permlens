"""Command line interface (SPEC §13)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from permlens import __version__

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3

Handler = Callable[[argparse.Namespace], int]


class UsageError(Exception):
    """Raised for user errors; mapped to exit code 2."""


def _cmd_kb(ns: argparse.Namespace) -> int:
    from permlens import kb

    if ns.kb_cmd == "lint":
        errors = kb.lint()
        for e in errors:
            print(e)
        count = len(kb.load_commands())
        print(f"kb lint: {count} programs, {len(errors)} errors")
        return EXIT_FINDINGS if errors else EXIT_OK
    for name, entry in sorted(kb.load_commands().items()):
        forms = ", ".join(f.id for f in entry.forms)
        print(f"{name:12} [{', '.join(sorted(entry.tags))}] {forms}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="permlens", description="Static analysis of Claude Code permissions")
    p.add_argument("--version", action="version", version=f"permlens {__version__}")
    p.add_argument("--debug", action="store_true", help="show tracebacks on internal errors")
    sub = p.add_subparsers(dest="command", required=True)

    kbp = sub.add_parser("kb", help="knowledge base tools")
    kbsub = kbp.add_subparsers(dest="kb_cmd", required=True)
    kbsub.add_parser("lint", help="validate the command knowledge base")
    kbsub.add_parser("list", help="list knowledge base entries")
    kbp.set_defaults(handler=_cmd_kb)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        ns = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    handler: Handler = ns.handler
    try:
        return handler(ns)
    except UsageError as exc:
        print(f"permlens: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:
        if ns.debug:
            raise
        print(f"permlens: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())

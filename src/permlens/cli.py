"""Command line interface (SPEC §13)."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from permlens import __version__
from permlens.core.model import Mode, Surface, ToolCall, Workspace
from permlens.core.semantics.profile import Profile, load_profile
from permlens.loaders.claude_code.discover import LoadOptions, load_workspace
from permlens.scan import ScanOptions, ScanResult
from permlens.textsafe import clean

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3

Handler = Callable[[argparse.Namespace], int]
MODES = {m.value: m for m in Mode}
_PRIMARY_ARG = {"Bash": "command", "PowerShell": "command", "Monitor": "command", "Read": "file_path",
                "Edit": "file_path", "Write": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path",
                "Grep": "path", "Glob": "path", "LS": "path", "WebFetch": "url", "Agent": "subagent_type",
                "Task": "subagent_type", "WebSearch": "query", "Skill": "skill"}
_CALL_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\((.*)\))?$", re.DOTALL)


class UsageError(Exception):
    """Raised for user errors; mapped to exit code 2."""


# ------------------------------------------------------------------ shared helpers
def add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-user", action="store_true", help="do not read user-scope settings")
    p.add_argument("--home", metavar="DIR", help="home directory to read user settings from")
    p.add_argument("--managed", metavar="FILE", help="managed-settings.json to read")
    p.add_argument("--settings", metavar="FILE", action="append", default=[], help="additional settings file")
    p.add_argument("--mode", action="append", default=[], choices=sorted(MODES), help="mode(s) to analyse")
    p.add_argument("--all-modes", action="store_true", help="analyse all six modes")
    p.add_argument("--surface", choices=["cli", "headless"], default="cli")
    p.add_argument("--untrusted", action="store_true", help="analyse the state before workspace trust")
    p.add_argument("--assume-trusted-inputs", action="store_true", help="assume the agent reads no untrusted input")
    p.add_argument("--profile", metavar="NAME", help="semantics profile (default: newest bundled)")
    p.add_argument("--recursive", action="store_true", help="analyse every workspace below PATH")
    p.add_argument("--lang", choices=["en", "ja"], help="message language (default: from LANG)")


def load_ns_workspace(ns: argparse.Namespace, path: str) -> Workspace:
    root = Path(path)
    if not root.exists():
        raise UsageError(f"path not found: {path}")
    home = None if ns.no_user else Path(ns.home) if ns.home else Path.home()
    opts = LoadOptions(
        root=root,
        home=home,
        managed=Path(ns.managed) if ns.managed else None,
        extra_settings=tuple(Path(s) for s in ns.settings),
    )
    return load_workspace(opts)


def ns_profile(ns: argparse.Namespace) -> Profile:
    try:
        return load_profile(ns.profile)
    except KeyError as exc:
        raise UsageError(str(exc)) from exc


def parse_call(text: str) -> ToolCall:
    m = _CALL_RE.match(text.strip())
    if not m:
        raise UsageError(f"cannot parse tool call {text!r}; expected Tool(argument)")
    tool, arg = m.group(1), m.group(2)
    if arg is None:
        return ToolCall(tool, {})
    key = _PRIMARY_ARG.get(tool, "input")
    return ToolCall(tool, {key: arg})


def lang(ns: argparse.Namespace) -> str:
    if getattr(ns, "lang", None):
        return str(ns.lang)
    return "ja" if os.environ.get("LANG", "").lower().startswith("ja") else "en"


# ------------------------------------------------------------------ commands
def _cmd_kb(ns: argparse.Namespace) -> int:
    from permlens import kb

    if ns.kb_cmd == "lint":
        errors = kb.lint()
        for e in errors:
            print(e)
        print(f"kb lint: {len(kb.load_commands())} programs, {len(errors)} errors")
        return EXIT_FINDINGS if errors else EXIT_OK
    for name, entry in sorted(kb.load_commands().items()):
        forms = ", ".join(f.id for f in entry.forms)
        print(f"{name:12} [{', '.join(sorted(entry.tags))}] {forms}")
    return EXIT_OK


def _cmd_explain(ns: argparse.Namespace) -> int:
    from permlens.core.model import Principal, Scenario
    from permlens.core.semantics.engine import decide
    from permlens.core.semantics.modes import start_mode

    ws = load_ns_workspace(ns, ns.path)
    profile = ns_profile(ns)
    call = parse_call(ns.call)
    surface = Surface(ns.surface)
    modes = [MODES[m] for m in ns.mode] or [start_mode(ws, surface, profile)]
    if ns.all_modes:
        modes = list(Mode)
    principal = Principal.session()
    if ns.principal:
        kind, _, name = ns.principal.partition(":")
        if kind not in {"subagent", "skill"} or not name:
            raise UsageError("--principal must be subagent:<name> or skill:<name>")
        principal = Principal("subagent" if kind == "subagent" else "skill", name, ("session",))
    for mode in modes:
        scenario = Scenario(principal, mode, surface, not ns.untrusted)
        d = decide(ws, scenario, call, profile)
        print(f"{clean(call.render())}  [{scenario.label()}, {surface.value}]  →  {d.outcome.value}")
        for i, b in enumerate(d.basis, 1):
            where = ""
            if b.rule is not None:
                src = b.rule.source
                rel = os.path.relpath(src.path, ws.root) if src.path.startswith(ws.root) else src.path
                where = f"  ({clean(rel)}:{src.line or '?'} [{src.scope.value}])"
            key = f"  profile:{b.profile_key}" if b.profile_key else ""
            print(f"  {i}. {b.step:<20} {clean(b.detail)}{where}{key}  [{b.confidence.value}]")
    return EXIT_OK


def _cmd_oracle(ns: argparse.Namespace) -> int:
    from permlens.oracle.replay import replay
    from permlens.oracle.report import render

    cases_dir, records_dir = Path(ns.cases), Path(ns.records)
    if ns.oracle_cmd == "run":
        from permlens.cases import load_cases
        from permlens.oracle.runner import OracleRefused, check_sandboxed, run_all

        try:
            check_sandboxed(ns.i_understand_this_executes_claude_code)
        except OracleRefused as exc:
            raise UsageError(str(exc)) from exc
        path = run_all(load_cases(cases_dir), Path(ns.out), claude=ns.claude, controls=ns.controls)
        print(f"records written to {path}")
        return EXIT_OK
    res = replay(records_dir, cases_dir)
    if ns.oracle_cmd == "report":
        versions = sorted(p.parent.name for p in records_dir.glob("*/records.jsonl"))
        Path(ns.output).write_text(render(res, versions), encoding="utf-8")
        print(f"wrote {ns.output}")
        return EXIT_OK
    rate = "未計測" if res.rate is None else f"{res.rate * 100:.1f}%"
    print(f"oracle replay: {res.total} records, {res.valid} valid, agreement {rate} ({res.agree}/{res.valid}); "
          f"core {res.core_agree}/{res.core_valid}")
    for case, rec, got in res.mismatches:
        print(f"  MISMATCH {case.id}: decide={got} observed={rec.observed}")
    for cid in res.missing_cases:
        print(f"  record for unknown case {cid}")
    core_bad = [c for c, _, _ in res.mismatches if "core" in c.tags]
    return EXIT_FINDINGS if core_bad or res.missing_cases else EXIT_OK


SEVERITIES = ["info", "low", "medium", "high", "critical"]
CONFIDENCES = {"heuristic": 0, "model": 1, "oracle": 2}


def scan_options(ns: argparse.Namespace) -> ScanOptions:
    return ScanOptions(surface=Surface(ns.surface), trusted=not ns.untrusted, all_modes=ns.all_modes,
                       modes=tuple(MODES[m] for m in ns.mode), assume_trusted_inputs=ns.assume_trusted_inputs,
                       lang=lang(ns))


def _roots(ns: argparse.Namespace) -> list[str]:
    from permlens.loaders.claude_code.discover import find_workspaces

    if not Path(ns.path).exists():
        raise UsageError(f"path not found: {ns.path}")
    if ns.recursive:
        roots = [str(p) for p in find_workspaces(Path(ns.path))]
        if not roots:
            raise UsageError(f"no .claude directories below {ns.path}")
        return roots
    return [ns.path]


def _cmd_scan(ns: argparse.Namespace) -> int:
    from permlens.scan import analyse

    profile = ns_profile(ns)
    opts = scan_options(ns)
    results = [analyse(load_ns_workspace(ns, r), opts, profile) for r in _roots(ns)]
    min_conf = CONFIDENCES[ns.min_confidence]
    for res in results:
        res.findings = [m for m in res.findings if CONFIDENCES[m.finding.confidence.value.lower()] >= min_conf]
    if ns.baseline:
        from permlens.reporters.baseline import apply_baseline

        for res in results:
            apply_baseline(res, Path(ns.baseline))
    if ns.write_baseline:
        from permlens.reporters.baseline import write_baseline

        write_baseline(results, Path(ns.write_baseline))
    rendered = _render(ns, results)
    if ns.output:
        Path(ns.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    threshold = SEVERITIES.index(ns.fail_on)
    failing = any(SEVERITIES.index(m.finding.severity.value) >= threshold for r in results for m in r.findings)
    if ns.strict:
        from permlens.core.model import Verdict

        failing = failing or any(v.verdict is Verdict.UNVERIFIED for r in results for _, v in r.verdicts)
        failing = failing or any(m.finding.id == "PL-H001" for r in results for m in r.findings)
    return EXIT_FINDINGS if failing else EXIT_OK


def _render(ns: argparse.Namespace, rs: list[ScanResult]) -> str:
    from permlens.reporters import text

    fmt = ns.format
    if fmt == "text":
        color = text.use_color() and not ns.output
        return "\n\n".join(text.render(r, lang(ns), color) for r in rs)
    if fmt == "json":
        from permlens.reporters import json as jsonrep

        return jsonrep.render_many(rs)
    if fmt == "sarif":
        from permlens.reporters import sarif

        return sarif.render(rs)
    from permlens.reporters import markdown

    return markdown.render(rs, lang(ns))


def _analyse_all(ns: argparse.Namespace) -> list[ScanResult]:
    from permlens.scan import analyse

    profile = ns_profile(ns)
    opts = scan_options(ns)
    return [analyse(load_ns_workspace(ns, r), opts, profile) for r in _roots(ns)]


def _cmd_diff(ns: argparse.Namespace) -> int:
    import json

    from permlens.diff import compare
    from permlens.reporters.markdown import render_diff
    from permlens.scan import analyse

    profile = ns_profile(ns)
    opts = scan_options(ns)
    base = analyse(load_ns_workspace(ns, ns.base), opts, profile)
    head = analyse(load_ns_workspace(ns, ns.head), opts, profile)
    added, removed = compare(base, head)
    if ns.format == "json":
        text = json.dumps({"added": [dict(zip(("scenario", "capability", "via"), r.cells(), strict=True))
                                     | {"severity": r.severity.value} for r in added],
                           "removed": [dict(zip(("scenario", "capability", "via"), r.cells(), strict=True))
                                       | {"severity": r.severity.value} for r in removed]}, indent=2)
    elif ns.format == "markdown":
        text = render_diff([r.cells() for r in added], [r.cells() for r in removed], lang(ns))
    else:
        lines = [f"+ {r.severity.value.upper():<8} {' '.join(r.cells())}" for r in added]
        lines += [f"- {r.severity.value.upper():<8} {' '.join(r.cells())}" for r in removed]
        text = "\n".join(lines) or "no change in reachable capabilities"
    if ns.output:
        Path(ns.output).write_text(text, encoding="utf-8")
    else:
        print(text)
    threshold = SEVERITIES.index(ns.fail_on)
    return EXIT_FINDINGS if any(SEVERITIES.index(r.severity.value) >= threshold for r in added) else EXIT_OK


def _cmd_matrix(ns: argparse.Namespace) -> int:
    from permlens.reporters.mermaid import render_matrix

    print(render_matrix(_analyse_all(ns), lang(ns)))
    return EXIT_OK


def _cmd_graph(ns: argparse.Namespace) -> int:
    from permlens.reporters.mermaid import render_graph

    print(render_graph(_analyse_all(ns), ns.format))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="permlens", description="Static analysis of Claude Code permissions")
    p.add_argument("--version", action="version", version=f"permlens {__version__}")
    p.add_argument("--debug", action="store_true", help="show tracebacks on internal errors")
    sub = p.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scan", help="audit a workspace and report findings")
    sc.add_argument("path", nargs="?", default=".")
    add_common(sc)
    sc.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    sc.add_argument("--fail-on", choices=SEVERITIES, default="high")
    sc.add_argument("--strict", action="store_true", help="also fail on UNVERIFIED rules and UNKNOWN outcomes")
    sc.add_argument("--min-confidence", choices=list(CONFIDENCES), default="heuristic")
    sc.add_argument("--baseline", metavar="FILE", help="suppress findings whose fingerprint is listed")
    sc.add_argument("--write-baseline", metavar="FILE", help="write the current fingerprints to FILE")
    sc.add_argument("--output", metavar="FILE")
    sc.set_defaults(handler=_cmd_scan)

    df = sub.add_parser("diff", help="capabilities newly reachable between two configurations")
    df.add_argument("base")
    df.add_argument("head")
    add_common(df)
    df.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    df.add_argument("--fail-on", choices=SEVERITIES, default="high")
    df.add_argument("--output", metavar="FILE")
    df.set_defaults(handler=_cmd_diff, path=".")

    mx = sub.add_parser("matrix", help="principal x capability table")
    mx.add_argument("path", nargs="?", default=".")
    add_common(mx)
    mx.set_defaults(handler=_cmd_matrix)
    gr = sub.add_parser("graph", help="capability graph with derivations")
    gr.add_argument("path", nargs="?", default=".")
    gr.add_argument("--format", choices=["mermaid", "dot", "json"], default="mermaid")
    add_common(gr)
    gr.set_defaults(handler=_cmd_graph)

    ex = sub.add_parser("explain", help="explain the decision for one tool call")
    ex.add_argument("call", help='tool call, e.g. "Bash(git push origin main)"')
    ex.add_argument("path", nargs="?", default=".")
    ex.add_argument("--principal", help="subagent:<name> or skill:<name> (default: main session)")
    add_common(ex)
    ex.set_defaults(handler=_cmd_explain)

    orp = sub.add_parser("oracle", help="differential testing against real Claude Code (SPEC §12)")
    orsub = orp.add_subparsers(dest="oracle_cmd", required=True)
    run = orsub.add_parser("run", help="run Claude Code on every case (Docker image only)")
    run.add_argument("--i-understand-this-executes-claude-code", action="store_true")
    run.add_argument("--out", default="oracle_records")
    run.add_argument("--claude", default="claude")
    run.add_argument("--controls", type=int, default=10, help="first N cases run without the recording hooks")
    rep = orsub.add_parser("replay", help="compare committed records with decide()")
    rpt = orsub.add_parser("report", help="write docs/oracle-report.md")
    rpt.add_argument("--output", default="docs/oracle-report.md")
    for sp in (run, rep, rpt):
        sp.add_argument("--cases", default="corpus/decisions")
        sp.add_argument("--records", default="oracle_records")
    orp.set_defaults(handler=_cmd_oracle)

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

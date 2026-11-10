"""Terminal output (SPEC §13.4)."""

from __future__ import annotations

import os
import sys

from permlens import __version__
from permlens.core.model import Severity, Verdict
from permlens.scan import ScanResult
from permlens.textsafe import clean

_COLORS = {Severity.CRITICAL: "\033[1;35m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[33m",
           Severity.LOW: "\033[36m", Severity.INFO: "\033[2m"}
_RESET = "\033[0m"


def use_color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def agreement_text(res: ScanResult, lang: str) -> str:
    a = res.profile.agreement
    if a.rate is None:
        return "判定一致率 未計測" if lang == "ja" else "agreement unmeasured"
    if lang == "ja":
        return f"判定一致率 {a.rate * 100:.1f}% / {a.cases:,} 件"
    return f"agreement {a.rate * 100:.1f}% / {a.cases:,} cases"


def verdict_line(res: ScanResult, lang: str) -> str:
    c = res.verdict_summary()
    total = sum(c.values())
    parts = " / ".join(f"{v.value} {c.get(v, 0)}" for v in (Verdict.SAFE, Verdict.UNVERIFIED, Verdict.ESCALATES,
                                                            Verdict.INEFFECTIVE))
    return f"allow ルール {total} 件: {parts}" if lang == "ja" else f"allow rules {total}: {parts}"


def render(res: ScanResult, lang: str = "en", color: bool = False) -> str:
    ws, p = res.workspace, res.profile
    out = [f"permlens {__version__}  profile {p.name} (Claude Code {p.applies_to}, {agreement_text(res, lang)})"]
    trusted = ("信頼後" if res.options.trusted else "信頼前") if lang == "ja" else (
        "trusted" if res.options.trusted else "untrusted")
    sess = [s for s in res.scenarios if s.principal.kind == "session"]
    n_agents = len({s.principal.name for s in res.scenarios if s.principal.kind == "subagent"})
    n_skills = len({s.principal.name for s in res.scenarios if s.principal.kind == "skill"})
    out.append(f"workspace: {clean(ws.root)}  [{trusted}]  scenarios: {', '.join(s.label() for s in sess)} "
               f"(+{n_agents} subagents, +{n_skills} skills)")
    out.append(verdict_line(res, lang))
    out.append("")
    for m in res.findings:
        f = m.finding
        sev = f.severity.value.upper()
        head = f"{_COLORS[f.severity]}{sev:<8}{_RESET}" if color else f"{sev:<8}"
        out.append(f"{head} {f.id}  {f.title}  [{f.confidence.value}]")
        modes = ", ".join(sorted({res.scenarios[i].mode.value for i in m.scenarios}))
        who = "主体" if lang == "ja" else "principal"
        mode_label = "モード" if lang == "ja" else "modes"
        out.append(f"  {who}: {clean(f.scenario.principal.label())}   {mode_label}: {modes}")
        out.append(f"  {clean(f.message)}")
        if f.witness is not None:
            label = "経路" if lang == "ja" else "path"
            for n, (call, d) in enumerate(zip(f.witness.steps, f.witness.decisions, strict=True), 1):
                why = d.basis[-1]
                where = ""
                if why.rule is not None:
                    src = why.rule.source
                    rel = os.path.relpath(src.path, ws.root) if src.path.startswith(ws.root) else src.path
                    where = f"  {clean(why.rule.raw)}  {clean(rel)}:{src.line or '?'} [{src.scope.value}]"
                prefix = f"  {label}: " if n == 1 else " " * (len(label) + 4)
                shown = call.render().replace(ws.root + "/", "")
                out.append(f"{prefix}{n}. {clean(shown)} → {d.outcome.value}{where}")
        out.append(f"  {'修正' if lang == 'ja' else 'fix'}: {clean(f.remediation)}")
        out.append(f"  {'詳細' if lang == 'ja' else 'details'}: docs/rules/{f.id}.md")
        out.append("")
    c = res.severity_counts()
    heur = sum(1 for m in res.findings if m.finding.confidence.value == "HEURISTIC")
    summary = " · ".join(f"{c.get(s.value, 0)} {s.value}" for s in reversed(list(Severity)) if c.get(s.value))
    tail = f"(うち HEURISTIC {heur} 件)" if lang == "ja" else f"({heur} heuristic)"
    out.append(f"{summary or ('検出なし' if lang == 'ja' else 'no findings')}   {tail}")
    return "\n".join(out)

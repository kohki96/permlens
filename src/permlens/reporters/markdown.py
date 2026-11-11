"""Markdown output (job summaries, PR comments). All configuration-derived text is escaped (SPEC §16 rule 4)."""

from __future__ import annotations

from permlens.reporters.text import agreement_text, verdict_line
from permlens.scan import ScanResult
from permlens.textsafe import md


def render(results: list[ScanResult], lang: str = "en") -> str:
    out: list[str] = []
    for res in results:
        title = "permlens の結果" if lang == "ja" else "permlens results"
        out += [f"## {title}: `{md(res.workspace.root)}`", "",
                f"profile `{res.profile.name}` ({agreement_text(res, lang)}) · {verdict_line(res, lang)}", ""]
        if not res.findings:
            out += ["検出なし。" if lang == "ja" else "No findings.", ""]
            continue
        head = ("| 重大度 | ID | 内容 | 主体 | 確信度 |" if lang == "ja" else "| Severity | ID | Finding | Principal | "
                "Confidence |")
        out += [head, "| --- | --- | --- | --- | --- |"]
        for m in res.findings:
            f = m.finding
            out.append(f"| {f.severity.value.upper()} | [{f.id}](docs/rules/{f.id}.md) | {md(f.message)} | "
                       f"{md(f.scenario.principal.label())} | {f.confidence.value} |")
        out.append("")
        details = "修正案" if lang == "ja" else "Remediation"
        out += [f"<details><summary>{details}</summary>", ""]
        out += [f"- **{f.id}** {md(f.remediation)}" for f in (m.finding for m in res.findings)]
        out += ["", "</details>", ""]
    return "\n".join(out)


def render_diff(added: list[tuple[str, str, str]], removed: list[tuple[str, str, str]], lang: str = "en") -> str:
    out = ["## permlens diff", ""]
    label_new = "HEAD で新たに成立した能力" if lang == "ja" else "Capabilities newly reachable in HEAD"
    label_gone = "HEAD で消えた能力" if lang == "ja" else "Capabilities no longer reachable in HEAD"
    for label, rows in ((label_new, added), (label_gone, removed)):
        out += [f"### {label}", ""]
        if not rows:
            out += ["なし。" if lang == "ja" else "None.", ""]
            continue
        out += ["| principal@mode | capability | via |", "| --- | --- | --- |"]
        out += [f"| {md(a)} | {md(b)} | {md(c)} |" for a, b, c in rows]
        out.append("")
    return "\n".join(out)

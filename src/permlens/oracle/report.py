"""``permlens oracle report``: write docs/oracle-report.md from a replay (SPEC §12.7)."""

from __future__ import annotations

from datetime import date

from permlens.oracle.replay import ReplayResult


def _pct(x: float | None) -> str:
    return "未計測" if x is None else f"{x * 100:.1f}%"


def render(res: ReplayResult, versions: list[str]) -> str:
    lines = [
        "# オラクル照合レポート",
        "",
        f"生成日: {date.today().isoformat()}  ",
        f"対象の Claude Code: {', '.join(versions) if versions else 'なし(記録なし)'}",
        "",
        "| 指標 | 値 |",
        "| --- | --- |",
        f"| 記録の件数 | {res.total} |",
        f"| 有効なケース | {res.valid} |",
        f"| 無効(INVALID、または decide が CLASSIFIER/UNKNOWN) | {res.invalid} |",
        f"| 一致率(全体) | {_pct(res.rate)}({res.agree}/{res.valid}) |",
        f"| 一致率(core) | {_pct(res.core_rate)}({res.core_agree}/{res.core_valid}) |",
        "",
    ]
    if res.by_key:
        lines += ["## プロファイルキー別", "", "| キー | 一致 / 有効 |", "| --- | --- |"]
        lines += [f"| `{k}` | {res.by_key_agree[k]} / {n} |" for k, n in sorted(res.by_key.items())]
        lines.append("")
    lines += ["## 食い違い", ""]
    if not res.mismatches:
        lines.append("なし。" if res.valid else "記録がないため、食い違いは未計測。")
    else:
        lines += ["| ケース | decide | 実機 | 分類 |", "| --- | --- | --- | --- |"]
        lines += [f"| `{c.id}` | {got} | {r.observed} | 未分類 |" for c, r, got in res.mismatches]
    lines.append("")
    return "\n".join(lines)

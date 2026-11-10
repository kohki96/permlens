"""Capability graph rendering: Mermaid, DOT and JSON (SPEC §13.1 `graph`), and the matrix (`matrix`)."""

from __future__ import annotations

import json
from collections.abc import Iterable

from permlens.core.model import Capability, Fact, Scenario, Verdict
from permlens.scan import ScanResult
from permlens.textsafe import clean

CELL = {"en": {"yes": "yes", "sandbox": "sandboxed", "no": "-", "unknown": "unknown"},
        "ja": {"yes": "確認なしで可", "sandbox": "サンドボックス内で可", "no": "不可", "unknown": "不明"}}
_UNCERTAIN = {Capability.EXEC, Capability.FS_WRITE, Capability.NET_EGRESS, Capability.FS_READ}


def _scenarios(res: ScanResult) -> list[Scenario]:
    sol = res.solution
    return sorted(sol.facts if sol else (), key=lambda s: (s.principal.kind != "session", s.label()))


def matrix_rows(res: ScanResult) -> list[tuple[str, dict[Capability, str]]]:
    rows: list[tuple[str, dict[Capability, str]]] = []
    sol = res.solution
    if sol is None:
        return rows
    for sc in _scenarios(res):
        facts = sol.of(sc)
        unverified = any(v.verdict is Verdict.UNVERIFIED for v in sol.verdicts(sc))
        cells: dict[Capability, str] = {}
        for cap in Capability:
            mine = [f for f in facts if f.capability is cap]
            if any(not f.contained for f in mine):
                cells[cap] = "yes"
            elif mine:
                cells[cap] = "sandbox"
            elif unverified and cap in _UNCERTAIN:
                cells[cap] = "unknown"
            else:
                cells[cap] = "no"
        rows.append((sc.label(), cells))
    return rows


def render_matrix(results: Iterable[ScanResult], lang: str) -> str:
    words = CELL["ja" if lang == "ja" else "en"]
    caps = list(Capability)
    out: list[str] = []
    for res in results:
        out.append(f"# {clean(res.workspace.root)}")
        out.append("| principal@mode | " + " | ".join(c.value for c in caps) + " |")
        out.append("| --- " * (len(caps) + 1) + "|")
        for label, cells in matrix_rows(res):
            out.append(f"| {clean(label)} | " + " | ".join(words[cells[c]] for c in caps) + " |")
        out.append("")
    return "\n".join(out)


def _node_id(f: Fact) -> str:
    return "f" + str(abs(hash((f.principal, f.capability, f.paths, f.hosts, f.contained))) % 10**10)


def _facts(res: ScanResult) -> list[Fact]:
    sol = res.solution
    out: list[Fact] = []
    for sc in _scenarios(res):
        if sc.principal.kind == "session" and sol is not None:
            out += sol.of(sc)
    return out


def _label(f: Fact) -> str:
    target = ""
    if f.paths is not None:
        target = "*" if f.paths.any else ",".join(f.paths.patterns)[:40]
    elif f.hosts is not None:
        target = "*" if f.hosts.any else ",".join(f.hosts.patterns)[:40]
    box = " (sandbox)" if f.contained else ""
    return clean(f"{f.principal.label()}: {f.capability.value}({target}){box}").replace('"', "'")


def edges(facts: Iterable[Fact]) -> tuple[dict[str, str], list[tuple[str, str, str]]]:
    nodes: dict[str, str] = {}
    links: list[tuple[str, str, str]] = []
    stack = list(facts)
    seen: set[str] = set()
    while stack:
        f = stack.pop()
        nid = _node_id(f)
        if nid in seen:
            continue
        seen.add(nid)
        nodes[nid] = _label(f)
        for p in f.derivation.premises:
            if isinstance(p, Fact):
                links.append((_node_id(p), nid, f.derivation.inference))
                stack.append(p)
        if not any(isinstance(p, Fact) for p in f.derivation.premises):
            src = f"b{nid}"
            w = f.derivation.witness
            what = w.steps[-1].render() if w else str(f.derivation.premises[0]) if f.derivation.premises else ""
            nodes[src] = clean(f"{f.derivation.inference}: {what}")[:80].replace('"', "'")
            links.append((src, nid, f.derivation.inference))
    return nodes, links


def render_graph(results: Iterable[ScanResult], fmt: str) -> str:
    rs = list(results)
    facts = [f for r in rs for f in _facts(r)]
    nodes, links = edges(facts)
    if fmt == "json":
        return json.dumps({"nodes": [{"id": k, "label": v} for k, v in nodes.items()],
                           "edges": [{"from": a, "to": b, "inference": i} for a, b, i in links]},
                          ensure_ascii=False, indent=2)
    if fmt == "dot":
        lines = ["digraph permlens {", "  rankdir=LR;"]
        lines += [f'  {k} [label="{v}"];' for k, v in nodes.items()]
        lines += [f'  {a} -> {b} [label="{i}"];' for a, b, i in links]
        return "\n".join([*lines, "}"])
    lines = ["flowchart LR"]
    lines += [f'  {k}["{v}"]' for k, v in nodes.items()]
    lines += [f"  {a} -->|{i}| {b}" for a, b, i in links]
    return "\n".join(lines)

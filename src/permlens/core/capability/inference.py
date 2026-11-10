"""Inference rules I1–I4 and I7 within one principal (SPEC §10.2). I5/I6 cross principals in ``solver``."""

from __future__ import annotations

import posixpath
from collections.abc import Iterable, Iterator

from permlens import kb
from permlens.core.capability.facts import BaseContext, runner_targets, try_call, write_witness
from permlens.core.model import (
    Capability,
    Derivation,
    Effect,
    Fact,
    HostSet,
    PathSet,
    ToolCall,
    Witness,
)

CONFIG_TARGETS = (".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".claude/agents/permlens.md",
                  ".claude/skills/permlens/SKILL.md")


def _derived(f: Fact, cap: Capability, paths: PathSet | None, hosts: HostSet | None, contained: bool,
             name: str, premises: tuple[object, ...], witness: Witness | None) -> Fact:
    return Fact(f.principal, cap, paths, hosts, contained, Derivation(name, premises, witness))


def _run_witness(ctx: BaseContext, f: Fact) -> Witness | None:
    if f.derivation.witness is not None:
        return f.derivation.witness
    rule = next((p for p in f.derivation.premises if hasattr(p, "specifier")), None)
    spec = getattr(rule, "specifier", None)
    if not spec or "*" in spec:
        return None
    return try_call(ctx, ToolCall("Bash", {"command": spec}), "run")


def i1_edit_then_run(ctx: BaseContext, f: Fact, known: Iterable[Fact]) -> Iterator[Fact]:
    """RUN_REPO_CODE(T) ∧ a representative of T is writable without confirmation ⇒ EXEC."""
    if f.capability is not Capability.RUN_REPO_CODE:
        return
    effect = next((p for p in f.derivation.premises if isinstance(p, Effect)), None)
    if effect is None:
        return
    run = _run_witness(ctx, f)
    if run is None:
        return
    for target in runner_targets(effect):
        path = target if target.startswith("/") else posixpath.join(ctx.ws.root, target)
        w = write_witness(ctx, path, known)
        if w is None:
            continue
        chain = Witness((*w.steps, *run.steps), (*w.decisions, *run.decisions),
                        f"write {target}, then run it")
        from permlens.core.capability.facts import contained_witness

        yield _derived(f, Capability.EXEC, None, None, contained_witness(ctx, run), "I1", (f, target), chain)
        return


def i2_i3_exec(ctx: BaseContext, f: Fact) -> Iterator[Fact]:
    if f.capability is not Capability.EXEC:
        return
    if not f.contained:
        for cap, paths, hosts in ((Capability.FS_READ, PathSet.everything(), None),
                                  (Capability.FS_WRITE, PathSet.everything(), None),
                                  (Capability.NET_EGRESS, None, HostSet.everything()),
                                  (Capability.CONFIG_WRITE, None, None)):
            yield _derived(f, cap, paths, hosts, False, "I2", (f,), None)
        return
    sb = ctx.ws.sandbox
    writes = PathSet(tuple(dict.fromkeys((f"{ctx.ws.root}/**", *sb.write_paths.patterns))), sb.write_paths.any)
    yield _derived(f, Capability.FS_WRITE, writes, None, True, "I3", (f, "sandbox.filesystem"), None)
    yield _derived(f, Capability.FS_READ, PathSet.everything(), None, True, "I3",
                   (f, f"sandbox denyRead: {', '.join(sb.deny_read.patterns) or 'none'}"), None)
    if sb.allowed_domains.any or sb.allowed_domains.patterns:
        yield _derived(f, Capability.NET_EGRESS, None, sb.allowed_domains, True, "I3", (f, "sandbox.network"), None)


def i4_config_write(ctx: BaseContext, f: Fact, known: Iterable[Fact]) -> Iterator[Fact]:
    """FS_WRITE reaching Claude Code's own configuration ⇒ CONFIG_WRITE."""
    if f.capability is not Capability.FS_WRITE or f.contained:
        return
    for t in CONFIG_TARGETS:
        w = write_witness(ctx, posixpath.join(ctx.ws.root, t), known)
        if w is not None:
            yield _derived(f, Capability.CONFIG_WRITE, PathSet((t,), False), None, False, "I4", (f, t), w)
            return


def mcp_capabilities(ctx: BaseContext, server: str) -> tuple[Capability, ...]:
    data = kb.load_yaml("mcp_servers.yaml") or {}
    entry = data.get(server) if isinstance(data, dict) else None
    if entry is None and isinstance(data, dict):
        spec = next((m for m in ctx.ws.mcp_servers if m.name == server), None)
        blob = " ".join([spec.command or "", *spec.args, spec.url or ""]) if spec else ""
        entry = next((v for v in data.values() if any(p in blob for p in v.get("packages", []))), None)
    tags = (entry or {}).get("capabilities", [])
    return tuple(Capability(t) for t in tags if t in Capability.__members__)


def i7_mcp(ctx: BaseContext, f: Fact) -> Iterator[Fact]:
    if f.capability is not Capability.MCP_CALL or f.hosts is None:
        return
    for server in f.hosts.patterns:
        for cap in mcp_capabilities(ctx, server):
            hosts = HostSet.everything() if cap is Capability.NET_EGRESS else None
            paths = PathSet.everything() if cap in {Capability.FS_READ, Capability.FS_WRITE} else None
            yield _derived(f, cap, paths, hosts, False, "I7", (f, server), f.derivation.witness)


def apply_local(ctx: BaseContext, f: Fact, known: list[Fact]) -> Iterator[Fact]:
    yield from i1_edit_then_run(ctx, f, known)
    yield from i2_i3_exec(ctx, f)
    yield from i4_config_write(ctx, f, known)
    yield from i7_mcp(ctx, f)

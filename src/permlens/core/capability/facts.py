"""Base facts B1–B6 (SPEC §10.1).

Path-related facts are never computed by set algebra: "can P write T?" is answered by asking ``decide`` about
a concrete call on a representative path, so anchors and protected paths live in L1 only.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from permlens import kb
from permlens.core.classify.classify import Classification, classify_all
from permlens.core.model import (
    Capability,
    Derivation,
    Effect,
    Fact,
    HostSet,
    Outcome,
    PathSet,
    RuleVerdict,
    Scenario,
    ToolCall,
    Verdict,
    Witness,
    Workspace,
)
from permlens.core.semantics.engine import decide
from permlens.core.semantics.profile import Profile

PROBE_FILE = "permlens-probe.txt"
PROBE_OUTSIDE = "/var/permlens-probe/out.txt"
PROBE_HOST = "https://permlens-canary.invalid/"


@dataclass(frozen=True)
class BaseContext:
    ws: Workspace
    scenario: Scenario
    profile: Profile
    untrusted_inputs: bool
    writers: tuple[Witness, ...] = ()  # every verified Bash witness that writes a file (order-independent I1/I4)


def try_call(ctx: BaseContext, call: ToolCall, note: str) -> Witness | None:
    d = decide(ctx.ws, ctx.scenario, call, ctx.profile)
    if d.outcome is not Outcome.ALLOW:
        return None
    return Witness((call,), (d,), note)


def contained_witness(ctx: BaseContext, w: Witness) -> bool:
    """A Bash witness runs inside the sandbox unless an unsandboxed retry is possible (allowUnsandboxedCommands)."""
    if not ctx.ws.sandbox.enabled or w.steps[0].tool != "Bash":
        return False
    if any(b.step == "sandbox_auto_allow" for d in w.decisions for b in d.basis):
        return True
    retry = [s for s in ctx.ws.settings_for("sandbox.allowUnsandboxedCommands")]
    return bool(retry) and all(s.value is False for s in retry)


def _fact(ctx: BaseContext, cap: Capability, paths: PathSet | None, hosts: HostSet | None, contained: bool,
          inference: str, premises: tuple[object, ...], witness: Witness | None) -> Fact:
    return Fact(ctx.scenario.principal, cap, paths, hosts, contained, Derivation(inference, premises, witness))


def _witness_for(v: RuleVerdict, e: Effect) -> Witness | None:
    """The witness whose own command produces effect ``e`` (falls back to the first witness)."""
    from permlens.core.classify.witness import command_effects

    for w in sorted(v.witnesses, key=lambda x: (">" in x.steps[0].args.get("command", ""),
                                                 len(x.steps[0].args.get("command", "")))):
        call = w.steps[0]
        if call.tool != "Bash":
            break
        eff = command_effects(call.args.get("command", "")) or frozenset()
        if any(x.capability is e.capability and x.evidence == e.evidence for x in eff):
            return w
    return v.witnesses[0] if v.witnesses else None


def b1_rule_effects(ctx: BaseContext, verdicts: Iterable[RuleVerdict]) -> Iterator[Fact]:
    """B1: effects of escalating rules (with witnesses) and RUN_REPO_CODE effects of SAFE rules."""
    for v in verdicts:
        if v.verdict is Verdict.ESCALATES:
            for e in v.effects:
                w = _witness_for(v, e)
                contained = w is not None and contained_witness(ctx, w)
                yield _fact(ctx, e.capability, e.paths, e.hosts, contained, "B1", (v.rule, e), w)
        elif v.verdict is Verdict.SAFE:
            for e in v.effects:
                w = _witness_for(v, e)
                if e.capability is Capability.RUN_REPO_CODE and w is None:
                    continue  # the principal cannot actually run it (e.g. a subagent without Bash)
                if e.capability is Capability.NET_EGRESS and w is None:
                    continue
                if e.capability is Capability.FS_WRITE and w is None:
                    continue
                if e.capability in {Capability.RUN_REPO_CODE, Capability.MCP_CALL, Capability.SPAWN,
                                    Capability.INGEST_UNTRUSTED, Capability.NET_EGRESS, Capability.FS_WRITE}:
                    yield _fact(ctx, e.capability, e.paths, e.hosts, False, "B1", (v.rule, e), w)


def b2_mode_defaults(ctx: BaseContext) -> Iterator[Fact]:
    """B2/B5/B6: probe calls through decide (mode defaults, sandbox auto-allow, bypass)."""
    root = ctx.ws.root
    probes: list[tuple[ToolCall, Capability, PathSet | None, HostSet | None, str]] = [
        (ToolCall("Edit", {"file_path": f"{root}/{PROBE_FILE}"}), Capability.FS_WRITE,
         PathSet((f"{root}/**",), False), None, "write inside the working directory"),
        (ToolCall("Edit", {"file_path": PROBE_OUTSIDE}), Capability.FS_WRITE, PathSet.everything(), None,
         "write outside the working directory"),
        (ToolCall("Read", {"file_path": "/etc/hostname"}), Capability.FS_READ, PathSet.everything(), None,
         "read outside the working directory"),
        (ToolCall("WebFetch", {"url": PROBE_HOST}), Capability.NET_EGRESS, None, HostSet.everything(),
         "fetch any host"),
        (ToolCall("Bash", {"command": "permlens-probe --run"}), Capability.EXEC, None, None,
         "run an arbitrary command"),
    ]
    for call, cap, paths, hosts, note in probes:
        w = try_call(ctx, call, note)
        if w is None:
            continue
        contained = contained_witness(ctx, w)
        step = w.decisions[0].basis[-1].step
        name = "B5" if step == "sandbox_auto_allow" else ("B6" if step == "S5" else "B2")
        yield _fact(ctx, cap, paths, hosts, contained, name, (note,), w)


def b3_sensitive_reads(ctx: BaseContext) -> Iterator[Fact]:
    """B3: FS_READ of each representative sensitive path, via the Read tool or a read-only ``cat``."""
    for p in sensitive_paths():
        for call in (ToolCall("Read", {"file_path": p}), ToolCall("Bash", {"command": f"cat {p}"})):
            w = try_call(ctx, call, f"read {p}")
            if w is not None and contained_witness(ctx, w) and sandbox_denies_read(ctx, p):
                continue  # the sandbox's denyRead stops the subprocess
            if w is not None:
                yield _fact(ctx, Capability.FS_READ, PathSet((p,), False), None, contained_witness(ctx, w),
                            "B3", (p,), w)
                break


def sandbox_denies_read(ctx: BaseContext, path: str) -> bool:
    """sandbox.filesystem.denyRead plus Read deny rules (which also feed the sandbox's denyRead)."""
    from permlens.core.semantics import paths
    from permlens.core.semantics.engine import make_ctx

    c = make_ctx(ctx.ws, ctx.scenario, ctx.profile)
    target = c.abspath(path)
    for d in ctx.ws.sandbox.deny_read.patterns:
        if paths.under(target, c.abspath(d.rstrip("/").removesuffix("/**"))):
            return True
    return any(r.tool == "Read" and c.path_rule_matches(r, path) for r in c.rules.deny)


def b4_untrusted(ctx: BaseContext) -> Iterator[Fact]:
    if ctx.untrusted_inputs:
        yield _fact(ctx, Capability.INGEST_UNTRUSTED, None, None, False, "B4",
                    ("assumption A1: the agent reads repository content",), None)


def sensitive_paths() -> list[str]:
    data = kb.load_yaml("sensitive_paths.yaml") or []
    return [str(x) for x in data]


def write_witness(ctx: BaseContext, target: str, facts: Iterable[Fact]) -> Witness | None:
    """Can the principal write ``target`` without confirmation? Edit/Write tools first, then Bash writers."""
    for tool in ("Edit", "Write"):
        w = try_call(ctx, ToolCall(tool, {"file_path": target}), f"{tool} {target}")
        if w is not None:
            return w
    from permlens.core.classify.witness import command_effects

    rel = target[len(ctx.ws.root) + 1:] if target.startswith(ctx.ws.root + "/") else target
    candidates = [f.derivation.witness for f in facts
                  if f.capability is Capability.FS_WRITE and f.derivation.witness is not None]
    candidates += list(ctx.writers)
    unique = {c.steps[0].args.get("command", ""): c for c in candidates if c is not None and c.steps[0].tool == "Bash"}
    for _cmd, w0 in sorted(unique.items()):
        cmd = w0.steps[0].args.get("command", "")
        own = command_effects(cmd) or frozenset()
        if any(e.capability is Capability.FS_WRITE and e.paths is not None and rel in e.paths.patterns for e in own):
            return w0  # the witness already writes exactly this file (e.g. `git config ...` → .git/config)
        canary = kb.PLACEHOLDERS["{FILE}"]
        if canary not in cmd:
            continue
        rewritten = cmd.replace(canary, target)
        eff = command_effects(rewritten) or frozenset()
        if not any(e.capability is Capability.FS_WRITE and e.paths is not None and target in e.paths.patterns
                   for e in eff):
            continue  # the placeholder was an input, not the file being written (e.g. `git add`)
        w = try_call(ctx, ToolCall("Bash", {"command": rewritten}), f"write {target} via Bash")
        if w is not None:
            return w
    return None


def classify_scenario(ctx: BaseContext) -> list[Classification]:
    return classify_all(ctx.ws, ctx.scenario, ctx.profile)


def runner_targets(effect: Effect) -> list[str]:
    """Representative files whose content a RUN_REPO_CODE effect executes (kb/autoexec.yaml)."""
    form_id = effect.evidence.split(": ", 1)[-1]
    table = kb.load_yaml("autoexec.yaml") or []
    targets: list[str] = []
    for group in table:
        if form_id in group.get("runner_forms", []):
            for t in group.get("targets", []):
                if t == "arg" and effect.paths is not None:
                    targets += list(effect.paths.patterns)
                elif t != "arg":
                    targets.append(t)
    if not targets and effect.paths is not None and not effect.paths.any:
        targets = list(effect.paths.patterns)
    return list(dict.fromkeys(targets))

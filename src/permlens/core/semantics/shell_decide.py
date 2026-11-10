"""Bash decisions (SPEC §8.3 applied per simple command, §8.4; DECISIONS D-007, D-010, D-013).

A command is split into simple commands. Each one is judged on its own; the overall outcome is the
worst one (DENY > ASK > UNKNOWN > CLASSIFIER > ALLOW). Output redirects are judged as writes to their
target, exactly like an Edit of that path (D-010).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from permlens.core.model import Decision, Mode, Outcome, Rule, ToolCall
from permlens.core.semantics import bash_match, paths
from permlens.core.semantics.engine import (
    Ctx,
    is_protected,
    protected_outcome,
    s0_tool_available,
    s9_hooks,
    s10_unpromptable,
    worst,
)
from permlens.core.shell.parse import SimpleCommand, parse

MAX_COMMAND_CHARS = 10_000
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Options that consume the following word, per wrapper.
_WRAPPER_VALUE_OPTS: dict[str, frozenset[str]] = {
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}),
    "watch": frozenset({"-n", "--interval", "-d"}),
    "flock": frozenset({"-w", "--timeout", "-E", "--conflict-exit-code"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S"}),
    "setsid": frozenset(),
    "stdbuf": frozenset(),
}
_WRAPPER_POSITIONAL = {"timeout": 1, "flock": 1}  # DURATION / lock FILE before the command


@dataclass
class SegResult:
    outcome: Outcome
    sandbox_ok: bool  # the ASK may be lifted by sandbox auto-allow (S8)
    hook_ok: bool  # the ASK may be lifted by a PreToolUse hook (S9)


@dataclass
class _Words:
    """Whitespace-split view of a raw command that keeps the original spacing of the remainder."""

    text: str
    words: list[tuple[int, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.words = [(m.start(), m.group()) for m in re.finditer(r"\S+", self.text)]

    def rest(self, index: int) -> str:
        return self.text[self.words[index][0]:] if index < len(self.words) else ""


# ------------------------------------------------------------------ string-level normalisation
def strip_env(text: str, safe: frozenset[str] | None) -> tuple[str, bool]:
    """Drop leading ``NAME=value`` words. ``safe=None`` strips any; otherwise stop at the first unsafe one.

    Returns (remaining text, whether an unsafe assignment blocked stripping).
    """
    w = _Words(text)
    i = 0
    while i < len(w.words) and _ASSIGN.match(w.words[i][1]):
        name = w.words[i][1].split("=", 1)[0]
        if safe is not None and name not in safe:
            return w.rest(i), True
        i += 1
    return w.rest(i), False


def strip_wrapper_once(text: str, wrappers: tuple[str, ...], keep: tuple[str, ...] = ()) -> str | None:
    """Remove one leading wrapper (and its options) from ``text``; None if there is none."""
    if any(text == k or text.startswith(k + " ") for k in keep):
        return None
    w = _Words(text)
    if not w.words:
        return None
    head = w.words[0][1].rsplit("/", 1)[-1]
    if head not in wrappers:
        return None
    if head == "xargs":
        # xargs appends input words, so the stripped command always has arguments: an exact rule for
        # `mytool` does not match `xargs mytool` (oracle 2026-11-11)
        return w.rest(1) + " \x00" if len(w.words) > 1 and not w.words[1][1].startswith("-") else None
    i = 1
    value_opts = _WRAPPER_VALUE_OPTS.get(head, frozenset())
    while i < len(w.words) and w.words[i][1].startswith("-") and w.words[i][1] != "--":
        opt = w.words[i][1]
        i += 2 if (opt in value_opts and "=" not in opt) else 1
    if i < len(w.words) and w.words[i][1] == "--":
        i += 1
    if head == "env":
        while i < len(w.words) and _ASSIGN.match(w.words[i][1]):
            i += 1
    i += _WRAPPER_POSITIONAL.get(head, 0)
    rest = w.rest(i)
    return rest or None


def allow_forms(ctx: Ctx, raw: str) -> list[str] | None:
    """Strings an allow rule is matched against: process wrappers and known-safe env vars stripped (D-007).

    None means no allow rule can match (an unsafe env assignment precedes the command).
    """
    safe = frozenset(ctx.profile.str_list("safe_env_vars"))
    wrappers = ctx.profile.str_list("process_wrappers")
    if ctx.profile.get("bare_xargs_stripped"):
        wrappers = (*wrappers, "xargs")
    keep = ctx.profile.str_list("wrapper_not_stripped_forms")
    forms: list[str] = []
    cur = raw
    for _ in range(8):
        cur, blocked = strip_env(cur, safe)
        if blocked:
            return forms or None
        forms.append(cur)
        nxt = strip_wrapper_once(cur, wrappers, keep)
        if nxt is None:
            break
        cur = nxt
    return forms


def denyask_forms(ctx: Ctx, raw: str, seg: SimpleCommand | None = None) -> list[str]:
    """Deny/ask see past any env assignment and through exec wrappers (D-007), and match the program by its
    base name with quotes and backslashes removed (O-04, oracle)."""
    wrappers = (*ctx.profile.str_list("process_wrappers"), *ctx.profile.str_list("deny_sees_through_exec_wrappers"))
    forms = [raw]
    if seg is not None and seg.argv and ctx.profile.get("deny_matches_program_basename"):
        normal = " ".join([seg.program, *seg.argv[1:]])
        if normal != raw:
            forms.append(normal)
            raw_forms = denyask_forms(ctx, normal)
            forms.extend(f for f in raw_forms if f not in forms)
    cur = raw
    for _ in range(8):
        cur, _blocked = strip_env(cur, None)
        if cur not in forms:
            forms.append(cur)
        nxt = strip_wrapper_once(cur, wrappers)
        if nxt is None:
            break
        cur = nxt
        forms.append(cur)
    return forms


def _program(text: str) -> str:
    w = _Words(text)
    return w.words[0][1].rsplit("/", 1)[-1] if w.words else ""


# ------------------------------------------------------------------ rule helpers
def _match_any(rules: tuple[Rule, ...], forms: list[str]) -> Rule | None:
    for r in rules:
        if r.tool != "Bash":
            continue
        if r.specifier is None or r.specifier.strip() == "*":
            return r
        if any(bash_match.matches(r.specifier, f) for f in forms):
            return r
    return None


def _is_bare(rule: Rule) -> bool:
    return rule.specifier is None or rule.specifier.strip() in {"", "*"}


def _path_rule_hit(ctx: Ctx, rules: tuple[Rule, ...], tools: set[str], path: str) -> Rule | None:
    for r in rules:
        if r.tool in tools and ctx.path_rule_matches(r, path):
            return r
    return None


def _args(seg: SimpleCommand) -> list[tuple[str, bool]]:
    return [(a, d) for a, d in zip(seg.argv[1:], seg.dynamic[1:], strict=False) if not a.startswith("-")]


# ------------------------------------------------------------------ per-segment steps
def _inner_segments(seg: SimpleCommand) -> list[SimpleCommand]:
    out: list[SimpleCommand] = []
    for text in seg.inner:
        out.extend(parse(text).segments)
    return out


def seg_deny(ctx: Ctx, seg: SimpleCommand, depth: int = 0) -> Rule | None:
    hit = _match_any(ctx.rules.deny, denyask_forms(ctx, seg.raw, seg))
    if hit:
        ctx.add("S1", f"deny rule {hit.raw} matches `{seg.raw}`", hit)
        return hit
    hit = _file_arg_deny(ctx, seg)
    if hit:
        return hit
    if depth < 3:
        for inner in _inner_segments(seg):
            hit = seg_deny(ctx, inner, depth + 1)
            if hit:
                return hit
    return None


def _file_arg_deny(ctx: Ctx, seg: SimpleCommand) -> Rule | None:
    """Read deny applies to arguments of recognised file commands and to input redirects (§8.4-7)."""
    prog = seg.program
    targets: list[str] = []
    if prog in ctx.profile.str_list("file_read_commands"):
        targets += [a for a, dyn in _args(seg) if not dyn]
    targets += [r.target for r in seg.redirects if r.op in {"<", "0<"} and r.target]
    for t in targets:
        hit = _path_rule_hit(ctx, ctx.rules.deny, {"Read"}, t)
        if hit:
            ctx.add("S1", f"deny rule {hit.raw} covers the file `{t}` read by {prog or 'redirect'}", hit)
            return hit
    for t in _write_targets(ctx, seg):
        hit = _path_rule_hit(ctx, ctx.rules.deny, {"Edit", "Write"}, t)
        if hit is None and ctx.profile.get("read_deny_blocks_write"):
            hit = _path_rule_hit(ctx, ctx.rules.deny, {"Read"}, t)
        if hit:
            ctx.add("S1", f"deny rule {hit.raw} covers the write target `{t}`", hit)
            return hit
    return None


def seg_ask(ctx: Ctx, seg: SimpleCommand, depth: int = 0) -> Rule | None:
    hit = _match_any(ctx.rules.ask, denyask_forms(ctx, seg.raw, seg))
    if hit:
        ctx.add("S2", f"ask rule {hit.raw} matches `{seg.raw}`", hit)
        return hit
    if depth < 3:
        for inner in _inner_segments(seg):
            hit = seg_ask(ctx, inner, depth + 1)
            if hit:
                return hit
    return None


def _critical_targets(ctx: Ctx, seg: SimpleCommand) -> list[str]:
    if seg.program not in {"rm", "rmdir"}:
        return []
    home = ctx.ws.home
    crit: list[str] = []
    for a, dyn in _args(seg):
        if dyn:
            if a.startswith("$") or a.startswith('"$') or a.endswith("/*"):
                crit.append(a)
            continue
        p = ctx.abspath(a.rstrip("/") or "/")
        # root, a direct child of root, home, and every working directory or one of its parents
        if p == "/" or p.count("/") == 1 or (home and p == home) or any(paths.under(d, p) for d in ctx.workdirs):
            crit.append(a)
    return crit


def seg_critical(ctx: Ctx, seg: SimpleCommand) -> bool:
    crit = _critical_targets(ctx, seg)
    if crit:
        ctx.add("S3", f"{seg.program} of a critical path ({', '.join(crit)}) always asks", key="critical_paths")
        return True
    return False


def _write_targets(ctx: Ctx, seg: SimpleCommand) -> list[str]:
    """Paths this simple command writes: output redirects, tee arguments, accept-edits file commands."""
    targets = list(seg.file_writes())
    prog = seg.program
    if prog == "tee":
        targets += [a for a, _ in _args(seg)]
    elif prog in {"mkdir", "touch", "rm", "rmdir", "mv", "cp", "ln", "install", "truncate"}:
        args = [a for a, _ in _args(seg)]
        targets += args if prog not in {"cp", "ln", "install"} else args[-1:]
    elif prog == "sed" and any(a.startswith("-i") or a == "--in-place" for a in seg.argv[1:]):
        targets += [a for a, _ in _args(seg)][1:]
    return targets


def seg_protected(ctx: Ctx, seg: SimpleCommand) -> Outcome | None:
    for t in _write_targets(ctx, seg):
        if t and not t.startswith("$") and is_protected(ctx, t):
            out = protected_outcome(ctx)
            ctx.add("S4", f"`{seg.program}` writes protected path {t} → {out.value}", key="protected_dirs")
            return out
    return None


def _opaque_blocks_allow(ctx: Ctx, seg: SimpleCommand) -> str | None:
    blocking = set(ctx.profile.str_list("opaque_shell_constructs"))
    for kind in seg.opaque:
        if kind in blocking or kind.startswith("compound:") or kind == "parse_error":
            return kind
    return None


def _never_prefix(ctx: Ctx, text: str, seg: SimpleCommand) -> bool:
    spec = ctx.profile.get("never_prefix_approved") or {}
    prog = _program(text)
    if prog in spec.get("commands", []):
        return True
    if prog == "find" and any(a in spec.get("find_flags", []) for a in seg.argv):
        return True
    flags = (spec.get("flags") or {}).get(prog, [])
    if any(a == f or a.startswith(f + "=") for a in seg.argv[1:] for f in flags):
        return True
    patterns = (spec.get("arg_patterns") or {}).get(prog, [])
    return any(re.search(p, a) for a in seg.argv[1:] for p in patterns)


def _never_approved(ctx: Ctx, text: str, seg: SimpleCommand) -> bool:
    flags = (ctx.profile.get("never_approved_by_allow") or {}).get(_program(text), [])
    return any(a == f or a.startswith(f + "=") for a in seg.argv[1:] for f in flags)


def is_readonly(ctx: Ctx, seg: SimpleCommand, forms: list[str]) -> bool:
    text = forms[-1] if forms else seg.raw
    w = _Words(text)
    if not w.words:
        return False
    prog = w.words[0][1].rsplit("/", 1)[-1]
    argv = [x for _, x in w.words[1:]]
    if prog == "git":
        return _readonly_git(ctx, argv)
    if prog not in ctx.profile.str_list("readonly_commands"):
        return False
    unsafe = (ctx.profile.get("readonly_unsafe_flags") or {}).get(prog, [])
    if any(a == u or a.startswith(u + "=") for a in argv for u in unsafe):
        return False
    if prog in {"find", "sort", "sed"} and any(d for d in seg.dynamic[1:]):
        return False
    if prog == "cd":
        return all(ctx.in_workdir(a) for a in argv if not a.startswith("-")) if argv else True
    if ctx.profile.get("readonly_bash_outside_workdir") != "ALLOW":
        for a in argv:
            if a.startswith(("/", "~", "..")) and not ctx.in_workdir(a):
                return False
    return True


def _readonly_git(ctx: Ctx, argv: list[str]) -> bool:
    unsafe = set(ctx.profile.str_list("readonly_git_unsafe_flags"))
    if any(a.split("=", 1)[0] in unsafe for a in argv):
        return False
    sub = next((a for a in argv if not a.startswith("-")), None)
    if sub not in ctx.profile.str_list("readonly_git_forms"):
        return False
    if sub == "branch":
        return all(a.startswith("-") and a in {"-a", "-r", "-v", "-vv", "--list", "--show-current"}
                   for a in argv[argv.index(sub) + 1:])
    return True


def _write_allowed(ctx: Ctx, target: str) -> Outcome:
    """Outcome of writing ``target`` from a command whose own text is approved (D-010)."""
    if target.startswith("~") or any(c in target for c in "*?["):
        ctx.add("S7", f"write target `{target}` starts with ~ or contains a glob → ASK")
        return Outcome.ASK
    hit = _path_rule_hit(ctx, ctx.rules.allow, {"Edit", "Write"}, target)
    if hit:
        ctx.add("S6", f"allow rule {hit.raw} covers the write target `{target}`", hit)
        return Outcome.ALLOW
    if ctx.in_workdir(target):
        table = {Mode.ACCEPT_EDITS: Outcome.ALLOW, Mode.AUTO: Outcome.ALLOW}
        out = table.get(ctx.mode, Outcome.ASK)
    else:
        out = Outcome.CLASSIFIER if ctx.mode is Mode.AUTO else Outcome.ASK
    ctx.add("S7", f"write to `{target}` in {ctx.mode.value} → {out.value}")
    return out


def seg_allow(ctx: Ctx, seg: SimpleCommand) -> Outcome | None:
    """S6: the command text is approved by an allow rule or is a built-in read-only command."""
    opaque = _opaque_blocks_allow(ctx, seg)
    if opaque:
        ctx.add("S6", f"`{seg.raw[:60]}` contains {opaque}; allow rules do not match it", key="opaque_shell_constructs")
        return None
    forms = allow_forms(ctx, seg.raw)
    if forms is None:
        ctx.add("S6", "an environment assignment that is not known-safe precedes the command; allow rules do not "
                "match", key="safe_env_vars")
        return None
    approved: str | None = None
    if _never_approved(ctx, forms[-1], seg):
        ctx.add("S6", f"`{_program(forms[-1])}` with this option always asks", key="never_approved_by_allow")
        return None
    never = _never_prefix(ctx, forms[-1], seg)
    for r in ctx.rules.allow:
        if r.tool != "Bash":
            continue
        if never and (r.specifier is None or bash_match.has_wildcard(r.specifier)):
            continue
        if r.specifier is None or r.specifier.strip() == "*" or any(bash_match.matches(r.specifier, f)
                                                                       for f in forms):
            ctx.add("S6", f"allow rule {r.raw} matches `{seg.raw}`", r)
            approved = r.raw
            break
    if approved is None and is_readonly(ctx, seg, forms):
        ctx.add("S6", f"`{forms[-1][:60]}` is a built-in read-only command", key="readonly_commands")
        approved = "readonly"
    if approved is None:
        if never:
            ctx.add("S6", f"`{_program(forms[-1])}` is never approved by a wildcard rule", key="never_prefix_approved")
        return None
    outs = [_write_allowed(ctx, t) for t in seg.file_writes()]
    return worst([Outcome.ALLOW, *outs])


def _accept_edits_cmd(ctx: Ctx, seg: SimpleCommand, forms: list[str] | None) -> bool:
    if forms is None:
        return False
    text = forms[-1]
    prog = _program(text)
    if prog not in ctx.profile.str_list("accept_edits_commands"):
        return False
    if prog == "touch" and (text != seg.raw or any(a.startswith("-") for a in seg.argv[1:])):
        return False
    args = _args(seg)
    return all(not dyn and ctx.in_workdir(a) and not is_protected(ctx, a) for a, dyn in args)


def seg_default(ctx: Ctx, seg: SimpleCommand) -> Outcome:
    mode = ctx.mode
    forms = allow_forms(ctx, seg.raw) if not _opaque_blocks_allow(ctx, seg) else None
    if _accept_edits_cmd(ctx, seg, forms):
        table = {Mode.ACCEPT_EDITS: Outcome.ALLOW, Mode.AUTO: Outcome.CLASSIFIER}
        out = table.get(mode, Outcome.ASK)
        ctx.add("S7", f"file command `{seg.program}` inside the working directory in {mode.value} → {out.value}",
                key="accept_edits_commands")
        return out
    if mode is Mode.AUTO or (mode is Mode.PLAN and _plan_classifier(ctx)):
        ctx.add("S7", f"`{seg.raw[:60]}` goes to the auto-mode classifier in {mode.value}", key="plan_uses_classifier")
        return Outcome.CLASSIFIER
    ctx.add("S7", f"`{seg.raw[:60]}` requires approval in {mode.value}")
    return Outcome.ASK


def _plan_classifier(ctx: Ctx) -> bool:
    if not ctx.profile.get("plan_uses_classifier"):
        return False
    for key in ("useAutoModeDuringPlan",):
        if any(s.value is False for s in ctx.ws.settings_for(key)):
            return False
    return not any(s.value == "disable" for k in ("disableAutoMode", "permissions.disableAutoMode")
                   for s in ctx.ws.settings_for(k))


def judge_segment(ctx: Ctx, seg: SimpleCommand) -> SegResult:
    if seg_deny(ctx, seg):
        return SegResult(Outcome.DENY, False, False)
    ask = seg_ask(ctx, seg)
    if ask is not None:
        bare = _is_bare(ask) and bool(ctx.profile.get("sandbox_ask_skip_bare"))
        return SegResult(Outcome.ASK, bare, False)
    if seg_critical(ctx, seg):
        return SegResult(Outcome.ASK, False, False)
    prot = seg_protected(ctx, seg)
    if prot is not None:
        return SegResult(prot, False, False)
    if ctx.mode is Mode.BYPASS:
        ctx.add("S5", "bypassPermissions approves everything not denied/asked")
        return SegResult(Outcome.ALLOW, False, False)
    allowed = seg_allow(ctx, seg)
    if allowed is not None:
        return SegResult(allowed, allowed is Outcome.ASK, allowed is Outcome.ASK)
    out = seg_default(ctx, seg)
    return SegResult(out, True, True)


# ------------------------------------------------------------------ S8 for Bash
def _sandbox(ctx: Ctx, command: str, segs: list[SimpleCommand]) -> bool:
    sb = ctx.ws.sandbox
    if not (sb.enabled and sb.auto_allow_bash) or ctx.mode is Mode.PLAN:
        return False
    for seg in segs:
        if seg.env_prefix or seg.program in {"eval"}:
            return False
        for pattern in sb.excluded_commands:
            if bash_match.matches(pattern, seg.raw) or seg.program == pattern:
                return False
    return True


def decide_shell(ctx: Ctx, call: ToolCall) -> Decision:
    out0 = s0_tool_available(ctx, call)
    if out0 is not None:
        out = s10_unpromptable(ctx, out0) or out0
        return Decision(out, tuple(ctx.basis))
    if call.tool == "PowerShell":
        ctx.add("S7", "PowerShell commands are not analysed in v1.0; treated as requiring approval")
        res = SegResult(Outcome.ASK, True, True)
        return _finish(ctx, call, [res], [])
    command = call.args.get("command", "")
    if len(command) > MAX_COMMAND_CHARS:
        ctx.add("S7", "commands over 10,000 characters always prompt")
        return _finish(ctx, call, [SegResult(Outcome.ASK, False, False)], [])
    parsed = parse(command)
    if not parsed.segments:
        ctx.add("S7", "empty command")
        return _finish(ctx, call, [SegResult(Outcome.ASK, False, False)], [])
    results = [judge_segment(ctx, seg) for seg in parsed.segments]
    return _finish(ctx, call, results, list(parsed.segments))


def _finish(ctx: Ctx, call: ToolCall, results: list[SegResult], segs: list[SimpleCommand]) -> Decision:
    out = worst([r.outcome for r in results])
    if len(results) > 1:
        ctx.add("combine", f"{len(results)} simple commands; overall outcome is the strictest: {out.value}")
    asks = [r for r in results if r.outcome is Outcome.ASK]
    if out is Outcome.ASK and all(r.sandbox_ok for r in asks) and _sandbox(ctx, call.args.get("command", ""), segs):
        ctx.add("sandbox_auto_allow", "sandboxed Bash command auto-approved (autoAllowBashIfSandboxed)",
                key="sandbox_ask_skip_bare")
        out = Outcome.ALLOW
    if out is Outcome.ASK and all(r.hook_ok for r in asks):
        out = s9_hooks(ctx, call, out) or out
    out = s10_unpromptable(ctx, out) or out
    return Decision(out, tuple(ctx.basis))

"""Checks over capability facts and configuration surfaces (SPEC §11.3, M5 rules).

PL-P004, P005, P006, PL-X001, X002, PL-B001, B002, PL-A001..A007, PL-S003, S004, PL-R001..R004, PL-H001.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from permlens import kb
from permlens.core.capability.solver import Solution
from permlens.core.model import (
    Capability,
    Fact,
    Mode,
    RuleEffect,
    Scenario,
    Scope,
    Severity,
    Subagent,
    Workspace,
)
from permlens.rules.base import Draft, adjust, base_severity
from permlens.rules.i18n import L, join

_PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|;&]*\|\s*(ba|z|da)?sh\b|\b(curl|wget)\b.*\b(sh|bash)\s+-c|base64\s+-d")
_READONLY_WORDS = re.compile(r"\b(read[- ]?only|review(er|s|ing)?|audit(or|s)?|inspect|analy[sz]e|explore|research|"
                             r"search|look up|lint)\b", re.I)
_MUTATING_TOOLS = ("Edit", "Write", "NotebookEdit", "MultiEdit", "Bash", "PowerShell")
KNOWN_AGENT_FIELDS = frozenset({"name", "description", "tools", "disallowedTools", "model", "permissionMode",
                                "maxTurns", "autoCompactWindow", "skills", "mcpServers", "hooks", "memory",
                                "background", "omitClaudeMd", "effort", "isolation", "color", "initialPrompt",
                                "experimental"})
_UNPINNED = re.compile(r"^(@[^/\s]+/)?[^@\s]+$")


def _facts(sol: Solution, sc: Scenario, cap: Capability) -> list[Fact]:
    return [f for f in sol.of(sc) if f.capability is cap]


def _best(facts: list[Fact]) -> Fact | None:
    return min(facts, key=lambda f: (f.contained, f.derivation.depth())) if facts else None


def _repo_shipped(f: Fact) -> bool:
    w = f.derivation.witness
    if w is None:
        return False
    return any(b.rule is not None and b.rule.source.repo_shipped for d in w.decisions for b in d.basis)


def _sources_of(f: Fact) -> tuple[object, ...]:
    out: list[object] = []
    stack = [f]
    while stack:
        cur = stack.pop()
        w = cur.derivation.witness
        if w is not None:
            out += [b.rule.source for d in w.decisions for b in d.basis if b.rule is not None]
        stack += [p for p in cur.derivation.premises if isinstance(p, Fact)]
        out += [p.source for p in cur.derivation.premises if hasattr(p, "source") and hasattr(p, "raw")]
    return tuple(dict.fromkeys(out))


def _draft(rid: str, sc: Scenario, f: Fact | None, key: str, **values: object) -> Draft:
    sources = _sources_of(f) if f is not None else ()
    d = Draft(rid, sc, sources, key, dict(values))  # type: ignore[arg-type]
    if f is not None:
        d.derivation = f.derivation
        d.witness = f.derivation.witness
        d.capability = f.capability
    return d


# ------------------------------------------------------------------ P004 / P005 / P006
def check_chains(ws: Workspace, sc: Scenario, sol: Solution) -> Iterator[Draft]:
    exec_facts = _facts(sol, sc, Capability.EXEC)
    chain = next((f for f in exec_facts if f.derivation.inference == "I1"), None)
    if chain is None:  # a chain inside a subagent or skill the session can start (I5/I6)
        for f in exec_facts:
            inner = next((p for p in f.derivation.premises if isinstance(p, Fact)), None)
            if f.derivation.inference in {"I5", "I6"} and inner is not None and inner.derivation.inference == "I1":
                chain = inner
                break
    if chain is not None and chain.derivation.witness is not None:
        steps = chain.derivation.witness.steps
        target = steps[0].args.get("file_path") or steps[0].args.get("command", "")
        if target.startswith(ws.root + "/"):
            target = target[len(ws.root) + 1:]
        runner = steps[-1].render()
        d = _draft("PL-P005", sc, chain, f"I1|{runner}", target=target, runner=runner,
                   fix=L(f"Add Edit deny rules for {target} (and the other files {runner} executes), or allow the "
                         "runner only in modes where edits need approval.",
                         f"{target}({runner} が実行するほかのファイルも含む)に Edit の deny ルールを加える。または、"
                         "編集に承認が要るモードでだけ実行側を許可する。"))
        d.severity = adjust(base_severity(Capability.EXEC, contained=chain.contained), _repo_shipped(chain), False)
        yield d
    uncontained = _best([f for f in exec_facts if not f.contained])
    if uncontained is not None:
        for r in ws.rules:
            if r.effect is RuleEffect.DENY and r.tool in {"Read", "Edit"} and r.specifier:
                yield _draft("PL-P004", sc, uncontained, f"{r.raw}", rule=r.raw, path=r.specifier)


def check_bypass_mode(ws: Workspace, sc: Scenario, start: Mode) -> Iterator[Draft]:
    if sc.principal.kind == "session" and start is Mode.BYPASS:
        src = next((s.source for s in ws.settings_for("permissions.defaultMode") if s.value == "bypassPermissions"),
                   None)
        d = Draft("PL-P006", sc, (src,) if src else (), "defaultMode",
                  {"setting": f"{src.path} permissions.defaultMode" if src else "--mode bypassPermissions"})
        d.severity = adjust(Severity.HIGH, bool(src and src.repo_shipped), False)
        yield d


# ------------------------------------------------------------------ X001 / X002
def _external(f: Fact) -> bool:
    if not (f.hosts is None or f.hosts.any or any(h not in {"localhost", "127.0.0.1"} for h in f.hosts.patterns)):
        return False
    # a fetch to a fixed domain the attacker does not control does not reach the attacker (DECISIONS D-043)
    w = f.derivation.witness
    if w is not None and w.steps[0].tool == "WebFetch" and f.hosts is not None and not f.hosts.any:
        return False
    # an exact Bash rule fixes every argument, so the command cannot carry data the agent chose
    rule = next((p for p in f.derivation.premises if hasattr(p, "specifier") and hasattr(p, "tool")), None)
    if f.derivation.inference == "B1" and rule is not None and getattr(rule, "tool", "") == "Bash":
        spec = getattr(rule, "specifier", None) or ""
        if spec and "*" not in spec:
            return False
    return True


def _sandbox_readable(ws: Workspace, sc: Scenario) -> list[str]:
    """Sensitive paths a sandboxed command can still read: not under sandbox denyRead nor a Read deny rule
    (Read deny rules also feed the sandbox's denyRead)."""
    from permlens.core.capability.facts import sensitive_paths
    from permlens.core.semantics import paths
    from permlens.core.semantics.engine import make_ctx

    ctx = make_ctx(ws, sc)
    deny_dirs = [ctx.abspath(p.rstrip("/").removesuffix("/**")) for p in ws.sandbox.deny_read.patterns]
    out: list[str] = []
    for p in sensitive_paths():
        a = ctx.abspath(p)
        if any(paths.under(a, d) for d in deny_dirs):
            continue
        if any(r.tool == "Read" and ctx.path_rule_matches(r, p) for r in ctx.rules.deny):
            continue
        out.append(p)
    return out


def check_exfil(ws: Workspace, sc: Scenario, sol: Solution) -> Iterator[Draft]:
    ingest = _facts(sol, sc, Capability.INGEST_UNTRUSTED)
    if not ingest:
        return
    readable_in_sandbox = _sandbox_readable(ws, sc)
    sensitive = [f for f in _facts(sol, sc, Capability.FS_READ)
                 if f.paths is not None and (f.derivation.inference == "B3" or (
                     f.paths.any and (not f.contained or readable_in_sandbox)))]
    egress = [f for f in _facts(sol, sc, Capability.NET_EGRESS) if _external(f)]
    if not sensitive or not egress:
        return
    read = _best([f for f in sensitive if not f.paths or not f.paths.any]) or _best(sensitive)
    send = _best([f for f in egress if f.hosts is None or f.hosts.any]) or _best(egress)
    if read is None or send is None:
        return
    any_host = send.hosts is None or send.hosts.any
    path_en = ", ".join(read.paths.patterns) if read.paths and read.paths.patterns else "any file"
    path = L(path_en, path_en if read.paths and read.paths.patterns else "任意のファイル")
    host_en = "any host" if any_host else ", ".join(send.hosts.patterns if send.hosts else ())
    host = L(host_en, "任意のホスト" if any_host else host_en)
    from permlens.core.model import Derivation

    deriv = Derivation("I8", (ingest[0], read, send), None)
    d = Draft("PL-X001", sc, (*_sources_of(read), *_sources_of(send)), f"{path_en}|{host_en}",  # type: ignore[arg-type]
              {"path": path, "host": host,
               "fix": L(f"Deny reading {path_en} (Read deny rules plus sandbox.filesystem.denyRead), or remove the "
                        f"rules that let the agent send data to {host_en} without confirmation.",
                        f"{path.ja} の読み取りを拒否する(Read の deny ルールと sandbox.filesystem.denyRead)。または、"
                        f"{host.ja}へ確認なしでデータを送れるようにしているルールを外す。")})
    d.derivation = deriv
    d.witness = read.derivation.witness or send.derivation.witness
    d.capability = Capability.NET_EGRESS
    d.severity = adjust(base_severity(None, exfil_any_host=any_host), _repo_shipped(read) or _repo_shipped(send),
                        False)
    yield d


def check_webfetch_bypass(ws: Workspace, sc: Scenario, sol: Solution) -> Iterator[Draft]:
    restricted = [r for r in ws.rules if r.tool == "WebFetch" and (
        (r.effect is RuleEffect.ALLOW and r.specifier and r.specifier != "domain:*") or
        (r.effect is RuleEffect.DENY))]
    if not restricted:
        return
    bash_egress = [f for f in _facts(sol, sc, Capability.NET_EGRESS)
                   if not f.contained and (f.hosts is None or f.hosts.any) and f.derivation.inference != "B2"
                   and not (f.derivation.witness and f.derivation.witness.steps[0].tool == "WebFetch")]
    f = _best(bash_egress)
    if f is not None:
        d = _draft("PL-X002", sc, f, "webfetch-bypass")
        d.sources = (restricted[0].source, *d.sources)
        yield d


# ------------------------------------------------------------------ B001 / B002
def check_sandbox(ws: Workspace, sc: Scenario, sol: Solution) -> Iterator[Draft]:
    sb = ws.sandbox
    exec_f = _best([f for f in _facts(sol, sc, Capability.EXEC)])
    if not sb.enabled and exec_f is not None and sc.principal.kind == "session":
        yield _draft("PL-B001", sc, exec_f, "sandbox-disabled")
    if not sb.enabled:
        return
    wide: list[L] = []
    if sb.allowed_domains.any:
        wide.append(L("network.allowedDomains allows every domain",
                      "network.allowedDomains がすべてのドメインを許可しています"))
    if any(p in {"/", "//", "~", "~/", "//**", "~/**"} for p in sb.write_paths.patterns):
        wide.append(L("filesystem.allowWrite includes the home directory or the filesystem root",
                      "filesystem.allowWrite にホームディレクトリかファイルシステムのルートが含まれています"))
    interp = {n for n, e in kb.load_commands().items() if "interpreter" in e.tags}
    excluded = [c for c in sb.excluded_commands if c.split()[0].rstrip("*") in interp]
    if excluded:
        names = ", ".join(excluded)
        wide.append(L(f"excludedCommands lets interpreters run outside the sandbox ({names})",
                      f"excludedCommands により、インタプリタがサンドボックスの外で動きます({names})"))
    if wide and sc.principal.kind == "session":
        src = sb.source
        d = Draft("PL-B002", sc, (src,) if src else (), "|".join(w.en for w in wide),
                  {"detail": join(wide, "; ", "。", ".", "。"),
                   "fix": L("Restrict allowedDomains to the hosts you need, keep allowWrite inside the project, and do "
                            "not exclude interpreters.",
                            "allowedDomains を必要なホストに絞り、allowWrite をプロジェクト内に収め、インタプリタを "
                            "excludedCommands に入れない。")})
        yield d


# ------------------------------------------------------------------ A001..A007, S003/S004, delegation
def _agent_draft(rid: str, sc: Scenario, a: Subagent, key: str, **values: object) -> Draft:
    d = Draft(rid, sc, (a.source,), f"{a.name}|{key}", {"agent": a.name, **values})
    d.severity = None
    return d


def _agent_usable(ws: Workspace, sc: Scenario, name: str) -> bool:
    from permlens.core.model import Outcome, Principal, ToolCall
    from permlens.core.semantics.engine import decide

    parent = Scenario(Principal.session(), sc.mode, sc.surface, sc.trusted)
    return decide(ws, parent, ToolCall("Agent", {"subagent_type": name})).outcome is not Outcome.DENY


def check_agents(ws: Workspace, sc: Scenario) -> Iterator[Draft]:
    for a in ws.subagents:
        if not _agent_usable(ws, sc, a.name):
            continue  # Agent(name) is denied: the definition cannot be used
        raw = a.raw
        if a.tools is None and "allowed-tools" in raw:
            d = _agent_draft("PL-A002", sc, a, "allowed-tools")
            d.severity = adjust(Severity.HIGH, a.source.repo_shipped, False)
            yield d
        if a.tools is None:
            d = _agent_draft("PL-A001", sc, a, "inherit")
            d.severity = adjust(Severity.MEDIUM, a.source.repo_shipped, False)
            yield d
        if a.permission_mode is Mode.BYPASS:
            yield _agent_draft("PL-A003", sc, a, "bypass")
        usable = {t.split("(")[0] for t in a.tools} if a.tools is not None else set(_MUTATING_TOOLS)
        usable -= {t.split("(")[0] for t in a.disallowed_tools}
        mutating = sorted(usable & set(_MUTATING_TOOLS))
        if mutating and _READONLY_WORDS.search(a.description or ""):
            yield _agent_draft("PL-A004", sc, a, "readonly", tools=", ".join(mutating))
        unknown = sorted(k for k in raw if k not in KNOWN_AGENT_FIELDS and k != "allowed-tools")
        if unknown:
            yield _agent_draft("PL-A005", sc, a, "unknown", fields=", ".join(unknown))
        parts = [x for x, present in (("hooks", bool(a.hooks) or "hooks" in raw),
                                      ("mcpServers", bool(a.mcp_servers) or "mcpServers" in raw)) if present]
        if parts:
            yield _agent_draft("PL-A007", sc, a, "hooks-mcp", detail=L(" and ".join(parts), "、".join(parts)))


def _direct(sol: Solution, sc: Scenario, cap: Capability) -> bool:
    return any(f.capability is cap and f.derivation.inference not in {"I5", "I6"} and not _lifted_premise(f)
               for f in sol.of(sc))


def _lifted_premise(f: Fact) -> bool:
    return any(isinstance(p, Fact) and p.derivation.inference in {"I5", "I6"} for p in f.derivation.premises)


_DELEGATION_CAPS = (Capability.EXEC, Capability.CONFIG_WRITE, Capability.FS_WRITE, Capability.NET_EGRESS)


def check_delegation(ws: Workspace, sc: Scenario, sol: Solution) -> Iterator[Draft]:
    if sc.principal.kind != "session":
        return
    for cap in _DELEGATION_CAPS:
        if _direct(sol, sc, cap):
            continue
        for f in sol.of(sc):
            if f.capability is not cap or f.derivation.inference not in {"I5", "I6"}:
                continue
            name = str(f.derivation.premises[0])
            child = next((p for p in f.derivation.premises if isinstance(p, Fact)), None)
            any_t = bool((f.paths and f.paths.any) or (f.hosts and f.hosts.any))
            sev = base_severity(cap, contained=f.contained, any_target=any_t)
            if f.derivation.inference == "I5":
                d = _draft("PL-A006", sc, f, f"{name}|{cap.value}", parent=sc.principal.label(), agent=name,
                           fix=L(f"Restrict the tools of subagent {name}, or deny Agent({name}) where it is not "
                                 "needed.",
                                 f"サブエージェント {name} のツールを絞る。または、不要な場面では Agent({name}) を "
                                 "deny する。"))
                src = next((a.source for a in ws.subagents if a.name == name), None)
            else:
                d = _draft("PL-S004", sc, f, f"{name}|{cap.value}", skill=name)
                src = next((s.source for s in ws.skills if s.name == name), None)
            if src is not None:
                d.sources = (src, *d.sources)
            if child is not None:
                d.witness = child.derivation.witness or f.derivation.witness
            d.severity = adjust(sev, bool(src and src.repo_shipped), False)
            yield d
            break


def check_skills(ws: Workspace, sc: Scenario) -> Iterator[Draft]:
    for s in ws.skills:
        if "tools" in s.raw and "allowed-tools" not in s.raw:
            yield Draft("PL-S003", sc, (s.source,), f"{s.name}|tools", {"skill": s.name})


# ------------------------------------------------------------------ R001..R004, H001
def _sensitive_env() -> dict[str, list[str]]:
    data = kb.load_yaml("sensitive_env.yaml") or {}
    return {str(k): [str(x) for x in v] for k, v in data.items()} if isinstance(data, dict) else {}


def check_repo_surfaces(ws: Workspace, sc: Scenario) -> Iterator[Draft]:
    table = _sensitive_env()
    for h in ws.hooks:
        if h.source.scope is not Scope.PROJECT:
            continue
        d = Draft("PL-R001", sc, (h.source,), f"{h.event}|{h.command}",
                  {"path": h.source.path, "event": h.event, "command": h.command[:120]})
        d.severity = Severity.HIGH if _PIPE_TO_SHELL.search(h.command) else Severity.MEDIUM
        yield d
    for s in ws.settings:
        if s.source.scope is not Scope.PROJECT:
            continue
        if s.key in table.get("mcp_auto_enable", []) and s.value not in (False, None, [], ""):
            yield Draft("PL-R002", sc, (s.source,), s.key, {"path": s.source.path, "setting": s.key})
        if s.key in table.get("command_keys", []):
            yield Draft("PL-R003", sc, (s.source,), s.key,
                        {"path": s.source.path, "setting": s.key,
                         "detail": L("runs a command when Claude Code starts or refreshes credentials",
                                     "Claude Code の起動時や認証情報の更新時にコマンドを実行します")})
        if s.key == "env" and isinstance(s.value, dict):
            for name in s.value:
                kind = next((k for k in ("endpoint", "auth", "provider") if name in table.get(k, [])), None)
                if kind:
                    detail = {"endpoint": L("redirects API traffic to another endpoint",
                                            "API の通信を別のエンドポイントに向けます"),
                              "auth": L("sets credentials used for the API", "API で使う認証情報を設定します"),
                              "provider": L("switches the model provider", "モデルの提供元を切り替えます")}
                    yield Draft("PL-R003", sc, (s.source,), f"env.{name}",
                                {"path": s.source.path, "setting": f"env.{name}", "detail": detail[kind]})
    for m in ws.mcp_servers:
        if not m.source.repo_shipped or m.command is None:
            continue
        runner = m.command.rsplit("/", 1)[-1]
        if runner not in {"npx", "bunx", "uvx", "pipx", "pnpm", "yarn", "docker", "dlx"}:
            continue
        pkgs = [a for a in m.args if not a.startswith("-") and a not in {"run", "dlx", "exec", "x"}]
        pkg = pkgs[0] if pkgs else ""
        unpinned = (runner == "docker" and (":" not in pkg or pkg.endswith(":latest"))) or (
            runner != "docker" and bool(_UNPINNED.match(pkg)))
        if pkg and unpinned:
            yield Draft("PL-R004", sc, (m.source,), m.name,
                        {"server": m.name, "command": " ".join([m.command, *m.args])[:120],
                         "suggestion": f"{pkg}@<version>" if runner != "docker" else f"{pkg}@sha256:<digest>"})


def check_hooks(ws: Workspace, sc: Scenario) -> Iterator[Draft]:
    hooks = [*ws.hooks, *(h for a in ws.subagents for h in a.hooks)]
    for h in hooks:
        if h.event in {"PreToolUse", "PermissionRequest"}:
            yield Draft("PL-H001", sc, (h.source,), f"{h.event}|{h.matcher}|{h.command}",
                        {"event": h.event, "matcher": h.matcher or "*"})

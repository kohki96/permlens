# permlens

[![ci](https://github.com/kohki96/permlens/actions/workflows/ci.yml/badge.svg)](https://github.com/kohki96/permlens/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/kohki96/permlens)](https://github.com/kohki96/permlens/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

permlens reads Claude Code permission settings as an access-control policy, statically computes **what an agent can do without asking for confirmation**, and reports dangerous paths with evidence. (日本語: [README.ja.md](README.ja.md))

![permlens demo](docs/demo.gif)

```text
$ cat .claude/settings.json
{"permissions": {"allow": ["Bash(git *)", "Bash(npm test)"]}}
$ permlens scan . --no-user
permlens 1.1.0  profile cc-2026-11 (Claude Code >=2.1.302, agreement 100.0% / 1,300 cases)
workspace: /repo  [trusted]  scenarios: session@auto, session@default, session@acceptEdits (+0 subagents, +0 skills)
allow rules 2: SAFE 1 / UNVERIFIED 0 / ESCALATES 1 / INEFFECTIVE 0

CRITICAL PL-P002  Allow rule escalates  [MODEL]
  principal: session   modes: acceptEdits, auto, default
  Bash(git *) lets session reach EXEC without confirmation in auto mode. Witness: Bash(git bisect run true)
  path: 1. Bash(git bisect run true) → ALLOW  Bash(git *)  .claude/settings.json:4 [project]
  fix: Replace Bash(git *) with exact rules for the harmless forms, e.g. Bash(git status), Bash(git annotate), ...
  ...
```

## What it does

- **Effective permissions** for the main session, each subagent and each skill, per permission mode: arbitrary execution, file reads/writes, network egress, configuration writes.
- **No silent verdicts**: every allow rule is SAFE, UNVERIFIED, ESCALATES or INEFFECTIVE. Rules that cannot be shown safe are always surfaced as UNVERIFIED.
- **Evidence**: each finding carries a replayable sequence of tool calls (a witness), the rules and file lines it relies on, and a concrete fix. Witnesses are re-checked against the decision engine.
- **Combinations**: edit-then-run chains, privilege amplification through subagents, skill pre-approvals and the "lethal trifecta" (untrusted input + sensitive read + egress) are found with a capability graph.
- **Read-only**: scans never execute files, start MCP servers or open network connections.

## Is permlens itself safe to run?

A security tool should be cheap to trust, so here is exactly what it touches:

- **Reads only.** `scan`, `explain`, `matrix`, `graph` and `diff` read Claude Code settings: the project's `.claude/` and `.mcp.json`, your `~/.claude/` (skip it with `--no-user`) and the OS managed-settings directory. They write only the files you name with `--output` or `--write-baseline`.
- **Sends nothing.** No network connections, no telemetry, no update checks. Outside `permlens.oracle` the source imports no networking or process-spawning module (`socket`, `urllib`, `http`, `subprocess`, …), which you can check with `grep`.
- **Executes nothing.** It never runs hooks, skill scripts, MCP servers or anything in the scanned repository; shell commands in rules are parsed with tree-sitter, not run.
- **The one exception is opt-in.** `permlens oracle run`, which records real Claude Code decisions for validation, executes Claude Code, and refuses to start unless both `PERMLENS_ORACLE_SANDBOXED=1` (set only in the provided Docker image: `--network none`, non-root, throwaway `HOME`) and an explicit confirmation flag are present. Normal users never need it; `permlens oracle replay` only reads the committed records.
- **Four runtime dependencies**: PyYAML, pathspec, tree-sitter, tree-sitter-bash, pinned in `uv.lock` and checked with pip-audit.

## Threat model (summary)

permlens assumes the worst case: within whatever the permission engine approves without confirmation, the model may pick the action most useful to an attacker. It measures how large that space is. Full version: `docs/threat-model.md`.

| Attacker | Can | Cannot |
| --- | --- | --- |
| Indirect prompt injection | Steer the model through content it reads (code, issues, web pages, MCP results) | Change permission decisions or approve a confirmation prompt |
| Author of committed config | Commit `.claude/settings.json`, agents, skills, `.mcp.json` | Change user or managed settings, or accept the trust dialog |
| Well-meaning misconfiguration | Allow more than intended; write restrictions that have no effect | — |

Assets: credentials on the developer machine (`~/.ssh`, `~/.aws`, `.env`, …), arbitrary code execution, network reach, repository and CI integrity, and Claude Code's own configuration. Out of scope: vulnerabilities in Claude Code itself, model jailbreaks, a malicious user, the internals of MCP servers and skill scripts, and auto-mode classifier decisions.

## What we claim (and what we don't)

permlens claims neither soundness nor completeness. It claims two things:

1. Every reported witness is approved without confirmation by permlens's model.
2. The agreement between the model and real Claude Code is the value measured below.

### Agreement with real Claude Code (`docs/oracle-report.md`)

Claude Code 2.1.322 was run inside Docker (no network, scripted model responses) on 1,303 recorded cases.

| Stage | Valid cases | Agreement |
| --- | --- | --- |
| First run (documentation-based model; harness bugs included) | 691 | 91.9% |
| 605 knowledge-base and mutation cases, before any adjustment | 605 | 98.3% |
| 5 skill-invocation cases added after v1.0.0, before adjustment | 5 | 20.0% |
| After triaging every mismatch and aligning the model (same records) | 1,300 | 100.0% |

The last figure is measured on the records the model was corrected against, so it is not an independent measurement. Differences between observed behaviour and the documentation are listed in `docs/DECISIONS.md` (D-032, D-038, D-048).

### Detection quality (`docs/evaluation.md`)

129 labelled configurations (58 malicious, 44 benign, 27 boundary); labels were written from attack scenarios before looking at permlens output.

| Stage | Precision (HIGH+) | Recall | HIGH+ on benign/boundary |
| --- | --- | --- | --- |
| First run | 92.0% | 90.9% | 10 |
| After fixing permlens bugs (labels unchanged) | 91.7% | 98.5% | 0 |
| After revising 12 labels | 100.0% | 100.0% | 0 |
| After the skill-invocation fix (D-048), 3 more labels revised, 1 config added | 100.0% | 100.0% | 0 |

The last two stages include label revisions; each one and its reason is listed in `docs/evaluation.md`. 12.1% of allow rules are UNVERIFIED; scanning 1,000 rules takes about 0.4 s.

## Install

```bash
pip install "git+https://github.com/kohki96/permlens.git@v1.1.0"   # Python 3.11+
# or from a clone
git clone https://github.com/kohki96/permlens.git && cd permlens && pip install .
```

## Usage

```bash
permlens scan .                      # --format text|json|sarif|markdown, --fail-on high, --lang ja
permlens explain "Bash(git push origin main)" --mode default
permlens matrix .
permlens graph . --format mermaid
permlens diff base/ head/
```

Use `--no-user` in CI so that only the repository's own settings are analysed.

### GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write   # to upload SARIF to code scanning
steps:
  - uses: actions/checkout@v7
  - uses: kohki96/permlens@v1.1.0
    with:
      fail-on: high          # info|low|medium|high|critical
      # base-ref: origin/main  # also report what a PR newly makes reachable
```

## Scope and limits

- Target: Claude Code (profile `cc-2026-11`, 2.1.302+). Only what the permission engine allows deterministically; auto-mode classifier decisions are shown as CLASSIFIER, not predicted.
- Not analysed: plugin-provided configuration, `CLAUDE.md`, the code of MCP servers and skill scripts, MDM/server-managed policy (reported as PL-L002). PowerShell rules are UNVERIFIED.
- Confidence: ORACLE when every decision step was confirmed on real Claude Code, MODEL when it relies on documentation-derived steps, HEURISTIC for heuristics. Most v1.0 findings are MODEL (subagent, skill and sandbox steps are not yet oracle-confirmed).

## How it was built

permlens was written with heavy use of an AI coding agent (Claude Code). The split of work, and the checks that keep AI-written analysis honest:

- **Human**: the specification (semantics of the permission engine, threat model, rule catalogue, acceptance criteria per milestone), design decisions, and review of every milestone.
- **AI agent**: most of the implementation, tests and knowledge base, following the specification. Commits it contributed to carry a `Co-Authored-By` trailer.
- **Checks that do not trust the model or the agent**: the decision engine is compared against real Claude Code in a sandbox (the oracle, 1,303 recorded cases); evaluation labels were written from attack scenarios by a separate agent that never ran permlens; every mismatch, and every case where the documentation and observed behaviour disagree, is recorded with its resolution in `docs/DECISIONS.md`.

Documentation: `docs/DECISIONS.md`, `docs/threat-model.md`, `docs/semantics.md`, `docs/rules/`, `docs/oracle-report.md`, `docs/evaluation.md`. License: MIT.

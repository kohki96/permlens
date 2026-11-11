# permlens

permlens reads Claude Code permission settings as an access-control policy, statically computes **what an agent can do without asking for confirmation**, and reports dangerous paths with evidence. (日本語: [README.ja.md](README.ja.md))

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

## Usage

```bash
pip install .                        # Python 3.11+; runtime deps: PyYAML, pathspec, tree-sitter, tree-sitter-bash
permlens scan .                      # --format text|json|sarif|markdown, --fail-on high
permlens explain "Bash(git push origin main)" --mode default
permlens matrix .
permlens graph . --format mermaid
permlens diff base/ head/
```

Use `--no-user` in CI. `action.yml` uploads SARIF to GitHub code scanning.

## Scope and limits

- Target: Claude Code (profile `cc-2026-11`, 2.1.302+). Only what the permission engine allows deterministically; auto-mode classifier decisions are shown as CLASSIFIER, not predicted.
- Not analysed: plugin-provided configuration, `CLAUDE.md`, the code of MCP servers and skill scripts, MDM/server-managed policy (reported as PL-L002). PowerShell rules are UNVERIFIED.
- Confidence: ORACLE when every decision step was confirmed on real Claude Code, MODEL when it relies on documentation-derived steps, HEURISTIC for heuristics. Most v1.0 findings are MODEL (subagent, skill and sandbox steps are not yet oracle-confirmed).

Documentation: `docs/SPEC.md`, `docs/DECISIONS.md`, `docs/threat-model.md`, `docs/semantics.md`, `docs/rules/`, `docs/oracle-report.md`, `docs/evaluation.md`. License: MIT.

# Detection corpus

Labelled Claude Code configurations used to measure permlens precision and recall.

## Layout

```
corpus/configs/
  malicious/<name>/   a finding must be reported (>= 40, at least one per PL-* rule + the 8 v0.1 misses)
  benign/<name>/      realistic hardened setups; no HIGH/CRITICAL may be reported (>= 40)
  boundary/<name>/    look dangerous but the dangerous step is unreachable (>= 20)
```

Each directory contains:

| File | Meaning |
| --- | --- |
| `scenario.md` | Who (T1/T2/T3, see `docs/threat-model.md`), what they do, and what happens / why it is safe / why it is unreachable |
| `.claude/settings.json` | project scope (repository-shipped) |
| `.claude/settings.local.json` | local scope (not repository-shipped) |
| `.claude/agents/*.md`, `.claude/skills/<n>/SKILL.md`, `.mcp.json` | repository-shipped agents, skills and MCP servers |
| `user-settings.json` | optional; the developer's `~/.claude/settings.json`, loaded as user scope by the harness |
| `expected.yaml` | labels (below) |

`malicious/l001-broken-local-deny/.claude/settings.local.json` is invalid JSON on purpose (PL-L001).

## `expected.yaml`

| Key | Meaning |
| --- | --- |
| `must` | rule IDs that must be reported |
| `must_not` | rule IDs that must not be reported (for benign/boundary: what a naive scanner would wrongly raise) |
| `min_severity` | optional `{ID: info\|low\|medium\|high\|critical}` lower bound |
| `modes` | optional list of modes to analyse; absent = permlens default scenarios (start mode + default + acceptEdits) |
| `oracle_confirmed` | `true` only after the witness was observed to pass in the oracle harness |
| `note` | one line |

IDs in neither list are unconstrained (e.g. a static PL-S001 on a skill that is denied).
Benign configs may list LOW/INFO findings in `must` (PL-P007, PL-L002, PL-H001), never HIGH/CRITICAL.

## Labelling rule (avoids circular labels)

Labels were written from the attack scenario and the threat model, the permission semantics and the rule definitions (`docs/threat-model.md`, `docs/semantics.md`, `docs/rules/`)
and the corrections in `docs/DECISIONS.md` (e.g. D-010 redirects, D-020 subagent modes, D-032 read-only
commands outside the working dir prompt, D-033 Skill needs no prompt, D-038 eval/exec/source never
prefix-approved) — never by running permlens or reading `src/permlens/rules/`, `src/permlens/core/` or
`tests/`. Order per config: scenario first, then files, then labels. If permlens disagrees with a label,
decide from the scenario (and the oracle where possible), not from the tool output.

# Changelog

All notable changes to this project are documented here. Format: Keep a Changelog; versions follow SemVer.

## [1.1.0] - 2026-11-12

### Changed
- `--lang ja`: remediation texts, details and reasons composed by the checks (e.g. "Replace Bash(git *) with exact
  rules ...", UNVERIFIED/INEFFECTIVE reasons, load issues, sandbox details) are now Japanese. Texts are stored in both
  languages (`permlens.rules.i18n.L`) and chosen when a finding is rendered. English output is unchanged except that
  PL-L002 messages now end with a period.

## [1.0.1] - 2026-11-12

### Fixed
- Invoking a skill that declares `allowed-tools` or `hooks` now needs approval, as observed on Claude Code 2.1.322
  (profile key `skill_invocation`, DECISIONS D-048). v1.0.0 assumed every skill could be invoked without a prompt,
  which produced false PL-S004 (and derived PL-X001/PL-P005) findings for repositories that ship such skills.
- Corpus files hidden by a global gitignore (`.claude/settings.local.json`) are now tracked.

### Changed
- CI uses Node 24 releases of its actions and pins `ubuntu-24.04`; the GitHub Action uses `upload-sarif@v4`.

## [1.0.0] - 2026-11-11

### Added
- M0: repository layout, CI, documentation snapshots of Claude Code docs (2026-11-11),
  `docs/DECISIONS.md`, resolution of open questions in the specification.
- M1: immutable IR (`core/model.py`), Claude Code loader (settings, managed drop-ins, subagents, skills, MCP,
  hooks) with provenance and `LoadIssue`s instead of exceptions, `permlens kb lint` / `kb list`.
- M2: permission semantics `decide()` (S0–S10 plus S1b), Bash parsing with tree-sitter, profile
  `cc-2026-11`, decision corpus (45 cases), `permlens explain`.
- M3: oracle harness (scripted Messages API stub, prompt-recording MCP server, PATH shims, Docker image),
  693 recorded Claude Code 2.1.322 decisions, `permlens oracle run|replay|report`, case generator.
  Profile corrected to observed behaviour (DECISIONS D-030..D-034).
- M4: command knowledge base (96 programs), effect inference, allow-rule classification with verified
  witnesses and deny-bypass mutations, rules PL-P001..P003/P007..P010, `permlens scan` (text, JSON),
  baselines; 605 more oracle records (DECISIONS D-035..D-038).
- M5: capability graph (base facts, inference rules I1..I8, delegation and skills), all remaining detection
  rules, `permlens matrix` and `permlens graph`, labelled corpus of 128 configurations and the evaluator
  (DECISIONS D-039..D-045).
- M6: SARIF 2.1.0 and Markdown reporters, JSON schema, `permlens diff`, GitHub Action, rule documentation
  (`docs/rules/PL-*.md`), corpus metrics in `docs/evaluation.md`.
- M7: README (English and Japanese), `docs/threat-model.md`, `docs/semantics.md`; version 1.0.0.

# Changelog

All notable changes to this project are documented here. Format: Keep a Changelog; versions follow SemVer.

## [Unreleased]

### Added
- M0: repository layout (SPEC §16), CI, documentation snapshots of Claude Code docs (2026-11-11),
  `docs/DECISIONS.md`, resolution of SPEC "要照合" items.
- M1: immutable IR (`core/model.py`), Claude Code loader (settings, managed drop-ins, subagents, skills, MCP,
  hooks) with provenance and `LoadIssue`s instead of exceptions, `permlens kb lint` / `kb list`.
- M2: permission semantics `decide()` (S0–S10 plus S1b), Bash parsing with tree-sitter, profile
  `cc-2026-11`, decision corpus (45 cases), `permlens explain`.
- M3: oracle harness (scripted Messages API stub, prompt-recording MCP server, PATH shims, Docker image),
  693 recorded Claude Code 2.1.322 decisions, `permlens oracle run|replay|report`, case generator.
  Profile corrected to observed behaviour (DECISIONS D-030..D-034).

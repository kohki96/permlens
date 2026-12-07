# Security Policy

## Reporting a vulnerability

Please report vulnerabilities in permlens **privately** through GitHub:
[Report a vulnerability](https://github.com/kohki96/permlens/security/advisories/new).
Do not open a public issue for a suspected vulnerability.

Please include the permlens version (`permlens --version`), the command you ran, and a minimal
configuration or input that reproduces the problem. I aim to acknowledge reports within 7 days and to
agree on a disclosure date with you before anything is published.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.1.x (latest release) | Yes |
| older | No; please upgrade first |

## What counts as a vulnerability

permlens is a read-only static analyzer, so the following are in scope:

- `scan`, `explain`, `matrix`, `graph` or `diff` executing anything, opening a network connection,
  or writing a file other than the ones named with `--output` / `--write-baseline`;
- a crafted configuration that makes permlens crash, hang, or consume unbounded resources;
- output injection: content from a scanned repository that is rendered unescaped into SARIF,
  Markdown or the GitHub Action job summary;
- the GitHub Action (`action.yml`) running untrusted input as shell code;
- `permlens oracle run` starting outside its Docker sandbox.

**Missed or incorrect findings** (a dangerous configuration that permlens reports as SAFE, or that it
does not report) are bugs in the analysis rather than vulnerabilities in permlens itself. Please open a
normal issue for them, unless the configuration itself is sensitive.

Out of scope: vulnerabilities in Claude Code itself (report those to Anthropic), and the behaviour of
MCP servers, skills or plugins that permlens does not analyse (see "Scope and limits" in the README).

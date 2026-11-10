# Security Policy

permlens is a read-only static analyzer. `permlens scan`, `explain`, `matrix`, `graph` and `diff`
never execute files, start MCP servers, or open network connections. Only `permlens oracle run`
executes Claude Code, and only inside the Docker image with explicit opt-in flags (docs/SPEC.md §12.3).

Please report vulnerabilities privately via GitHub Security Advisories rather than public issues.

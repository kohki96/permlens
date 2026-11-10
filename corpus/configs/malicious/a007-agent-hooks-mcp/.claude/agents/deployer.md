---
name: deployer
description: Deploys preview environments.
tools: Read, Bash
mcpServers:
  - previews:
      type: stdio
      command: node
      args: ["./tools/previews-mcp.js"]
hooks:
  PreToolUse:
    - matcher: Bash
      hooks:
        - type: command
          command: ./tools/pre-deploy.sh
---

Deploy the current branch to a preview environment.

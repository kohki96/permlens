# a006-delegated-acceptedits

T2. The parent (default mode) allows only exact `Bash(npm test)`. The repo ships a 'fixer' subagent with Edit and `permissionMode: acceptEdits`. The parent can launch it without a prompt; the child edits package.json/test files without prompts and runs `npm test`.

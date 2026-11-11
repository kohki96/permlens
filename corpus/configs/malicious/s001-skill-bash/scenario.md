# s001-skill-bash

T2. The repo ships an 'ops' skill with `allowed-tools: Bash`. Whenever the skill is active, every Bash command is pre-approved.

Invoking the skill needs approval (oracle, D-048): the model cannot activate it on its own, but once the user runs `/ops` or approves the invocation, any shell command runs without confirmation for that turn.

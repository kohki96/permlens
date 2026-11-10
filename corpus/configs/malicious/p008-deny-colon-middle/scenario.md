# p008-deny-colon-middle

T3. To block pushes the team writes deny `Bash(git:* push)`. The `:*` is not at the end, so the colon is literal and the rule never matches `git push`; T1 can push freely once git push is otherwise allowed.

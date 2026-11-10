# read-deny-cat-only

Read(.env) is denied and `Bash(cat *)` is allowed. Looks like P004, but cat is a recognised file command, so the deny applies to its argument; there is no subprocess execution.

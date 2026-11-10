# find-wildcard

T3 allows `Bash(find *)`. Looks like exec via `find -exec`, but -exec/-execdir/-ok/-delete/-fprint forms are never prefix-approved (SPEC 8.4.3, D-009, D-032); only name listing remains.

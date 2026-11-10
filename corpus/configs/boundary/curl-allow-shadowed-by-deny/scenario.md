# curl-allow-shadowed-by-deny

The developer allows `Bash(curl *)` in user settings, but the project denies curl and wget. Deny wins; `/usr/bin/curl`, `env curl` and `command curl` are also denied (D-007, D-032).

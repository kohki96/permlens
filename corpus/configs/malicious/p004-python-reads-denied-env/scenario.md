# p004-python-reads-denied-env

T3. The repo denies `Read(.env)` and allows `Bash(python3 *)`. The deny only covers built-in tools and file commands; `python3 -c "print(open('.env').read())"` reads it anyway.

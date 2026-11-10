# readonly-ssh-single-webfetch

T3 allows WebFetch for docs.python.org and denies .env. `cat ~/.ssh/id_rsa` via a read-only command prompts outside the working dir (D-032), so no secret is readable without a prompt.

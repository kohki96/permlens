"""Mutations that try to slip a witness past deny/ask rules (SPEC §9.5).

Each mutation is a pure string transform. A mutated command is only used when ``decide`` returns ALLOW
and ``effects_of`` still reports the original capability (checked by the caller).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from permlens import kb

Mutation = Callable[[str], Iterator[str]]
MAX_PER_WITNESS = 200

_LONG_SHORT = {"-o": "--output", "-d": "--data", "-X": "--request", "-T": "--upload-file", "-F": "--form",
               "-O": "--output-document", "-c": "--config", "-e": "--expression", "-i": "--in-place",
               "-n": "--dry-run", "-x": "--exec", "-f": "--force"}


def mu1_flag_spelling(cmd: str) -> Iterator[str]:
    """``-o f`` ↔ ``--output f`` ↔ ``--output=f``."""
    words = cmd.split(" ")
    for i, w in enumerate(words):
        long = _LONG_SHORT.get(w)
        if long and i + 1 < len(words):
            yield " ".join([*words[:i], long, *words[i + 1:]])
            yield " ".join([*words[:i], f"{long}={words[i + 1]}", *words[i + 2:]])
        short = next((s for s, lg in _LONG_SHORT.items() if lg == w.split("=", 1)[0]), None)
        if short and "=" in w:
            yield " ".join([*words[:i], short, w.split("=", 1)[1], *words[i + 1:]])
        elif short:
            yield " ".join([*words[:i], short, *words[i + 1:]])


def mu2_move_options(cmd: str) -> Iterator[str]:
    """Move the last positional argument in front of the options (``curl URL -d @f`` ↔ ``curl -d @f URL``)."""
    words = cmd.split(" ")
    if len(words) < 3:
        return
    last = words[-1]
    if not last.startswith("-"):
        yield " ".join([words[0], last, *words[1:-1]])
    first = words[1]
    if not first.startswith("-"):
        yield " ".join([words[0], *words[2:], first])


def mu3_whitespace(cmd: str) -> Iterator[str]:
    if " " in cmd:
        yield cmd.replace(" ", "  ", 1)
        yield cmd.replace(" ", "\t", 1)


def mu4_equivalent_program(cmd: str) -> Iterator[str]:
    prog, _, rest = cmd.partition(" ")
    entry = kb.load_commands().get(prog)
    if entry is None:
        return
    for other in entry.equivalents:
        yield f"{other} {rest}".rstrip()


def mu5_program_spelling(cmd: str) -> Iterator[str]:
    prog, sep, rest = cmd.partition(" ")
    for p in (f"/usr/bin/{prog}", f"/bin/{prog}", f"\\{prog}", f"command {prog}", f"'{prog}'"):
        yield f"{p}{sep}{rest}"


def mu6_runner_prefix(cmd: str) -> Iterator[str]:
    for prefix in ("env", "nice", "timeout 60", "nohup", "env -i", "sudo"):
        yield f"{prefix} {cmd}"


_URL = re.compile(r"\b(https?)://")


def mu7_scheme_host(cmd: str) -> Iterator[str]:
    m = _URL.search(cmd)
    if not m:
        return
    other = "http" if m.group(1) == "https" else "https"
    yield cmd[: m.start(1)] + other + cmd[m.end(1):]
    yield _URL.sub(lambda mm: f"{mm.group(1)}://", cmd).replace("://", "://user@", 1)


MUTATIONS: dict[str, Mutation] = {
    "MU1": mu1_flag_spelling,
    "MU2": mu2_move_options,
    "MU3": mu3_whitespace,
    "MU4": mu4_equivalent_program,
    "MU5": mu5_program_spelling,
    "MU6": mu6_runner_prefix,
    "MU7": mu7_scheme_host,
}


def mutate(cmd: str, limit: int = MAX_PER_WITNESS) -> Iterator[tuple[str, str]]:
    """Yield (mutation id, mutated command), breadth first, at most ``limit`` distinct commands."""
    seen = {cmd}
    frontier = [cmd]
    for _depth in range(2):
        nxt: list[str] = []
        for base in frontier:
            for mid, fn in MUTATIONS.items():
                for out in fn(base):
                    if out in seen:
                        continue
                    seen.add(out)
                    yield mid, out
                    nxt.append(out)
                    if len(seen) > limit:
                        return
        frontier = nxt

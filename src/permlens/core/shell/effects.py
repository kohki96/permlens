"""Effect inference for simple commands (SPEC §9.3) and knowledge-base form matching (§9.2).

Matching semantics of a form's ``match`` (all given keys must hold; ``{}`` matches every call):

* ``subcommand``: list of alternatives; each alternative is one or more space-separated words. It matches
  when the command's leading *positional* words (arguments that do not start with ``-``) start with them.
* ``flags_any``: some argument is one of the flags. ``--long`` also matches ``--long=value``; a two-character
  short flag ``-o`` also matches ``-ovalue``.
* ``flags_only``: every flag argument is in the list (a command without flags matches).
* ``args_regex``: ``re.search`` over the arguments joined by single spaces.
* ``position: before_subcommand``: the ``flags_any`` flag must appear before the first positional word.

Effect targets (``paths``/``hosts``): ``any``; ``args`` (every positional argument); ``arg:N`` (N-th
positional argument, 1-based, negative counts from the end); ``flag:F`` (the value of flag F); or a list
of literal values.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from permlens import kb
from permlens.core.model import Capability, Effect, HostSet, PathSet
from permlens.core.shell.parse import SimpleCommand

UNKNOWN = None  # sentinel used in signatures: ``frozenset[Effect] | None``


@dataclass(frozen=True, slots=True)
class Args:
    words: tuple[str, ...]  # argv[1:]

    @property
    def positional(self) -> tuple[str, ...]:
        out: list[str] = []
        skip_rest = False
        for w in self.words:
            if skip_rest or not w.startswith("-") or w == "-":
                out.append(w)
            elif w == "--":
                skip_rest = True
        return tuple(out)

    @property
    def flags(self) -> tuple[str, ...]:
        out: list[str] = []
        for w in self.words:
            if w == "--":
                break
            if w.startswith("-") and w != "-":
                out.append(w)
        return tuple(out)


def flag_matches(word: str, flag: str) -> bool:
    if word == flag:
        return True
    if flag.startswith("--"):
        return word.startswith(flag + "=")
    return len(flag) == 2 and word.startswith(flag) and not word.startswith("--")


def flag_value(words: tuple[str, ...], flag: str) -> str | None:
    for i, w in enumerate(words):
        if w == flag:
            return words[i + 1] if i + 1 < len(words) else None
        if flag.startswith("--") and w.startswith(flag + "="):
            return w.split("=", 1)[1]
        if len(flag) == 2 and w.startswith(flag) and len(w) > 2 and not w.startswith("--"):
            return w[2:]
    return None


def form_matches(form: kb.Form, args: Args) -> bool:
    if form.subcommand:
        pos = args.positional
        ok = False
        for alt in form.subcommand:
            want = alt.split()
            if tuple(pos[: len(want)]) == tuple(want):
                ok = True
                break
        if not ok:
            return False
    if form.flags_any:
        words = args.words
        if form.position == "before_subcommand":
            first_pos = next((i for i, w in enumerate(words) if not w.startswith("-")), len(words))
            # values of flags that take one (e.g. `-c alias.x=...`) are positional-looking; look at all words
            # up to the first word that is neither a flag nor directly after a flag in flags_any
            words = _prefix_with_values(words, form.flags_any) or words[:first_pos]
        if not any(flag_matches(w, f) for w in words for f in form.flags_any):
            return False
    if form.flags_only is not None and not all(
        any(flag_matches(w, f) for f in form.flags_only) for w in args.flags
    ):
        return False
    return not (form.args_regex and re.search(form.args_regex, " ".join(args.words)) is None)


def _prefix_with_values(words: tuple[str, ...], value_flags: tuple[str, ...]) -> tuple[str, ...]:
    out: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        if not w.startswith("-"):
            break
        out.append(w)
        if w in value_flags and i + 1 < len(words):
            out.append(words[i + 1])
            i += 1
        i += 1
    return tuple(out)


def _targets(spec: str | tuple[str, ...] | None, args: Args) -> tuple[tuple[str, ...], bool] | None:
    """Resolve an effect target to (values, any)."""
    if spec is None:
        return None
    if isinstance(spec, tuple):
        return spec, False
    if spec == "any":
        return (), True
    if spec == "args":
        return args.positional, False
    if spec.startswith("arg:"):
        n = int(spec[4:])
        pos = args.positional
        idx = n - 1 if n > 0 else n
        try:
            return (pos[idx],), False
        except IndexError:
            return (), False
    if spec.startswith("flag:"):
        v = flag_value(args.words, spec[5:])
        return ((v,), False) if v is not None else ((), False)
    return None


def _effect(spec: kb.EffectSpec, args: Args, evidence: str) -> Effect:
    paths = _targets(spec.paths, args)
    hosts = _targets(spec.hosts, args)
    return Effect(
        capability=spec.capability,
        paths=PathSet(paths[0], paths[1]) if paths is not None else None,
        hosts=HostSet(hosts[0], hosts[1]) if hosts is not None else None,
        evidence=evidence,
    )


def matching_forms(entry: kb.Entry, args: Args) -> list[kb.Form]:
    return [f for f in entry.forms if form_matches(f, args)]


def effects_of(cmd: SimpleCommand, commands: Mapping[str, kb.Entry] | None = None) -> frozenset[Effect] | None:
    """SPEC §9.3. ``None`` means UNKNOWN."""
    table = commands if commands is not None else kb.load_commands()
    redirect_writes = [
        Effect(Capability.FS_WRITE, PathSet((t,), False), None, f"redirect > {t}") for t in cmd.file_writes()
    ]
    if cmd.opaque - {"file_redirect"}:
        return None
    entry = table.get(cmd.program)
    if entry is None:
        return None
    if entry.safe_any_args:
        return frozenset(redirect_writes)
    args = Args(cmd.argv[1:])
    forms = matching_forms(entry, args)
    if not forms:
        return frozenset(redirect_writes) if entry.closed_world else None
    out = list(redirect_writes)
    for f in forms:
        out.extend(_effect(e, args, f"{cmd.program}: {f.id}") for e in f.effects)
    return frozenset(out)

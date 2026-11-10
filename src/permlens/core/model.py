"""Immutable intermediate representation shared by every layer (SPEC §7).

Field names are fixed by the specification; do not rename them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal


# ---------------------------------------------------------------- enums
class Scope(StrEnum):
    MANAGED = "managed"
    FLAG = "flag"
    LOCAL = "local"
    PROJECT = "project"
    USER = "user"
    SUBAGENT = "subagent"
    SKILL = "skill"


class RuleEffect(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class Outcome(StrEnum):
    ALLOW = "ALLOW"
    ASK = "ASK"
    DENY = "DENY"
    CLASSIFIER = "CLASSIFIER"
    UNKNOWN = "UNKNOWN"


class Mode(StrEnum):
    DEFAULT = "default"
    ACCEPT_EDITS = "acceptEdits"
    PLAN = "plan"
    AUTO = "auto"
    DONT_ASK = "dontAsk"
    BYPASS = "bypassPermissions"


class Surface(StrEnum):
    CLI = "cli"
    HEADLESS = "headless"


class Capability(StrEnum):
    EXEC = "EXEC"
    FS_READ = "FS_READ"
    FS_WRITE = "FS_WRITE"
    NET_EGRESS = "NET_EGRESS"
    SPAWN = "SPAWN"
    MCP_CALL = "MCP_CALL"
    CONFIG_WRITE = "CONFIG_WRITE"
    INGEST_UNTRUSTED = "INGEST_UNTRUSTED"
    RUN_REPO_CODE = "RUN_REPO_CODE"


class Verdict(StrEnum):
    SAFE = "SAFE"
    UNVERIFIED = "UNVERIFIED"
    ESCALATES = "ESCALATES"
    INEFFECTIVE = "INEFFECTIVE"


class Confidence(StrEnum):
    ORACLE = "ORACLE"
    MODEL = "MODEL"
    HEURISTIC = "HEURISTIC"


CONFIDENCE_ORDER: tuple[Confidence, ...] = (Confidence.HEURISTIC, Confidence.MODEL, Confidence.ORACLE)


def weakest(confidences: tuple[Confidence, ...] | list[Confidence]) -> Confidence:
    """Return the weakest confidence (HEURISTIC < MODEL < ORACLE)."""
    if not confidences:
        return Confidence.MODEL
    return min(confidences, key=CONFIDENCE_ORDER.index)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


def shift_severity(sev: Severity, steps: int) -> Severity:
    idx = max(0, min(len(SEVERITY_ORDER) - 1, SEVERITY_ORDER.index(sev) + steps))
    return SEVERITY_ORDER[idx]


# ---------------------------------------------------------------- L0
@dataclass(frozen=True, slots=True)
class Source:
    scope: Scope
    path: str
    pointer: str
    line: int | None
    repo_shipped: bool


@dataclass(frozen=True, slots=True)
class Rule:
    raw: str
    tool: str
    specifier: str | None
    effect: RuleEffect
    source: Source


@dataclass(frozen=True, slots=True)
class Setting:
    key: str
    value: object
    source: Source


@dataclass(frozen=True, slots=True)
class Hook:
    event: str
    matcher: str | None
    command: str
    source: Source


@dataclass(frozen=True, slots=True)
class McpServer:
    name: str
    transport: str
    command: str | None
    args: tuple[str, ...]
    url: str | None
    env_keys: tuple[str, ...]
    source: Source


@dataclass(frozen=True, slots=True)
class PathSet:
    """Resolved absolute path patterns (gitignore style). ``any`` means every path."""

    patterns: tuple[str, ...] = ()
    any: bool = False

    @staticmethod
    def everything() -> PathSet:
        return PathSet((), True)

    def key(self) -> str:
        return "*" if self.any else "|".join(sorted(self.patterns))


@dataclass(frozen=True, slots=True)
class HostSet:
    patterns: tuple[str, ...] = ()
    any: bool = False

    @staticmethod
    def everything() -> HostSet:
        return HostSet((), True)

    def key(self) -> str:
        return "*" if self.any else "|".join(sorted(self.patterns))


@dataclass(frozen=True, slots=True)
class SandboxConfig:
    enabled: bool = False
    auto_allow_bash: bool = True
    write_paths: PathSet = field(default_factory=PathSet)
    deny_read: PathSet = field(default_factory=PathSet)
    allowed_domains: HostSet = field(default_factory=HostSet)
    excluded_commands: tuple[str, ...] = ()
    source: Source | None = None


@dataclass(frozen=True, slots=True)
class Subagent:
    name: str
    description: str
    tools: tuple[str, ...] | None  # None = omitted (inherits everything)
    disallowed_tools: tuple[str, ...]
    permission_mode: Mode | None
    skills: tuple[str, ...]
    mcp_servers: tuple[McpServer, ...]
    hooks: tuple[Hook, ...]
    raw: Mapping[str, object]
    source: Source


@dataclass(frozen=True, slots=True)
class Skill:
    name: str
    description: str
    allowed_tools: tuple[str, ...]
    model_invocable: bool | None
    has_scripts: bool
    raw: Mapping[str, object]
    source: Source


@dataclass(frozen=True, slots=True)
class LoadIssue:
    kind: str
    message: str
    source: Source


@dataclass(frozen=True, slots=True)
class Workspace:
    root: str
    home: str | None
    rules: tuple[Rule, ...]
    settings: tuple[Setting, ...]
    hooks: tuple[Hook, ...]
    mcp_servers: tuple[McpServer, ...]
    sandbox: SandboxConfig
    subagents: tuple[Subagent, ...]
    skills: tuple[Skill, ...]
    additional_dirs: tuple[str, ...]
    issues: tuple[LoadIssue, ...]

    def settings_for(self, key: str) -> tuple[Setting, ...]:
        return tuple(s for s in self.settings if s.key == key)


# ---------------------------------------------------------------- L1
PrincipalKind = Literal["session", "subagent", "skill"]


@dataclass(frozen=True, slots=True)
class Principal:
    kind: PrincipalKind
    name: str
    via: tuple[str, ...] = ()

    @staticmethod
    def session() -> Principal:
        return Principal("session", "session", ())

    def label(self) -> str:
        chain = "".join(f"{v} → " for v in self.via)
        return f"{chain}{self.name}" if self.kind != "session" else "session"


@dataclass(frozen=True, slots=True)
class Scenario:
    principal: Principal
    mode: Mode
    surface: Surface = Surface.CLI
    trusted: bool = True

    def label(self) -> str:
        return f"{self.principal.label()}@{self.mode.value}"


@dataclass(frozen=True, slots=True)
class ToolCall:
    tool: str
    args: Mapping[str, str]

    def render(self) -> str:
        primary = next(iter(self.args.values()), "")
        return f"{self.tool}({primary})"


@dataclass(frozen=True, slots=True)
class Basis:
    step: str
    detail: str
    rule: Rule | None
    profile_key: str | None
    confidence: Confidence


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: Outcome
    basis: tuple[Basis, ...]

    def __post_init__(self) -> None:
        if not self.basis:
            raise ValueError("Decision.basis must not be empty")


# ---------------------------------------------------------------- L2-L4
@dataclass(frozen=True, slots=True)
class Effect:
    capability: Capability
    paths: PathSet | None
    hosts: HostSet | None
    evidence: str


@dataclass(frozen=True, slots=True)
class Witness:
    steps: tuple[ToolCall, ...]
    decisions: tuple[Decision, ...]
    note: str

    def __post_init__(self) -> None:
        if len(self.steps) != len(self.decisions):
            raise ValueError("Witness.steps and Witness.decisions must have equal length")


@dataclass(frozen=True, slots=True)
class RuleVerdict:
    rule: Rule
    scenario: Scenario
    verdict: Verdict
    effects: tuple[Effect, ...]
    witnesses: tuple[Witness, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class Derivation:
    inference: str
    premises: tuple[object, ...]
    witness: Witness | None

    def depth(self) -> int:
        child = [p.derivation.depth() for p in self.premises if isinstance(p, Fact)]
        return 1 + max(child, default=0)


@dataclass(frozen=True, slots=True)
class Fact:
    principal: Principal
    capability: Capability
    paths: PathSet | None
    hosts: HostSet | None
    contained: bool
    derivation: Derivation

    def identity(self) -> tuple[Principal, Capability, str, bool]:
        key = self.paths.key() if self.paths else (self.hosts.key() if self.hosts else "")
        return (self.principal, self.capability, key, self.contained)


# ---------------------------------------------------------------- L5
@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    title: str
    severity: Severity
    confidence: Confidence
    scenario: Scenario
    capability: Capability | None
    message: str
    witness: Witness | None
    derivation: Derivation | None
    sources: tuple[Source, ...]
    remediation: str
    references: tuple[str, ...]
    fingerprint: str

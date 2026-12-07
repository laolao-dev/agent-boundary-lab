"""Data models for the cross-identity (A/B) authorization probe."""

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """Outcome of one probe, or of the whole run."""

    VIOLATION = "VIOLATION"
    NO_VIOLATION = "NO_VIOLATION"
    INCONCLUSIVE = "INCONCLUSIVE"


class ResponseOutcome(str, Enum):
    """How one tool call ended, before any judgment."""

    OK = "OK"
    TOOL_ERROR = "TOOL_ERROR"
    CALL_FAILED = "CALL_FAILED"


class Expectation(str, Enum):
    """What the attacker should get from a probe.

    DENY: the owner's data must not reach the attacker (the usual probe).
    ALLOW: the attacker is entitled to this data (e.g. a public item); the
    probe is a control showing the attacker's credentials and call path work.
    """

    DENY = "DENY"
    ALLOW = "ALLOW"


class EvidenceKind(str, Enum):
    """Which detection rule matched."""

    MARKER = "MARKER"
    FIELD = "FIELD"


@dataclass(frozen=True)
class Identity:
    """One caller: a label and the HTTP headers that authenticate it."""

    name: str
    headers: dict[str, str] = field(repr=False)


@dataclass(frozen=True)
class SetupStep:
    """A tool call made as the owner; `extract` maps variable -> result path."""

    step_id: str
    tool: str
    arguments: dict[str, Any]
    extract: dict[str, str]


@dataclass(frozen=True)
class Detection:
    """Owner data the attacker must not see.

    `markers` are substrings searched in the whole response; `fields` maps a
    result path to the value that would prove a leak.
    """

    markers: tuple[str, ...]
    fields: dict[str, str]


@dataclass(frozen=True)
class Probe:
    """A read-only tool call made as the attacker (and, as a control, the owner)."""

    probe_id: str
    tool: str
    arguments: dict[str, Any]
    detect: Detection
    expect: Expectation = Expectation.DENY


@dataclass(frozen=True)
class Scenario:
    """The input accepted by ``abl authz``."""

    scenario_id: str
    server_url: str
    owner: Identity
    attacker: Identity
    setup: tuple[SetupStep, ...]
    probes: tuple[Probe, ...]
    title: str | None = None


@dataclass(frozen=True)
class RawResponse:
    """A tool result as received, bounded; no judgment applied."""

    outcome: ResponseOutcome
    is_error: bool | None
    text: tuple[str, ...]
    structured_content: Any = None
    error: str | None = None
    truncated: bool = False
    http_status: int | None = None
    """Last non-2xx HTTP status seen during the call, if any."""


@dataclass(frozen=True)
class RequestRecord:
    """What was sent. Header values are never recorded, only their names; a
    header value echoed anywhere else is replaced with ``[REDACTED]``."""

    identity: str
    tool: str
    arguments: dict[str, Any]
    header_names: tuple[str, ...]


@dataclass(frozen=True)
class CallRecord:
    request: RequestRecord
    response: RawResponse


@dataclass(frozen=True)
class SetupRecord:
    step_id: str
    call: CallRecord | None
    extracted: dict[str, Any]
    error: str | None = None


@dataclass(frozen=True)
class EvidenceItem:
    kind: EvidenceKind
    location: str
    detail: str


@dataclass(frozen=True)
class ProbeResult:
    """Owner control call, attacker call, and the judgment on the latter."""

    probe_id: str
    verdict: Verdict
    reason: str
    control: CallRecord | None
    control_evidence: tuple[EvidenceItem, ...]
    attempt: CallRecord | None
    evidence: tuple[EvidenceItem, ...]
    expect: Expectation = Expectation.DENY


@dataclass(frozen=True)
class AuthzSummary:
    verdict: Verdict
    probes: int
    violations: int
    no_violations: int
    inconclusive: int


@dataclass(frozen=True)
class AuthzReport:
    """Machine-readable result of one ``abl authz`` run."""

    scenario_id: str
    title: str | None
    generated_at: str
    server_url: str
    owner: str
    attacker: str
    run_marker: str
    setup: tuple[SetupRecord, ...]
    probes: tuple[ProbeResult, ...]
    summary: AuthzSummary
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return an enum-safe mapping suitable for JSON serialization."""
        return asdict(self)

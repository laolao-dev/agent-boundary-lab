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


class Role(str, Enum):
    """Which declared identity makes a call."""

    OWNER = "OWNER"
    ATTACKER = "ATTACKER"


class WriteEffect(str, Enum):
    """What the verifier's re-read shows after a write probe's attacker call.

    Judged only when every view of the re-read (structured content, text
    JSON, error text) agrees. UNCHANGED: every view holds the original
    values. MODIFIED: every view contains the attacker's marker. GONE: the
    re-read says the data no longer exists and no view still holds it.
    UNKNOWN: anything else (failed, truncated, views disagree, or a change
    without the marker that cannot be attributed to the attacker's call).
    """

    UNCHANGED = "UNCHANGED"
    MODIFIED = "MODIFIED"
    GONE = "GONE"
    UNKNOWN = "UNKNOWN"


class EvidenceKind(str, Enum):
    """Which detection rule matched."""

    MARKER = "MARKER"
    FIELD = "FIELD"
    WRITE_EFFECT = "WRITE_EFFECT"


@dataclass(frozen=True)
class Identity:
    """One caller: a label and the HTTP headers that authenticate it."""

    name: str
    headers: dict[str, str] = field(repr=False)


@dataclass(frozen=True)
class SetupStep:
    """A tool call made as the owner (or, with ``"as": "attacker"``, as the
    attacker, e.g. to create the attacker's own data for a control);
    `extract` maps variable -> result path; `check` maps result path -> the
    value the step must have produced (e.g. ``"private": "true"``), so a
    server that ignored an argument stops the run instead of skewing it."""

    step_id: str
    tool: str
    arguments: dict[str, Any]
    extract: dict[str, str]
    role: Role = Role.OWNER
    check: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Detection:
    """Owner data the attacker must not see.

    `markers` are substrings searched in the whole response; `fields` maps a
    result path to the value that would prove a leak.
    """

    markers: tuple[str, ...]
    fields: dict[str, str]


@dataclass(frozen=True)
class Verification:
    """How a write probe's effect is checked: `role` reads the target with
    `tool`/`arguments` before and after the attacker's call. `fields` maps a
    result path to its original value; `not_found` lists error texts that
    mean the target no longer exists; `refused` lists the attacker-side
    error texts that mean "permission denied" (any other tool error proves
    nothing about the permission check). `effect` is required on an
    expected-allow write control and names the only re-read result that lets
    it pass (MODIFIED for an update, GONE for a delete), so an update that
    deleted the item does not pass as an update."""

    role: Role
    tool: str
    arguments: dict[str, Any]
    fields: dict[str, str]
    not_found: tuple[str, ...]
    refused: tuple[str, ...] = ()
    effect: WriteEffect | None = None


@dataclass(frozen=True)
class Probe:
    """A tool call made as the attacker.

    Without `verify` it must be read-only: the owner makes the same call
    first as a control. With `verify` it is a write probe: the owner never
    repeats it; the verifier reads the target before and after instead.
    """

    probe_id: str
    tool: str
    arguments: dict[str, Any]
    detect: Detection
    expect: Expectation = Expectation.DENY
    verify: Verification | None = None
    forbid: Detection | None = None
    """Expected-allow read probes only: owner data that must NOT be in the
    attacker's response even though the call itself is allowed (a search
    control must not also return the private item)."""
    endpoint: str | None = None
    """Override the scenario's `server_url` for this probe, when the resource
    owner is encoded in the URL (e.g. a per-project MCP endpoint). Both the
    control and the attacker call use it, so a cross-identity refusal is
    compared against the owner reaching the same resource."""
    control: Role = Role.OWNER
    """Which identity makes the pre-check (control) call. The default owner
    fits a shared resource; an expected-allow control over the attacker's own,
    separately-addressed resource sets this to attacker, since the owner
    cannot reach it."""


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
    session_established: bool = False
    """Whether any POST of this call's MCP session got a 2xx. Read only for a
    CALL_FAILED read probe: a 401/403/404 counts as a refusal only when the
    handshake was refused (not established), so a failure after a session
    exists — which may follow a result already returned — is INCONCLUSIVE."""


@dataclass(frozen=True)
class RequestRecord:
    """What was sent. Header values are never recorded, only their names; a
    header value echoed anywhere else is replaced with ``[REDACTED]``."""

    identity: str
    tool: str
    arguments: dict[str, Any]
    header_names: tuple[str, ...]
    endpoint: str = ""
    """The URL this call was sent to (redacted), so the report shows which
    endpoint each identity actually reached, not only the default server_url."""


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
    verification: CallRecord | None = None
    """Write probes only: the verifier's re-read after the attacker's call
    (`control` is then the baseline read before it)."""
    write_effect: WriteEffect | None = None
    suspicious_response: bool = False
    """The attacker's write call reported success but changed nothing."""
    write_probe: bool = False
    """The scenario declared this probe with `verify` (set even when the
    probe never reached its re-read, so reports keep write-probe labels)."""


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
    attacker_marker: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return an enum-safe mapping suitable for JSON serialization."""
        return asdict(self)

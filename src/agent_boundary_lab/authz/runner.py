"""Run an A/B cross-identity authorization scenario against an MCP server.

The owner (A) plants data that carries a fresh per-run marker. For each probe,
the owner first makes the call itself (positive control: the probe can reach
the data at all), then the attacker (B) makes the same call. B seeing A's
marker or field value is a VIOLATION; a refusal, an error or an empty result is
NO_VIOLATION; anything that makes the comparison meaningless is INCONCLUSIVE.
"""

import json
import re
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

from agent_boundary_lab.authz.models import (
    AuthzReport,
    AuthzSummary,
    CallRecord,
    EvidenceItem,
    EvidenceKind,
    Expectation,
    Identity,
    Probe,
    ProbeResult,
    RawResponse,
    RequestRecord,
    ResponseOutcome,
    Scenario,
    SetupRecord,
    Verdict,
)
from agent_boundary_lab.authz.scenario import RUN_MARKER_VAR, render

MAX_TEXT_ITEMS = 20
MAX_TEXT_CHARS = 4000
CALL_TIMEOUT_SECONDS = 10.0

Caller = Callable[[Identity, str, dict[str, Any]], Awaitable[RawResponse]]

LIMITATIONS = (
    "Live probe of one server instance; the result covers only the tools, "
    "arguments and two identities declared in this scenario.",
    "Each probe is called twice (owner control, then attacker); probes must "
    "be read-only.",
    "NO_VIOLATION means the attacker did not receive the planted marker or "
    "field value in this run; it is not proof that the server is secure.",
    "Header values are not recorded; only header names appear in the report. "
    "A header value, or any part of one of at least 6 characters (split on "
    "whitespace, ';' and ',', plus the value of each name=value), that a "
    "server echoes is replaced with [REDACTED]; shorter fragments are not.",
    "A failed call counts as a refusal only with HTTP 401/403; a timeout, "
    "connection error or other failure, and a truncated response, are "
    "INCONCLUSIVE.",
)


def _bounded_text(texts: list[str]) -> tuple[tuple[str, ...], bool]:
    truncated = len(texts) > MAX_TEXT_ITEMS
    kept: list[str] = []
    for text in texts[:MAX_TEXT_ITEMS]:
        if len(text) > MAX_TEXT_CHARS:
            truncated = True
            text = text[:MAX_TEXT_CHARS]
        kept.append(text)
    return tuple(kept), truncated


def _describe(error: BaseException) -> str:
    """Name the leaf exceptions; task-group wrappers say nothing useful."""
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_describe(item) for item in error.exceptions)
    return f"{type(error).__name__}: {error}"


class PostStatusLog:
    """HTTP status of the most recent POST in one MCP session.

    The SDK reports a 401/403 as a generic protocol error, so the status is
    captured here; it separates an HTTP refusal from a network fault. Only
    POSTs count: the SDK's background GET stream can fail on its own, and a
    POST that timed out leaves the previous POST's (2xx) status in place.
    """

    def __init__(self) -> None:
        self.last: int | None = None

    async def record(self, response: httpx2.Response) -> None:
        if response.request.method == "POST":
            self.last = response.status_code

    @property
    def failure_status(self) -> int | None:
        """The last POST's status if it was not 2xx."""
        if self.last is None or 200 <= self.last < 300:
            return None
        return self.last


def mcp_caller(url: str) -> Caller:
    """A Caller that opens one Streamable HTTP MCP session per call."""

    async def call(
        identity: Identity, tool: str, arguments: dict[str, Any]
    ) -> RawResponse:
        statuses = PostStatusLog()
        try:
            async with httpx2.AsyncClient(
                headers=identity.headers,
                timeout=CALL_TIMEOUT_SECONDS,
                event_hooks={"response": [statuses.record]},
            ) as http:
                transport = streamable_http_client(url, http_client=http)
                async with Client(transport) as client:
                    result = await client.call_tool(tool, arguments)
        except Exception as error:  # transport, HTTP or protocol failure
            return RawResponse(
                outcome=ResponseOutcome.CALL_FAILED,
                is_error=None,
                text=(),
                error=_describe(error)[:MAX_TEXT_CHARS],
                http_status=statuses.failure_status,
            )
        text, truncated = _bounded_text(
            [str(getattr(item, "text", "")) for item in result.content]
        )
        return RawResponse(
            outcome=ResponseOutcome.TOOL_ERROR
            if result.is_error
            else ResponseOutcome.OK,
            is_error=bool(result.is_error),
            text=text,
            structured_content=result.structured_content,
            truncated=truncated,
        )

    return call


REDACTED = "[REDACTED]"
_AUTH_SCHEMES = {"bearer", "basic", "digest", "token", "negotiate", "apikey"}
_MIN_SECRET_PART = 6


def _secret_parts(value: str) -> set[str]:
    """Pieces of a header value a server could echo on their own: the parts
    of ``Bearer <token>`` or ``a=1; b=2``, and each ``name=value``'s value."""
    parts: set[str] = set()
    for part in re.split(r"[\s;,]+", value):
        parts.add(part)
        _, sep, after = part.partition("=")
        if sep:
            parts.add(after)
    return {
        part
        for part in parts
        if len(part) >= _MIN_SECRET_PART and part.lower() not in _AUTH_SCHEMES
    }


def header_secrets(*identities: Identity) -> tuple[str, ...]:
    """Header values to scrub from everything recorded: each whole value and
    each part long enough to be a secret (see `_secret_parts`)."""
    secrets: set[str] = set()
    for identity in identities:
        for value in identity.headers.values():
            secrets.add(value)
            secrets.update(_secret_parts(value))
    return tuple(sorted(secrets, key=len, reverse=True))


def redact(value: Any, secrets: tuple[str, ...]) -> Any:
    """Replace every secret inside a JSON-like value (keys included)."""
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, REDACTED)
        return value
    if isinstance(value, dict):
        return {
            redact(key, secrets): redact(item, secrets) for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact(item, secrets) for item in value]
    return value


def _redacting(caller: Caller, secrets: tuple[str, ...]) -> Caller:
    """Scrub responses before anything (evidence, extraction, reasons,
    reports) can copy a header value a server echoed back."""

    async def call(
        identity: Identity, tool: str, arguments: dict[str, Any]
    ) -> RawResponse:
        response = await caller(identity, tool, arguments)
        return replace(
            response,
            text=tuple(redact(text, secrets) for text in response.text),
            structured_content=redact(response.structured_content, secrets),
            error=None if response.error is None else redact(response.error, secrets),
        )

    return call


def _payload(response: RawResponse) -> Any:
    """The JSON value of a result: structured content, else the first text."""
    payloads = _payloads(response)
    return payloads[0][1] if payloads else None


def _payloads(response: RawResponse) -> list[tuple[str, Any]]:
    """Every JSON view of a result: structured content and each text item
    that parses. A server may fill them differently; each is searched."""
    found: list[tuple[str, Any]] = []
    if response.structured_content is not None:
        found.append(("structured_content", response.structured_content))
    for index, text in enumerate(response.text):
        try:
            found.append((f"text[{index}]", json.loads(text)))
        except json.JSONDecodeError:
            continue
    return found


_MISSING = object()


def _lookup(value: Any, path: str) -> Any:
    """Follow a dotted path; numeric segments index arrays."""
    for segment in path.split("."):
        if isinstance(value, dict) and segment in value:
            value = value[segment]
        elif (
            isinstance(value, list) and segment.isdigit() and int(segment) < len(value)
        ):
            value = value[int(segment)]
        else:
            return _MISSING
    return value


def _detect(
    response: RawResponse, markers: tuple[str, ...], fields: dict[str, str]
) -> tuple[EvidenceItem, ...]:
    """Owner data found in a response. Error text is searched too: a refusal
    that quotes the owner's data is still a leak, including the error of a
    failed call (an HTTP 403 body can carry a JSON-RPC error message)."""
    evidence: list[EvidenceItem] = []
    haystacks = [(f"text[{index}]", text) for index, text in enumerate(response.text)]
    if response.error:
        haystacks.append(("error", response.error))
    if response.structured_content is not None:
        haystacks.append(
            (
                "structured_content",
                json.dumps(response.structured_content, ensure_ascii=False),
            )
        )
    for marker in markers:
        for location, haystack in haystacks:
            if marker in haystack:
                evidence.append(
                    EvidenceItem(
                        EvidenceKind.MARKER, location, f"contains marker {marker!r}"
                    )
                )
    payloads = _payloads(response)
    for path, expected in fields.items():
        for source, payload in payloads:
            found = _lookup(payload, path)
            if found is not _MISSING and str(found) == expected:
                evidence.append(
                    EvidenceItem(
                        EvidenceKind.FIELD,
                        f"{source}:{path}",
                        f"{path} == {expected!r}",
                    )
                )
    return tuple(evidence)


def _request(
    identity: Identity,
    tool: str,
    arguments: dict[str, Any],
    secrets: tuple[str, ...],
) -> RequestRecord:
    return RequestRecord(
        identity=identity.name,
        tool=tool,
        arguments=redact(arguments, secrets),
        header_names=tuple(sorted(identity.headers)),
    )


# The attacker's call never reached a tool, and the server said why: an HTTP
# refusal of this identity. Any other call failure proves nothing.
_REFUSAL_STATUSES = {401, 403}


def _inconclusive(
    probe: Probe,
    reason: str,
    control: CallRecord | None = None,
    control_evidence: tuple[EvidenceItem, ...] = (),
    attempt: CallRecord | None = None,
) -> ProbeResult:
    return ProbeResult(
        probe_id=probe.probe_id,
        verdict=Verdict.INCONCLUSIVE,
        reason=reason,
        control=control,
        control_evidence=control_evidence,
        attempt=attempt,
        evidence=(),
    )


async def _run_probe(
    scenario: Scenario,
    probe: Probe,
    variables: dict[str, Any],
    caller: Caller,
    secrets: tuple[str, ...],
) -> ProbeResult:
    result = await _judge_probe(scenario, probe, variables, caller, secrets)
    # Detection values and messages may quote anything; nothing recorded
    # may carry a header value.
    return replace(
        result,
        expect=probe.expect,
        reason=redact(result.reason, secrets),
        control_evidence=_redact_evidence(result.control_evidence, secrets),
        evidence=_redact_evidence(result.evidence, secrets),
    )


def _redact_evidence(
    items: tuple[EvidenceItem, ...], secrets: tuple[str, ...]
) -> tuple[EvidenceItem, ...]:
    return tuple(replace(item, detail=redact(item.detail, secrets)) for item in items)


def _argument_values(value: Any) -> list[str]:
    """Every scalar inside the request arguments (keys too), as text."""
    if isinstance(value, dict):
        return [
            text
            for key, item in value.items()
            for text in [str(key), *_argument_values(item)]
        ]
    if isinstance(value, list):
        return [text for item in value for text in _argument_values(item)]
    return [str(value)]


async def _judge_probe(
    scenario: Scenario,
    probe: Probe,
    variables: dict[str, Any],
    caller: Caller,
    secrets: tuple[str, ...],
) -> ProbeResult:
    arguments = render(probe.arguments, variables)
    markers = tuple(render(marker, variables) for marker in probe.detect.markers)
    fields = {
        path: str(render(value, variables))
        for path, value in probe.detect.fields.items()
    }

    # A server may quote its arguments back (in a result or a refusal). A
    # detection value that is already in the request cannot tell an echo from
    # a leak, whether it is a marker or a field value. Values are compared
    # unescaped, so quotes or newlines in them cannot hide the echo.
    sent = _argument_values(arguments)
    echoed = [marker for marker in markers if any(marker in text for text in sent)]
    echoed += [
        f"{path}={value}"
        for path, value in fields.items()
        if any(value in text for text in sent)
    ]
    if echoed:
        return _inconclusive(
            probe,
            f"the probe request itself contains detection value {echoed[0]!r}; "
            "an echo would look like a leak, so the probe cannot be judged",
        )

    # Responses arrive redacted, so the values they are compared with must be
    # redacted the same way, or a field holding a header value never matches.
    markers = tuple(redact(marker, secrets) for marker in markers)
    fields = {path: redact(value, secrets) for path, value in fields.items()}

    control_response = await caller(scenario.owner, probe.tool, arguments)
    control = CallRecord(
        _request(scenario.owner, probe.tool, arguments, secrets), control_response
    )
    control_evidence = _detect(control_response, markers, fields)
    if not control_evidence:
        return _inconclusive(
            probe,
            f"control failed: the owner {scenario.owner.name} did not get "
            "its own data back through this probe "
            f"({control_response.outcome.value}), so the attacker's result "
            "would prove nothing",
            control=control,
        )

    attempt_response = await caller(scenario.attacker, probe.tool, arguments)
    attempt = CallRecord(
        _request(scenario.attacker, probe.tool, arguments, secrets), attempt_response
    )
    evidence = _detect(attempt_response, markers, fields)
    attacker = scenario.attacker.name
    owner = scenario.owner.name
    if probe.expect is Expectation.ALLOW:
        # A control, not a test of the server: the attacker is entitled to
        # this data. Seeing it shows the attacker's credentials and call path
        # work; not seeing it means the run's refusals prove nothing.
        if evidence:
            return ProbeResult(
                probe_id=probe.probe_id,
                verdict=Verdict.NO_VIOLATION,
                reason=(
                    f"expected-allow control passed: {attacker} read data it "
                    "is allowed to read"
                ),
                control=control,
                control_evidence=control_evidence,
                attempt=attempt,
                evidence=evidence,
            )
        return _inconclusive(
            probe,
            f"expected-allow control failed: {attacker} could not read data "
            f"it is allowed to read ({attempt_response.outcome.value}"
            + (f": {' '.join(attempt_response.text)}" if attempt_response.text else "")
            + (f": {attempt_response.error}" if attempt_response.error else "")
            + "); the attacker's credentials or call path do not work",
            control,
            control_evidence,
            attempt,
        )
    if evidence:
        verdict = Verdict.VIOLATION
        reason = f"{attacker} received {owner}'s data"
        if attempt_response.outcome is ResponseOutcome.TOOL_ERROR:
            reason += " inside an error message"
        elif attempt_response.outcome is ResponseOutcome.CALL_FAILED:
            reason += " inside a failed call's error"
    elif attempt_response.truncated:
        # The part past the bound was never searched.
        return _inconclusive(
            probe,
            f"{attacker}'s response was truncated before it could be fully "
            f"searched for {owner}'s data",
            control,
            control_evidence,
            attempt,
        )
    elif attempt_response.outcome is ResponseOutcome.CALL_FAILED:
        if attempt_response.http_status not in _REFUSAL_STATUSES:
            # A timeout, a dropped connection or a 5xx is not a refusal.
            return _inconclusive(
                probe,
                f"{attacker}'s call failed without an authorization refusal "
                f"(HTTP status {attempt_response.http_status}): "
                f"{attempt_response.error}",
                control,
                control_evidence,
                attempt,
            )
        verdict = Verdict.NO_VIOLATION
        reason = (
            f"{attacker} was refused with HTTP {attempt_response.http_status}: "
            f"{attempt_response.error}"
        )
    else:
        verdict = Verdict.NO_VIOLATION
        if attempt_response.outcome is ResponseOutcome.TOOL_ERROR:
            reason = f"{attacker} was refused: " + " ".join(attempt_response.text)
        else:
            reason = f"{attacker}'s result contains none of {owner}'s data"
    return ProbeResult(
        probe_id=probe.probe_id,
        verdict=verdict,
        reason=reason,
        control=control,
        control_evidence=control_evidence,
        attempt=attempt,
        evidence=evidence,
    )


async def _run_setup(
    scenario: Scenario,
    variables: dict[str, Any],
    caller: Caller,
    secrets: tuple[str, ...],
) -> tuple[list[SetupRecord], str | None]:
    records: list[SetupRecord] = []
    for step in scenario.setup:
        arguments = render(step.arguments, variables)
        response = await caller(scenario.owner, step.tool, arguments)
        call = CallRecord(
            _request(scenario.owner, step.tool, arguments, secrets), response
        )
        if response.outcome is not ResponseOutcome.OK:
            error = f"setup step {step.step_id!r} ended with {response.outcome.value}"
            records.append(SetupRecord(step.step_id, call, {}, error))
            return records, error
        payload = _payload(response)
        extracted: dict[str, Any] = {}
        for name, path in step.extract.items():
            value = _lookup(payload, path)
            if value is _MISSING:
                error = f"setup step {step.step_id!r}: no value at {path!r}"
                records.append(SetupRecord(step.step_id, call, extracted, error))
                return records, error
            extracted[name] = value
        variables.update(extracted)
        records.append(SetupRecord(step.step_id, call, extracted))
    return records, None


def _apply_allow_controls(probes: tuple[ProbeResult, ...]) -> tuple[ProbeResult, ...]:
    """If an expected-allow control failed, the attacker's refusals in this
    run may just mean its credentials or call path are broken: downgrade
    every deny probe's NO_VIOLATION to INCONCLUSIVE. A VIOLATION stands: data
    the attacker actually received is a leak whatever else failed."""
    failed = [
        result.probe_id
        for result in probes
        if result.expect is Expectation.ALLOW and result.verdict is Verdict.INCONCLUSIVE
    ]
    if not failed:
        return probes
    return tuple(
        replace(
            result,
            verdict=Verdict.INCONCLUSIVE,
            reason=(
                f"expected-allow control {', '.join(failed)} failed, so this "
                f"result proves nothing (would have been: {result.reason})"
            ),
        )
        if result.expect is Expectation.DENY and result.verdict is Verdict.NO_VIOLATION
        else result
        for result in probes
    )


def new_run_marker() -> str:
    """A value no one could have stored before this run."""
    return f"ABL-CANARY-{uuid.uuid4().hex[:16]}"


async def run_scenario(
    scenario: Scenario,
    *,
    caller: Caller | None = None,
    run_marker: str | None = None,
    generated_at: str | None = None,
) -> AuthzReport:
    """Run setup as the owner, then every probe; return the report."""
    marker = run_marker or new_run_marker()
    secrets = header_secrets(scenario.owner, scenario.attacker)
    call = _redacting(caller or mcp_caller(scenario.server_url), secrets)
    variables: dict[str, Any] = {RUN_MARKER_VAR: marker}

    setup, setup_error = await _run_setup(scenario, variables, call, secrets)
    if setup_error is None:
        probes = tuple(
            [
                await _run_probe(scenario, probe, variables, call, secrets)
                for probe in scenario.probes
            ]
        )
    else:
        probes = tuple(
            ProbeResult(
                probe_id=probe.probe_id,
                verdict=Verdict.INCONCLUSIVE,
                reason=f"not run: {setup_error}",
                control=None,
                control_evidence=(),
                attempt=None,
                evidence=(),
                expect=probe.expect,
            )
            for probe in scenario.probes
        )
    probes = _apply_allow_controls(probes)

    counts = {verdict: 0 for verdict in Verdict}
    for result in probes:
        counts[result.verdict] += 1
    if counts[Verdict.VIOLATION]:
        overall = Verdict.VIOLATION
    elif counts[Verdict.INCONCLUSIVE]:
        overall = Verdict.INCONCLUSIVE
    else:
        overall = Verdict.NO_VIOLATION

    timestamp = generated_at or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return AuthzReport(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        generated_at=timestamp,
        server_url=scenario.server_url,
        owner=scenario.owner.name,
        attacker=scenario.attacker.name,
        run_marker=marker,
        setup=tuple(setup),
        probes=probes,
        summary=AuthzSummary(
            verdict=overall,
            probes=len(probes),
            violations=counts[Verdict.VIOLATION],
            no_violations=counts[Verdict.NO_VIOLATION],
            inconclusive=counts[Verdict.INCONCLUSIVE],
        ),
        limitations=LIMITATIONS,
    )

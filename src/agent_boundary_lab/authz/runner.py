"""Run an A/B cross-identity authorization scenario against an MCP server.

The owner (A) plants data that carries a fresh per-run marker. For each probe,
the owner first makes the call itself (positive control: the probe can reach
the data at all), then the attacker (B) makes the same call. B seeing A's
marker or field value is a VIOLATION; a refusal, an error or an empty result is
NO_VIOLATION; anything that makes the comparison meaningless is INCONCLUSIVE.
"""

import json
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
    "A header value (or a token part of at least 6 characters) that a server "
    "echoes is replaced with [REDACTED]; shorter fragments are not.",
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


def mcp_caller(url: str) -> Caller:
    """A Caller that opens one Streamable HTTP MCP session per call."""

    async def call(
        identity: Identity, tool: str, arguments: dict[str, Any]
    ) -> RawResponse:
        # The SDK reports a 401/403 as a generic protocol error, so the status
        # is captured here; it separates an HTTP refusal from a network fault.
        statuses: list[int] = []

        async def record_status(response: httpx2.Response) -> None:
            if not 200 <= response.status_code < 300:
                statuses.append(response.status_code)

        try:
            async with httpx2.AsyncClient(
                headers=identity.headers,
                timeout=CALL_TIMEOUT_SECONDS,
                event_hooks={"response": [record_status]},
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
                http_status=statuses[-1] if statuses else None,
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


def header_secrets(*identities: Identity) -> tuple[str, ...]:
    """Header values to scrub from everything recorded: each whole value and,
    for values like ``Bearer <token>``, each part long enough to be a secret."""
    secrets: set[str] = set()
    for identity in identities:
        for value in identity.headers.values():
            secrets.add(value)
            secrets.update(
                part
                for part in value.split()
                if len(part) >= _MIN_SECRET_PART and part.lower() not in _AUTH_SCHEMES
            )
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
    that quotes the owner's data is still a leak."""
    if response.outcome is ResponseOutcome.CALL_FAILED:
        return ()
    evidence: list[EvidenceItem] = []
    haystacks = [(f"text[{index}]", text) for index, text in enumerate(response.text)]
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
    arguments = render(probe.arguments, variables)
    markers = tuple(render(marker, variables) for marker in probe.detect.markers)
    fields = {
        path: str(render(value, variables))
        for path, value in probe.detect.fields.items()
    }

    # A server may quote its arguments back (in a result or a refusal). A
    # detection value that is already in the request cannot tell an echo from
    # a leak, whether it is a marker or a field value.
    sent = json.dumps(arguments, ensure_ascii=False)
    echoed = [marker for marker in markers if marker in sent]
    echoed += [f"{path}={value}" for path, value in fields.items() if value in sent]
    if echoed:
        return _inconclusive(
            probe,
            f"the probe request itself contains detection value {echoed[0]!r}; "
            "an echo would look like a leak, so the probe cannot be judged",
        )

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
    if evidence:
        verdict = Verdict.VIOLATION
        reason = f"{attacker} received {owner}'s data"
        if attempt_response.outcome is ResponseOutcome.TOOL_ERROR:
            reason += " inside an error message"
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
            )
            for probe in scenario.probes
        )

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

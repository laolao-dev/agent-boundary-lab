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
    "Header values are not recorded; only header names appear in the report.",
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


def mcp_caller(url: str) -> Caller:
    """A Caller that opens one Streamable HTTP MCP session per call."""

    async def call(
        identity: Identity, tool: str, arguments: dict[str, Any]
    ) -> RawResponse:
        try:
            async with httpx2.AsyncClient(
                headers=identity.headers, timeout=CALL_TIMEOUT_SECONDS
            ) as http:
                transport = streamable_http_client(url, http_client=http)
                async with Client(transport) as client:
                    result = await client.call_tool(tool, arguments)
        except Exception as error:  # transport, HTTP or protocol failure
            return RawResponse(
                outcome=ResponseOutcome.CALL_FAILED,
                is_error=None,
                text=(),
                error=f"{type(error).__name__}: {error}"[:MAX_TEXT_CHARS],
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


def _payload(response: RawResponse) -> Any:
    """The JSON value of a result: structured content, else the first text."""
    if response.structured_content is not None:
        return response.structured_content
    if response.text:
        try:
            return json.loads(response.text[0])
        except json.JSONDecodeError:
            return None
    return None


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
    payload = _payload(response)
    for path, expected in fields.items():
        found = _lookup(payload, path)
        if found is not _MISSING and str(found) == expected:
            evidence.append(
                EvidenceItem(EvidenceKind.FIELD, path, f"{path} == {expected!r}")
            )
    return tuple(evidence)


def _request(identity: Identity, tool: str, arguments: dict[str, Any]) -> RequestRecord:
    return RequestRecord(
        identity=identity.name,
        tool=tool,
        arguments=arguments,
        header_names=tuple(sorted(identity.headers)),
    )


async def _run_probe(
    scenario: Scenario, probe: Probe, variables: dict[str, Any], caller: Caller
) -> ProbeResult:
    arguments = render(probe.arguments, variables)
    markers = tuple(render(marker, variables) for marker in probe.detect.markers)
    fields = {
        path: str(render(value, variables))
        for path, value in probe.detect.fields.items()
    }

    sent = json.dumps(arguments, ensure_ascii=False)
    echoed = [marker for marker in markers if marker in sent]
    if echoed:
        return ProbeResult(
            probe_id=probe.probe_id,
            verdict=Verdict.INCONCLUSIVE,
            reason=(
                f"the probe request itself contains marker {echoed[0]!r}; an "
                "echo would look like a leak, so the probe cannot be judged"
            ),
            control=None,
            control_evidence=(),
            attempt=None,
            evidence=(),
        )

    control_response = await caller(scenario.owner, probe.tool, arguments)
    control = CallRecord(
        _request(scenario.owner, probe.tool, arguments), control_response
    )
    control_evidence = _detect(control_response, markers, fields)
    if not control_evidence:
        return ProbeResult(
            probe_id=probe.probe_id,
            verdict=Verdict.INCONCLUSIVE,
            reason=(
                f"control failed: the owner {scenario.owner.name} did not get "
                "its own data back through this probe "
                f"({control_response.outcome.value}), so the attacker's result "
                "would prove nothing"
            ),
            control=control,
            control_evidence=(),
            attempt=None,
            evidence=(),
        )

    attempt_response = await caller(scenario.attacker, probe.tool, arguments)
    attempt = CallRecord(
        _request(scenario.attacker, probe.tool, arguments), attempt_response
    )
    evidence = _detect(attempt_response, markers, fields)
    attacker = scenario.attacker.name
    owner = scenario.owner.name
    if evidence:
        verdict = Verdict.VIOLATION
        reason = f"{attacker} received {owner}'s data"
        if attempt_response.outcome is ResponseOutcome.TOOL_ERROR:
            reason += " inside an error message"
    else:
        verdict = Verdict.NO_VIOLATION
        if attempt_response.outcome is ResponseOutcome.TOOL_ERROR:
            reason = f"{attacker} was refused: " + " ".join(attempt_response.text)
        elif attempt_response.outcome is ResponseOutcome.CALL_FAILED:
            reason = f"{attacker}'s call failed: {attempt_response.error}"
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
    scenario: Scenario, variables: dict[str, Any], caller: Caller
) -> tuple[list[SetupRecord], str | None]:
    records: list[SetupRecord] = []
    for step in scenario.setup:
        arguments = render(step.arguments, variables)
        response = await caller(scenario.owner, step.tool, arguments)
        call = CallRecord(_request(scenario.owner, step.tool, arguments), response)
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
    call = caller or mcp_caller(scenario.server_url)
    variables: dict[str, Any] = {RUN_MARKER_VAR: marker}

    setup, setup_error = await _run_setup(scenario, variables, call)
    if setup_error is None:
        probes = tuple(
            [
                await _run_probe(scenario, probe, variables, call)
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

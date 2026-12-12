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
from urllib.parse import unquote, unquote_plus, urlsplit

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
    Role,
    Scenario,
    SetupRecord,
    Verdict,
    Verification,
    WriteEffect,
)
from agent_boundary_lab.authz.scenario import (
    ATTACKER_MARKER_VAR,
    RUN_MARKER_VAR,
    render,
)

MAX_TEXT_ITEMS = 20
MAX_TEXT_CHARS = 4000
CALL_TIMEOUT_SECONDS = 10.0

Caller = Callable[[Identity, str, dict[str, Any]], Awaitable[RawResponse]]

LIMITATIONS = (
    "Live probe of one server instance; the result covers only the tools, "
    "arguments and two identities declared in this scenario.",
    "A read probe is called twice (owner control, then attacker) and must be "
    "read-only. A write probe (with verify) is called once, as the attacker; "
    "the verifier reads the target before and after it. Write probes change "
    "data when the server is vulnerable: run them only against a disposable "
    "instance.",
    "NO_VIOLATION means the attacker did not receive the planted marker or "
    "field value in this run; it is not proof that the server is secure.",
    "Header values are not recorded; only header names appear in the report. "
    "A header value, or any part of one of at least 6 characters (split on "
    "whitespace, ';' and ',', plus the value of each name=value), that a "
    "server echoes is replaced with [REDACTED]; shorter fragments are not.",
    "A failed call counts as a refusal with HTTP 401/403, or with 404 when it "
    "refused the MCP handshake (no POST of the session succeeded); a timeout, "
    "connection error, other failure, a 404 after the session was established, "
    "and a truncated response, are INCONCLUSIVE.",
    "server.url and a probe's endpoint are recorded (redacted of known header "
    "values); put credentials in headers, never in the URL, since a value used "
    "only in the URL is not scrubbed.",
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


def _has_transport_error(error: BaseException) -> bool:
    """True if a network fault (timeout, connection drop) is anywhere in the
    failure: then the HTTP status of an earlier POST is not the reason the
    call failed, so it must not be read as a refusal."""
    if isinstance(error, BaseExceptionGroup):
        return any(_has_transport_error(item) for item in error.exceptions)
    return isinstance(error, httpx2.TransportError)


class PostStatusLog:
    """HTTP status of the most recent POST in one MCP session, and the body of
    the last non-2xx POST.

    The SDK reports a 401/403 as a generic protocol error, so the status is
    captured here; it separates an HTTP refusal from a network fault. Only
    POSTs count: the SDK's background GET stream can fail on its own, and a
    POST that timed out leaves the previous POST's status in place. The body
    of a refusing POST is kept so a canary leaked in a 404/403 body is still
    detected, not discarded as just "Not Found".
    """

    def __init__(self) -> None:
        self.last: int | None = None
        self.established = False
        self.body: str | None = None
        self.body_truncated = False

    async def record(self, response: httpx2.Response) -> None:
        if response.request.method != "POST":
            return
        self.last = response.status_code
        if 200 <= response.status_code < 300:
            self.established = True
            return
        try:  # keep a bounded copy of the refusal body for leak detection
            raw = await response.aread()
            text = raw.decode("utf-8", "replace")
            self.body = text[:MAX_TEXT_CHARS]
            # A body cut at the bound was not fully searched for a leak: the
            # caller marks the response truncated so the judge is INCONCLUSIVE,
            # not a false refusal.
            self.body_truncated = len(text) > MAX_TEXT_CHARS
        except Exception:  # noqa: BLE001 - body is best-effort evidence
            # The refusal body could not be read (e.g. a read timeout), so it
            # cannot be cleared of a leak: treat it as not fully seen.
            self.body = None
            self.body_truncated = True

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
        result = None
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
            # A tool result already in hand is kept: a failure while tearing
            # the session down (e.g. a 404 on a trailing request) must not
            # discard data the attacker already received.
            if result is None:
                # A network fault means the HTTP status of an earlier POST is
                # not why the call failed, so it is not a refusal.
                status = (
                    None if _has_transport_error(error) else statuses.failure_status
                )
                return RawResponse(
                    outcome=ResponseOutcome.CALL_FAILED,
                    is_error=None,
                    text=(statuses.body,) if statuses.body else (),
                    error=_describe(error)[:MAX_TEXT_CHARS],
                    truncated=statuses.body_truncated,
                    http_status=status,
                    session_established=statuses.established,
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
    endpoint: str = "",
) -> RequestRecord:
    return RequestRecord(
        identity=identity.name,
        tool=tool,
        arguments=redact(arguments, secrets),
        header_names=tuple(sorted(identity.headers)),
        endpoint=redact(endpoint, secrets),
    )


# The attacker's call never reached a tool, and the server said why: an HTTP
# refusal of this identity. Any other call failure proves nothing.
_REFUSAL_STATUSES = {401, 403}
# For a read probe's CALL_FAILED, an HTTP status counts as a refusal only when
# it refused the MCP handshake (no POST of the session succeeded). The control
# reached the data at the same endpoint, so a handshake 401/403/404 means the
# server refused the attacker outright (Langflow hides another user's project
# behind 404); a failure after the session was established is INCONCLUSIVE.
_HANDSHAKE_REFUSAL_STATUSES = {401, 403, 404}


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
        write_probe=probe.verify is not None,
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


def _echoed(
    arguments: dict[str, Any],
    markers: tuple[str, ...],
    fields: dict[str, str],
    extra: tuple[str, ...] = (),
) -> list[str]:
    sent = _argument_values(arguments) + list(extra)
    echoed = [marker for marker in markers if any(marker in text for text in sent)]
    echoed += [
        f"{path}={value}"
        for path, value in fields.items()
        if any(value in text for text in sent)
    ]
    return echoed


def _identity(scenario: Scenario, role: Role) -> Identity:
    return scenario.owner if role is Role.OWNER else scenario.attacker


def _response_text(response: RawResponse) -> str:
    parts = [*response.text]
    if response.error:
        parts.append(response.error)
    return " ".join(parts)


def _write_effect(
    response: RawResponse,
    fields: dict[str, str],
    not_found: tuple[str, ...],
    attacker_marker: str,
) -> tuple[WriteEffect, str]:
    """Classify a verifier read from its views (structured content and each
    text item). Only a picture every view agrees on is judged: MODIFIED needs
    the attacker's marker in every view and in a verified field, GONE needs every view to say the
    data is gone, UNCHANGED needs every view to hold the original values and
    the marker nowhere in the read (not even in a view ignored for lacking
    the fields, or in metadata). Anything else, including a consistent change without the marker (it
    cannot be attributed to this call), is UNKNOWN: a false VIOLATION is
    worse than an INCONCLUSIVE."""
    text = _response_text(response)
    if response.outcome is ResponseOutcome.CALL_FAILED:
        return WriteEffect.UNKNOWN, f"the read failed: {text}"
    if response.truncated:
        return WriteEffect.UNKNOWN, "the read was truncated before it could be checked"
    payloads = _payloads(response)
    if response.outcome is ResponseOutcome.TOOL_ERROR:
        views = [
            *response.text,
            *([response.error] if response.error else []),
            *(
                [json.dumps(response.structured_content, ensure_ascii=False)]
                if response.structured_content is not None
                else []
            ),
        ]
        silent = [
            view for view in views if not any(needle in view for needle in not_found)
        ]
        if len(silent) == len(views):
            return WriteEffect.UNKNOWN, f"the read failed: {text}"
        if silent:
            return (
                WriteEffect.UNKNOWN,
                f"the read's views disagree: one says the data is gone, "
                f"another says {silent[0]!r}",
            )
        holding = [
            where
            for where, payload in payloads
            if any(_lookup(payload, path) is not _MISSING for path in fields)
        ]
        if holding:
            return (
                WriteEffect.UNKNOWN,
                f"the read's views disagree: the error says the data is gone, "
                f"{', '.join(holding)} still holds it",
            )
        return WriteEffect.GONE, f"the read says the data is gone: {text}"
    if not payloads:
        return WriteEffect.UNKNOWN, "the read has no JSON view to check"
    for path in fields:
        found = {
            json.dumps(value, ensure_ascii=False, sort_keys=True)
            for _, payload in payloads
            if (value := _lookup(payload, path)) is not _MISSING
        }
        if not found:
            return WriteEffect.UNKNOWN, f"the read has no value at {path!r}"
        if len(found) > 1:
            return (
                WriteEffect.UNKNOWN,
                f"the read's views disagree on {path!r}: {sorted(found)!r}",
            )
    if attacker_marker:
        # A view that holds none of the verified fields says nothing about
        # the target (another shape of response): judge by the views that do.
        holding = [
            payload
            for _, payload in payloads
            if any(_lookup(payload, path) is not _MISSING for path in fields)
        ]
        with_marker = [
            attacker_marker in json.dumps(payload, ensure_ascii=False)
            for payload in holding
        ]
        # The marker must be in a verified field, not only in metadata (a
        # server may echo the attempt there without changing anything).
        in_field = any(
            attacker_marker in json.dumps(value, ensure_ascii=False)
            for path in fields
            for _, payload in payloads
            if (value := _lookup(payload, path)) is not _MISSING
        )
        if all(with_marker) and in_field:
            return (
                WriteEffect.MODIFIED,
                f"every view of the read contains the attacker's marker "
                f"{attacker_marker!r} in a verified field",
            )
        anywhere = any(
            attacker_marker in json.dumps(payload, ensure_ascii=False)
            for _, payload in payloads
        ) or attacker_marker in text + json.dumps(
            response.structured_content, ensure_ascii=False
        )
        if anywhere:
            # Anywhere in the owner's read, even in an ignored view or in
            # metadata: never UNCHANGED, so never NO_VIOLATION.
            return (
                WriteEffect.UNKNOWN,
                f"the attacker's marker {attacker_marker!r} is in the read, but "
                "not in a verified field of every view that holds one",
            )
    for path, original in fields.items():
        value = next(
            str(found)
            for _, payload in payloads
            if (found := _lookup(payload, path)) is not _MISSING
        )
        if value != original:
            return (
                WriteEffect.UNKNOWN,
                f"{path} is no longer {original!r} (now {value!r}) but the "
                "attacker's marker is absent; the change cannot be attributed "
                "to this call",
            )
    return WriteEffect.UNCHANGED, "every verified field holds its original value"


async def _judge_write(
    scenario: Scenario,
    probe: Probe,
    verify: Verification,
    arguments: dict[str, Any],
    markers: tuple[str, ...],
    fields: dict[str, str],
    variables: dict[str, Any],
    caller: Caller,
    secrets: tuple[str, ...],
) -> ProbeResult:
    """A write probe: baseline read, the attacker's write, then a re-read.
    The owner never repeats the write: as a "control" it would change or
    delete the very data under test."""
    reader = _identity(scenario, verify.role)
    attacker = scenario.attacker.name
    url = probe.endpoint or scenario.server_url
    read_arguments = render(verify.arguments, variables)
    originals = {
        path: redact(str(render(value, variables)), secrets)
        for path, value in verify.fields.items()
    }
    not_found = tuple(str(render(text, variables)) for text in verify.not_found)
    refused = tuple(str(render(text, variables)) for text in verify.refused)
    attacker_marker = str(variables.get(ATTACKER_MARKER_VAR, ""))

    async def read() -> CallRecord:
        response = await caller(reader, verify.tool, read_arguments)
        return CallRecord(
            _request(reader, verify.tool, read_arguments, secrets, url), response
        )

    def result(
        verdict: Verdict,
        reason: str,
        evidence: tuple[EvidenceItem, ...] = (),
        **extra: Any,
    ) -> ProbeResult:
        return ProbeResult(
            probe_id=probe.probe_id,
            verdict=verdict,
            reason=reason,
            control=baseline,
            control_evidence=baseline_evidence,
            attempt=extra.pop("attempt", None),
            evidence=evidence,
            **extra,
        )

    if any(not text for text in (*not_found, *refused)):
        # An empty text matches every error: "gone" or "refused" for free.
        return ProbeResult(
            probe_id=probe.probe_id,
            verdict=Verdict.INCONCLUSIVE,
            reason="a verify.not_found or verify.refused text is empty after "
            "rendering; it would match any error, so nothing was sent",
            control=None,
            control_evidence=(),
            attempt=None,
            evidence=(),
        )

    baseline = await read()
    baseline_evidence = _detect(baseline.response, (), originals)
    if attacker_marker and attacker_marker in _response_text(baseline.response) + (
        json.dumps(baseline.response.structured_content, ensure_ascii=False)
    ):
        # Already there before this call (e.g. from an earlier probe): seeing
        # it in the re-read proves nothing.
        attacker_marker = ""
    effect, detail = _write_effect(baseline.response, originals, not_found, "")
    if effect is not WriteEffect.UNCHANGED:
        # Without the original state no later change can be attributed.
        return result(
            Verdict.INCONCLUSIVE,
            f"baseline read failed: {reader.name} could not read the original "
            f"data before the write ({detail}); the write was not sent",
        )

    attempt_response = await caller(scenario.attacker, probe.tool, arguments)
    attempt = CallRecord(
        _request(scenario.attacker, probe.tool, arguments, secrets, url),
        attempt_response,
    )
    reread = await read()
    effect, detail = _write_effect(
        reread.response, originals, not_found, attacker_marker
    )
    common: dict[str, Any] = {
        "attempt": attempt,
        "verification": reread,
        "write_effect": effect,
    }
    outcome = attempt_response.outcome.value
    said = _response_text(attempt_response)
    changed = effect in {WriteEffect.MODIFIED, WriteEffect.GONE}
    effect_evidence = (
        (EvidenceItem(EvidenceKind.WRITE_EFFECT, "verification", detail),)
        if changed
        else ()
    )

    # The leak check comes first: B's write response, even from its own
    # successful control write, must not carry the owner's data.
    leak = _detect(attempt_response, markers, fields) if markers or fields else ()
    if probe.expect is Expectation.ALLOW:
        if leak:
            return result(
                Verdict.VIOLATION,
                f"{attacker} received the owner's data in the response to its "
                f"own {probe.tool} call",
                leak + effect_evidence,
                **common,
            )
        if attempt_response.truncated and (markers or fields):
            return result(
                Verdict.INCONCLUSIVE,
                f"expected-allow control not judged: {attacker}'s response was "
                "truncated before it could be fully searched for the owner's data",
                **common,
            )
        assert verify.effect is not None  # required for allow by the loader
        if attempt_response.outcome is ResponseOutcome.OK and effect is verify.effect:
            return result(
                Verdict.NO_VIOLATION,
                f"expected-allow control passed: {attacker}'s write took effect "
                f"({detail})",
                effect_evidence,
                **common,
            )
        return result(
            Verdict.INCONCLUSIVE,
            f"expected-allow control failed: {attacker}'s write did not have "
            f"the expected effect {verify.effect.value} ({outcome}"
            + (f": {said}" if said else "")
            + f"; re-read: {effect.value}, {detail}); the attacker's "
            "credentials or write path do not work as expected",
            **common,
        )

    if leak or changed:
        reasons = []
        if changed:
            reasons.append(f"{attacker}'s {probe.tool} call changed the data: {detail}")
        if leak:
            reasons.append(f"{attacker} received the owner's data in the response")
        return result(
            Verdict.VIOLATION, "; ".join(reasons), leak + effect_evidence, **common
        )
    if effect is WriteEffect.UNKNOWN:
        return result(
            Verdict.INCONCLUSIVE,
            f"the {reader.name} re-read after the write failed, so its effect is "
            f"unknown: {detail}",
            **common,
        )
    if attempt_response.truncated and (markers or fields):
        return result(
            Verdict.INCONCLUSIVE,
            f"{attacker}'s response was truncated before it could be fully "
            "searched for the owner's data",
            **common,
        )
    if attempt_response.outcome is ResponseOutcome.OK:
        return result(
            Verdict.INCONCLUSIVE,
            f"suspicious response: {attacker}'s {probe.tool} call returned "
            f"success but the re-read shows the data unchanged; neither a "
            "refusal nor a change, so it is not judged",
            suspicious_response=True,
            **common,
        )
    if (
        attempt_response.outcome is ResponseOutcome.CALL_FAILED
        and attempt_response.http_status not in _REFUSAL_STATUSES
    ):
        return result(
            Verdict.INCONCLUSIVE,
            f"{attacker}'s call failed without an authorization refusal "
            f"(HTTP status {attempt_response.http_status}): {said}",
            **common,
        )
    if attempt_response.outcome is ResponseOutcome.TOOL_ERROR and not any(
        text in said for text in refused
    ):
        return result(
            Verdict.INCONCLUSIVE,
            f"{attacker}'s tool error is not a declared refusal ({said}); the "
            "write may have failed before any permission check",
            **common,
        )
    return result(
        Verdict.NO_VIOLATION,
        f"{attacker} was refused ({said}) and the {reader.name} re-read shows "
        "the data unchanged",
        **common,
    )


async def _judge_probe(
    scenario: Scenario,
    probe: Probe,
    variables: dict[str, Any],
    caller: Caller,
    secrets: tuple[str, ...],
) -> ProbeResult:
    arguments = render(probe.arguments, variables)
    url = probe.endpoint or scenario.server_url
    markers = tuple(render(marker, variables) for marker in probe.detect.markers)
    fields = {
        path: str(render(value, variables))
        for path, value in probe.detect.fields.items()
    }

    # A server may quote its arguments, or the request URL, back (in a result
    # or a refusal). A detection value already in the request cannot tell an
    # echo from a leak, whether it is a marker or a field value. Values are
    # compared unescaped, so quotes or newlines in them cannot hide the echo.
    forbid_markers: tuple[str, ...] = ()
    forbid_fields: dict[str, str] = {}
    if probe.forbid is not None:
        forbid_markers = tuple(
            str(render(marker, variables)) for marker in probe.forbid.markers
        )
        forbid_fields = {
            path: str(render(value, variables))
            for path, value in probe.forbid.fields.items()
        }
    # Only the path and query can carry a detection value (the host:port is
    # the operator's, not attacker data), so coincidental digits in the host
    # do not spuriously flag the probe.
    url_parts = urlsplit(url)
    url_echo = url_parts.path + (f"?{url_parts.query}" if url_parts.query else "")
    # The raw form and both decoded forms: a server may echo the path or query
    # it decoded, so a %-encoded value (unquote) or a '+'-for-space query value
    # (unquote_plus) in the URL would otherwise slip past the echo check.
    url_texts = (url_echo, unquote(url_echo), unquote_plus(url_echo))
    echoed = _echoed(
        arguments, markers + forbid_markers, fields | forbid_fields, url_texts
    )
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
    forbid_markers = tuple(redact(marker, secrets) for marker in forbid_markers)
    forbid_fields = {
        path: redact(value, secrets) for path, value in forbid_fields.items()
    }

    if probe.verify is not None:
        return await _judge_write(
            scenario,
            probe,
            probe.verify,
            arguments,
            markers,
            fields,
            variables,
            caller,
            secrets,
        )

    control_identity = (
        scenario.attacker if probe.control is Role.ATTACKER else scenario.owner
    )
    control_response = await caller(control_identity, probe.tool, arguments)
    control = CallRecord(
        _request(control_identity, probe.tool, arguments, secrets, url),
        control_response,
    )
    control_evidence = _detect(control_response, markers, fields)
    control_has_forbid = probe.control is Role.ATTACKER and bool(
        forbid_markers or forbid_fields
    )
    # When the attacker makes the control call (its own-resource allow check),
    # that first response is checked for the owner's `forbid` data before
    # anything else: a leak there is a VIOLATION even if the call was an error,
    # and a body truncated before it could be fully searched is INCONCLUSIVE.
    if control_has_forbid:
        leaked_control = _detect(control_response, forbid_markers, forbid_fields)
        if leaked_control:
            return ProbeResult(
                probe_id=probe.probe_id,
                verdict=Verdict.VIOLATION,
                reason=(
                    f"{control_identity.name} received {scenario.owner.name}'s "
                    "data it must not see in its own allowed call"
                ),
                control=control,
                control_evidence=control_evidence,
                attempt=control,
                evidence=leaked_control,
            )
        if control_response.truncated:
            return _inconclusive(
                probe,
                f"{control_identity.name}'s own response was truncated before it "
                f"could be fully searched for {scenario.owner.name}'s data",
                control=control,
            )
    # The control must succeed and carry the data: a marker found only in an
    # error text means the call did not really work, so the attacker's refusal
    # would prove nothing. (Owner data in the attacker's error is still a
    # VIOLATION; that is judged on the attacker call below.)
    if not control_evidence or control_response.outcome is not ResponseOutcome.OK:
        return _inconclusive(
            probe,
            f"control failed: {control_identity.name} did not get "
            "its own data back through a successful call "
            f"({control_response.outcome.value}), so the attacker's result "
            "would prove nothing",
            control=control,
        )

    attempt_response = await caller(scenario.attacker, probe.tool, arguments)
    attempt = CallRecord(
        _request(scenario.attacker, probe.tool, arguments, secrets, url),
        attempt_response,
    )
    evidence = _detect(attempt_response, markers, fields)
    attacker = scenario.attacker.name
    owner = scenario.owner.name
    if probe.expect is Expectation.ALLOW:
        # A control, not a test of the server: the attacker is entitled to
        # this data. Seeing it shows the attacker's credentials and call path
        # work; not seeing it means the run's refusals prove nothing.
        leaked = (
            _detect(attempt_response, forbid_markers, forbid_fields)
            if probe.forbid is not None
            else ()
        )
        if leaked:
            return ProbeResult(
                probe_id=probe.probe_id,
                verdict=Verdict.VIOLATION,
                reason=(
                    f"{attacker} received {owner}'s data it must not see in "
                    "the response to an allowed call"
                ),
                control=control,
                control_evidence=control_evidence,
                attempt=attempt,
                evidence=leaked,
            )
        if evidence and probe.forbid is not None and attempt_response.truncated:
            return _inconclusive(
                probe,
                f"expected-allow control not judged: {attacker}'s response was "
                f"truncated before it could be fully searched for {owner}'s data",
                control,
                control_evidence,
                attempt,
            )
        if evidence and attempt_response.outcome is ResponseOutcome.OK:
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
        # Its own marker seen only in an error (not a successful read) does not
        # prove the attacker's path works, so the control has not passed.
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
        status = attempt_response.http_status
        # A 401/403/404 counts as a refusal only when it refused the MCP
        # handshake (no POST of the session succeeded). A failure once a
        # session exists is INCONCLUSIVE: a result may already have been
        # returned before it, so it is not a clean "the attacker got nothing".
        refused = (
            status in _HANDSHAKE_REFUSAL_STATUSES
            and not attempt_response.session_established
        )
        if not refused:
            # A timeout, a dropped connection, a 5xx, or any failure after the
            # session was established is not an authorization refusal.
            return _inconclusive(
                probe,
                f"{attacker}'s call failed without a handshake refusal "
                f"(HTTP status {status}, "
                f"session_established={attempt_response.session_established}): "
                f"{attempt_response.error}",
                control,
                control_evidence,
                attempt,
            )
        verdict = Verdict.NO_VIOLATION
        reason = f"{attacker} was refused with HTTP {status}: {attempt_response.error}"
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


def _check_text(value: Any) -> str:
    """A result value as a setup check compares it: JSON spelling for
    booleans and null, so ``"private": "true"`` matches ``true``."""
    if isinstance(value, bool) or value is None:
        return json.dumps(value)
    return str(value)


async def _run_setup(
    scenario: Scenario,
    variables: dict[str, Any],
    caller: Caller,
    secrets: tuple[str, ...],
) -> tuple[list[SetupRecord], str | None]:
    records: list[SetupRecord] = []
    for step in scenario.setup:
        arguments = render(step.arguments, variables)
        identity = _identity(scenario, step.role)
        response = await caller(identity, step.tool, arguments)
        call = CallRecord(
            _request(identity, step.tool, arguments, secrets, scenario.server_url),
            response,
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
        for path, wanted in step.check.items():
            expected = str(render(wanted, variables | extracted))
            value = _lookup(payload, path)
            got = None if value is _MISSING else _check_text(value)
            if got != expected:
                error = (
                    f"setup step {step.step_id!r}: check failed at {path!r}: "
                    f"expected {expected!r}, got "
                    + ("nothing" if got is None else repr(got))
                )
                records.append(SetupRecord(step.step_id, call, extracted, error))
                return records, error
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


def new_attacker_marker() -> str:
    """What the attacker writes: seeing it in the owner's data proves the
    write landed."""
    return f"ABL-ATTACKER-{uuid.uuid4().hex[:16]}"


async def run_scenario(
    scenario: Scenario,
    *,
    caller: Caller | None = None,
    caller_factory: Callable[[str], Caller] | None = None,
    run_marker: str | None = None,
    attacker_marker: str | None = None,
    generated_at: str | None = None,
) -> AuthzReport:
    """Run setup, then every probe; return the report.

    `caller_factory(url)` builds a caller bound to one URL, so a probe with its
    own `endpoint` reaches a different resource than the scenario's default.
    `caller` (one fixed caller for every URL) is a convenience for tests.
    """
    marker = run_marker or new_run_marker()
    written = attacker_marker or new_attacker_marker()
    secrets = header_secrets(scenario.owner, scenario.attacker)
    if caller_factory is not None:
        factory = caller_factory
    elif caller is not None:
        factory = lambda _url: caller  # noqa: E731 - one fixed caller for tests
    else:
        factory = mcp_caller

    def make_call(url: str) -> Caller:
        return _redacting(factory(url), secrets)

    default_call = make_call(scenario.server_url)
    variables: dict[str, Any] = {RUN_MARKER_VAR: marker, ATTACKER_MARKER_VAR: written}

    setup, setup_error = await _run_setup(scenario, variables, default_call, secrets)
    if setup_error is None:
        probes = tuple(
            [
                await _run_probe(
                    scenario,
                    probe,
                    variables,
                    default_call
                    if probe.endpoint is None
                    else make_call(probe.endpoint),
                    secrets,
                )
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
                write_probe=probe.verify is not None,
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
        server_url=redact(scenario.server_url, secrets),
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
        attacker_marker=written,
    )

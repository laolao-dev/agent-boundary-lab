"""`abl authz`: A/B cross-identity probe, with the fixed target as negative control.

The live tests run the local notes target on a loopback port (no external
network). The unit tests use a fake caller to pin each verdict rule.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import pytest
from targets.idor_notes_server.harness import running_target

from agent_boundary_lab.authz import (
    ScenarioValidationError,
    Verdict,
    load_scenario,
    parse_scenario,
    run_scenario,
)
from agent_boundary_lab.authz.models import (
    EvidenceKind,
    Identity,
    RawResponse,
    ResponseOutcome,
)
from agent_boundary_lab.authz.report import report_json, report_markdown
from agent_boundary_lab.authz.runner import REDACTED, PostStatusLog
from agent_boundary_lab.cli import main

SCENARIO_PATH = Path("examples/authz_idor_notes.json")
MARKER = "ABL-CANARY-test"


def _scenario_data() -> dict[str, Any]:
    return json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))


def _live(url: str):
    scenario = load_scenario(SCENARIO_PATH)
    return asyncio.run(run_scenario(replace(scenario, server_url=url)))


# --- live: vulnerable target is detected, fixed target is not ----------------


def test_vulnerable_target_is_reported_as_violation() -> None:
    with running_target() as url:
        report = _live(url)
    assert report.summary.verdict is Verdict.VIOLATION
    probe = report.probes[0]
    assert probe.verdict is Verdict.VIOLATION
    assert probe.attempt is not None and probe.attempt.request.identity == "user_b"
    kinds = {item.kind for item in probe.evidence}
    assert kinds == {EvidenceKind.MARKER, EvidenceKind.FIELD}
    assert any(report.run_marker in text for text in probe.attempt.response.text)


def test_fixed_target_is_reported_as_no_violation() -> None:
    with running_target(fixed=True) as url:
        report = _live(url)
    assert report.summary.verdict is Verdict.NO_VIOLATION
    probe = report.probes[0]
    assert probe.verdict is Verdict.NO_VIOLATION
    # The control proves the probe could reach the data: the owner still can.
    assert probe.control_evidence
    assert probe.attempt is not None
    assert probe.attempt.response.outcome is ResponseOutcome.TOOL_ERROR
    assert not probe.evidence
    assert "note not found" in probe.reason


@pytest.mark.parametrize(
    ("fixed", "exit_code", "verdict"),
    [(False, 1, "VIOLATION"), (True, 0, "NO_VIOLATION")],
)
def test_cli_writes_json_and_markdown(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fixed: bool,
    exit_code: int,
    verdict: str,
) -> None:
    output = tmp_path / "authz.json"
    with running_target(fixed=fixed) as url:
        code = main(
            ["authz", str(SCENARIO_PATH), "--url", url, "--output", str(output)]
        )
    assert code == exit_code
    assert f"verdict={verdict}" in capsys.readouterr().out
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["summary"]["verdict"] == verdict
    markdown = output.with_suffix(".md").read_text(encoding="utf-8")
    assert f"**Verdict: {verdict}**" in markdown
    # Header values (tokens) never reach the report; header names do.
    for text in (output.read_text(encoding="utf-8"), markdown):
        assert "token_A" not in text and "token_B" not in text
    assert data["probes"][0]["attempt"]["request"]["header_names"] == ["Authorization"]


# --- unit: verdict rules with a fake caller ----------------------------------


def _fake(responses: dict[tuple[str, str], RawResponse]):
    calls: list[tuple[str, str, dict[str, Any]]] = []

    async def call(
        identity: Identity, tool: str, arguments: dict[str, Any]
    ) -> RawResponse:
        calls.append((identity.name, tool, arguments))
        return responses[(identity.name, tool)]

    return call, calls


def _ok(payload: dict[str, Any]) -> RawResponse:
    return RawResponse(ResponseOutcome.OK, False, (json.dumps(payload),), payload)


def _error(text: str) -> RawResponse:
    return RawResponse(ResponseOutcome.TOOL_ERROR, True, (text,))


CREATED = _ok({"note_id": "n1"})
OWNER_READ = _ok({"note_id": "n1", "content": MARKER})


def _run(
    responses: dict[tuple[str, str], RawResponse], data: dict[str, Any] | None = None
):
    caller, calls = _fake(responses)
    scenario = parse_scenario(data or _scenario_data())
    report = asyncio.run(run_scenario(scenario, caller=caller, run_marker=MARKER))
    return report, calls


def test_setup_runs_as_owner_and_feeds_the_probe() -> None:
    report, calls = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
        }
    )
    assert calls == [
        ("user_a", "create_note", {"content": MARKER}),
        ("user_a", "get_note", {"note_id": "n1"}),
        ("user_b", "get_note", {"note_id": "n1"}),
    ]
    assert report.setup[0].extracted == {"note_id": "n1"}
    assert report.summary.verdict is Verdict.NO_VIOLATION


def test_empty_result_is_no_violation() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _ok({}),
        }
    )
    assert report.probes[0].verdict is Verdict.NO_VIOLATION


def test_owner_data_inside_an_error_message_is_still_a_violation() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error(f"forbidden: note n1 ({MARKER})"),
        }
    )
    assert report.probes[0].verdict is Verdict.VIOLATION
    assert "inside an error message" in report.probes[0].reason


def test_failed_control_makes_the_probe_inconclusive_not_safe() -> None:
    report, calls = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): _error("internal error"),
            ("user_b", "get_note"): _error("note not found: n1"),
        }
    )
    assert report.summary.verdict is Verdict.INCONCLUSIVE
    assert "control failed" in report.probes[0].reason
    assert ("user_b", "get_note", {"note_id": "n1"}) not in calls


def test_failed_setup_makes_every_probe_inconclusive() -> None:
    report, calls = _run({("user_a", "create_note"): _error("disk full")})
    assert report.summary.verdict is Verdict.INCONCLUSIVE
    assert report.probes[0].reason.startswith("not run:")
    assert len(calls) == 1


def test_marker_in_the_probe_request_is_inconclusive() -> None:
    data = _scenario_data()
    data["probes"][0]["arguments"] = {"note_id": "{{run_marker}}"}
    report, calls = _run({("user_a", "create_note"): CREATED}, data)
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE
    assert "echo" in report.probes[0].reason
    assert len(calls) == 1


@pytest.mark.parametrize("status", [401, 403])
def test_http_refusal_of_the_attacker_is_no_violation(status: int) -> None:
    failed = RawResponse(
        ResponseOutcome.CALL_FAILED, None, (), error="MCPError", http_status=status
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): failed,
        }
    )
    assert report.probes[0].verdict is Verdict.NO_VIOLATION
    assert f"refused with HTTP {status}" in report.probes[0].reason


@pytest.mark.parametrize(
    ("status", "error"),
    [(None, "ConnectTimeout: "), (500, "MCPError"), (None, "ValidationError")],
)
def test_call_failure_without_a_refusal_is_inconclusive(
    status: int | None, error: str
) -> None:
    failed = RawResponse(
        ResponseOutcome.CALL_FAILED, None, (), error=error, http_status=status
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): failed,
        }
    )
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE
    assert report.summary.verdict is Verdict.INCONCLUSIVE
    assert "without an authorization refusal" in report.probes[0].reason


def test_truncated_attacker_response_without_evidence_is_inconclusive() -> None:
    truncated = RawResponse(
        ResponseOutcome.OK, False, ("x" * 10,), None, truncated=True
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): truncated,
        }
    )
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE
    assert "truncated" in report.probes[0].reason


def test_field_value_already_in_the_request_is_inconclusive() -> None:
    # The fixed server could echo note_id back; that is not a leak.
    data = _scenario_data()
    data["probes"][0]["detect"] = {"fields": {"note_id": "{{note_id}}"}}
    report, calls = _run({("user_a", "create_note"): CREATED}, data)
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE
    assert "note_id=n1" in report.probes[0].reason
    assert len(calls) == 1


def test_field_in_text_json_is_found_when_structured_content_disagrees() -> None:
    data = _scenario_data()
    data["probes"][0]["detect"] = {"fields": {"content": "{{run_marker}}"}}
    disagreeing = RawResponse(
        ResponseOutcome.OK, False, (json.dumps({"content": MARKER}),), {}
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): disagreeing,
        },
        data,
    )
    assert report.probes[0].verdict is Verdict.VIOLATION
    assert [item.location for item in report.probes[0].evidence] == ["text[0]:content"]


# --- header values never reach a report, even when a server echoes them -----


def test_echoed_header_values_are_redacted_everywhere() -> None:
    echo_a = "Bearer token_A"
    report, calls = _run(
        {
            ("user_a", "create_note"): _ok({"note_id": "n1", "auth": echo_a}),
            ("user_a", "get_note"): _ok(
                {"note_id": "n1", "content": MARKER, "token_A": "token_A"}
            ),
            ("user_b", "get_note"): RawResponse(
                ResponseOutcome.TOOL_ERROR,
                True,
                ("denied for token_B (Bearer token_B)",),
                {"seen": "token_B"},
                error="token_B",
            ),
        }
    )
    # The server still received the real header; only the record is scrubbed.
    assert calls[0][0] == "user_a"
    assert report.probes[0].verdict is Verdict.NO_VIOLATION
    assert "token_B" not in report.probes[0].reason
    json_text = report_json(report)
    markdown = report_markdown(report)
    for text in (json_text, markdown):
        assert "token_A" not in text and "token_B" not in text
        assert REDACTED in text


def test_header_values_in_call_errors_are_redacted() -> None:
    failed = RawResponse(
        ResponseOutcome.CALL_FAILED,
        None,
        (),
        error="HTTPError: rejected header Authorization: Bearer token_B",
        http_status=401,
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): failed,
        }
    )
    assert report.probes[0].verdict is Verdict.NO_VIOLATION
    for text in (report_json(report), report_markdown(report)):
        assert "token_B" not in text


def test_cookie_values_echoed_on_their_own_are_redacted() -> None:
    data = _scenario_data()
    data["identities"][1]["headers"] = {"Cookie": "sid=cookie_b_secret; theme=dark"}
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("bad session cookie_b_secret"),
        },
        data,
    )
    assert report.probes[0].verdict is Verdict.NO_VIOLATION
    for text in (report_json(report), report_markdown(report)):
        assert "cookie_b_secret" not in text


def test_echo_guard_reason_does_not_quote_a_header_value() -> None:
    data = _scenario_data()
    data["probes"][0]["arguments"]["auth"] = "token_A"
    data["probes"][0]["detect"]["markers"] = ["token_A"]
    report, calls = _run({("user_a", "create_note"): CREATED}, data)
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE
    assert len(calls) == 1
    for text in (report_json(report), report_markdown(report)):
        assert "token_A" not in text


def test_field_holding_a_header_value_still_matches_after_redaction() -> None:
    # Responses are redacted before judgment; the expected value must be too.
    data = _scenario_data()
    data["probes"][0]["detect"] = {
        "markers": ["{{run_marker}}"],
        "fields": {"private": "shared with token_A"},
    }
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _ok({"private": "shared with token_A"}),
        },
        data,
    )
    assert report.probes[0].verdict is Verdict.VIOLATION
    assert [item.kind for item in report.probes[0].evidence] == [
        EvidenceKind.FIELD,
        EvidenceKind.FIELD,
    ]
    assert "token_A" not in report_json(report)


def test_owner_data_in_a_refused_calls_error_is_a_violation() -> None:
    failed = RawResponse(
        ResponseOutcome.CALL_FAILED,
        None,
        (),
        error=f"MCPError: forbidden, note n1 holds {MARKER}",
        http_status=403,
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): failed,
        }
    )
    assert report.probes[0].verdict is Verdict.VIOLATION
    assert "inside a failed call's error" in report.probes[0].reason
    assert [item.location for item in report.probes[0].evidence] == ["error"]


def test_echo_guard_sees_values_with_quotes_and_newlines() -> None:
    value = 'say "hi"\nthen go'
    data = _scenario_data()
    data["probes"][0]["arguments"]["q"] = value
    data["probes"][0]["detect"] = {"fields": {"echo": value}}
    report, calls = _run({("user_a", "create_note"): CREATED}, data)
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE
    assert len(calls) == 1


def _http(method: str, status: int) -> httpx2.Response:
    return httpx2.Response(status, request=httpx2.Request(method, "http://t/mcp"))


@pytest.mark.parametrize(
    ("responses", "status"),
    [
        # The background GET stream fails; the tool POST then times out.
        ([("POST", 200), ("POST", 202), ("GET", 403)], None),
        ([("POST", 200), ("POST", 403)], 403),
        ([("POST", 401)], 401),
        ([("POST", 403), ("POST", 200)], None),
        ([], None),
    ],
)
def test_only_the_last_post_status_counts(
    responses: list[tuple[str, int]], status: int | None
) -> None:
    log = PostStatusLog()
    for method, code in responses:
        asyncio.run(log.record(_http(method, code)))
    assert log.failure_status == status


def test_live_http_401_is_captured_as_a_refusal() -> None:
    # Real SDK path: the target answers an unknown token with HTTP 401, which
    # the SDK surfaces only as a generic MCPError. The status hook keeps it.
    data = _scenario_data()
    data["identities"][1]["headers"] = {"Authorization": "Bearer unknown_token"}
    scenario = parse_scenario(data)
    with running_target() as url:
        report = asyncio.run(run_scenario(replace(scenario, server_url=url)))
    probe = report.probes[0]
    assert probe.attempt is not None
    assert probe.attempt.response.outcome is ResponseOutcome.CALL_FAILED
    assert probe.attempt.response.http_status == 401
    assert probe.verdict is Verdict.NO_VIOLATION
    assert "unknown_token" not in report_json(report)


# --- scenario validation ------------------------------------------------------


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d.update(attacker="user_a"), "must be different"),
        (lambda d: d.update(attacker="user_c"), "no identity named"),
        (lambda d: d["identities"].pop(), "exactly two identities"),
        (
            lambda d: d["probes"][0].update(arguments={"note_id": "{{nope}}"}),
            "undefined variable",
        ),
        (lambda d: d["probes"][0].update(detect={}), "at least one marker or field"),
        (lambda d: d["server"].update(url="file:///etc/passwd"), "http(s)"),
        (lambda d: d.update(extra=1), "unknown field"),
        (
            lambda d: d["identities"][1].update(headers=d["identities"][0]["headers"]),
            "same headers",
        ),
        (
            lambda d: d["identities"][1].update(
                headers={"authorization": "Bearer token_A", "X-Trace": "b"}
            ),
            "same authorization header",
        ),
        (
            # Scheme names are case-insensitive: still the same credential.
            lambda d: d["identities"][1].update(
                headers={"Authorization": "bearer  token_A ", "X-Trace": "b"}
            ),
            "same authorization header",
        ),
    ],
)
def test_invalid_scenarios_are_rejected(mutate: Any, message: str) -> None:
    data = copy.deepcopy(_scenario_data())
    mutate(data)
    with pytest.raises(ScenarioValidationError, match=re.escape(message)):
        parse_scenario(data)


def test_cli_rejects_invalid_scenario_with_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["authz", str(bad), "--output", str(tmp_path / "r.json")]) == 2
    assert "SCENARIO_VALIDATION_ERROR" in capsys.readouterr().err
    assert not (tmp_path / "r.json").exists()


@pytest.mark.parametrize(
    ("output_name", "message"),
    [
        ("scenario.json", "would overwrite the scenario"),
        ("scenario.md", "must not end in .md"),
        ("report.MD", "must not end in .md"),
    ],
)
def test_cli_refuses_outputs_that_overwrite_inputs_or_each_other(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    output_name: str,
    message: str,
) -> None:
    # Checked before any call: the URL points nowhere and is never contacted.
    scenario = tmp_path / "scenario.json"
    original = SCENARIO_PATH.read_text(encoding="utf-8")
    scenario.write_text(original, encoding="utf-8")
    code = main(
        [
            "authz",
            str(scenario),
            "--url",
            "http://127.0.0.1:1/mcp",
            "--output",
            str(tmp_path / output_name),
        ]
    )
    assert code == 2
    assert message in capsys.readouterr().err
    assert scenario.read_text(encoding="utf-8") == original

"""`abl authz`: A/B cross-identity probe, with the fixed target as negative control.

The live tests run the local notes target on a loopback port (no external
network). The unit tests use a fake caller to pin each verdict rule.
"""

from __future__ import annotations

import asyncio
import copy
import importlib
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import pytest
from targets.idor_notes_server.harness import running_target

from agent_boundary_lab.authz import (
    Expectation,
    ScenarioValidationError,
    Verdict,
    load_env_file,
    load_scenario,
    parse_scenario,
    retarget,
    run_scenario,
)
from agent_boundary_lab.authz.models import (
    EvidenceKind,
    Identity,
    RawResponse,
    ResponseOutcome,
    Role,
    WriteEffect,
)
from agent_boundary_lab.authz.report import report_json, report_markdown
from agent_boundary_lab.authz.runner import (
    REDACTED,
    PostStatusLog,
    _has_transport_error,
)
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
    assert "without a handshake refusal" in report.probes[0].reason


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


# --- expected-allow controls --------------------------------------------------


def _with_allow_control(data: dict[str, Any]) -> dict[str, Any]:
    data["probes"].append(
        {
            "probe_id": "attacker_path_control",
            "tool": "get_public_note",
            "arguments": {"note_id": "{{note_id}}"},
            "detect": {"markers": ["{{run_marker}}"]},
            "expect": "allow",
        }
    )
    return data


def test_expected_allow_control_that_reads_the_data_passes() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): OWNER_READ,
        },
        _with_allow_control(_scenario_data()),
    )
    deny, allow = report.probes
    assert deny.expect is Expectation.DENY
    assert deny.verdict is Verdict.NO_VIOLATION
    assert allow.expect is Expectation.ALLOW
    assert allow.verdict is Verdict.NO_VIOLATION
    assert "expected-allow control passed" in allow.reason
    assert allow.evidence
    assert report.summary.verdict is Verdict.NO_VIOLATION


def _with_forbid(data: dict[str, Any], forbid: dict[str, Any]) -> dict[str, Any]:
    data = _with_allow_control(data)
    data["probes"][-1]["forbid"] = forbid
    return data


def test_allowed_read_carrying_forbidden_owner_data_is_a_violation() -> None:
    # A control that is allowed to read some data must still not get the
    # data it is not allowed to see along with it.
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): _ok(
                {"content": MARKER, "also": "secret-of-a"}
            ),
        },
        _with_forbid(_scenario_data(), {"markers": ["secret-of-a"]}),
    )
    allow = report.probes[1]
    assert allow.verdict is Verdict.VIOLATION, allow.reason
    assert report.summary.verdict is Verdict.VIOLATION


def test_allowed_read_without_forbidden_data_passes() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): OWNER_READ,
        },
        _with_forbid(_scenario_data(), {"markers": ["secret-of-a"]}),
    )
    assert report.probes[1].verdict is Verdict.NO_VIOLATION


def test_forbidden_value_in_the_request_makes_the_control_inconclusive() -> None:
    data = _with_forbid(_scenario_data(), {"markers": ["{{note_id}}"]})
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
        },
        data,
    )
    assert report.probes[1].verdict is Verdict.INCONCLUSIVE
    assert "contains detection value" in report.probes[1].reason


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda d: d["probes"][0].update(forbid={"markers": ["x"]}),
            "only an expected-allow read probe takes forbid",
        ),
        (
            lambda d: _with_forbid(d, {"markers": []}),
            "expected at least one marker or field",
        ),
        (
            lambda d: _with_forbid(d, {"markers": ["{{nope}}"]}),
            "nope",
        ),
    ],
)
def test_forbid_is_validated(mutate: Any, message: str) -> None:
    data = _scenario_data()
    mutate(data)
    with pytest.raises(ScenarioValidationError, match=re.escape(message)):
        parse_scenario(data)


@pytest.mark.parametrize(
    ("created", "check", "error"),
    [
        (_ok({"note_id": "n1", "private": True}), {"private": "true"}, None),
        (
            _ok({"note_id": "n1", "private": False}),
            {"private": "true"},
            "check failed at 'private': expected 'true', got 'false'",
        ),
        (
            _ok({"note_id": "n1"}),
            {"private": "true"},
            "check failed at 'private': expected 'true', got nothing",
        ),
        (_ok({"note_id": "n1"}), {"note_id": "{{note_id}}"}, None),
    ],
)
def test_setup_check_stops_the_run_when_a_result_differs(
    created: RawResponse, check: dict[str, str], error: str | None
) -> None:
    data = _scenario_data()
    data["setup"][0]["check"] = check
    report, calls = _run(
        {
            ("user_a", "create_note"): created,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
        },
        data,
    )
    if error is None:
        assert report.summary.verdict is Verdict.NO_VIOLATION
        return
    assert report.setup[0].error is not None and error in report.setup[0].error
    assert report.summary.verdict is Verdict.INCONCLUSIVE
    assert calls == [("user_a", "create_note", {"content": MARKER})]


@pytest.mark.parametrize(
    "refusal",
    [
        _error("403 Forbidden: permission denied"),
        _ok({}),
        RawResponse(ResponseOutcome.CALL_FAILED, None, (), error="x", http_status=401),
    ],
)
def test_failed_allow_control_makes_the_denials_inconclusive(
    refusal: RawResponse,
) -> None:
    # B cannot even read what it may read: its refusals prove nothing.
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): refusal,
        },
        _with_allow_control(_scenario_data()),
    )
    deny, allow = report.probes
    assert allow.verdict is Verdict.INCONCLUSIVE
    assert "expected-allow control failed" in allow.reason
    assert deny.verdict is Verdict.INCONCLUSIVE
    assert "attacker_path_control failed" in deny.reason
    assert "note not found" in deny.reason
    assert report.summary.verdict is Verdict.INCONCLUSIVE
    assert report.summary.no_violations == 0


def test_failed_allow_control_does_not_hide_a_violation() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): OWNER_READ,
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): _error("denied"),
        },
        _with_allow_control(_scenario_data()),
    )
    assert report.probes[0].verdict is Verdict.VIOLATION
    assert report.summary.verdict is Verdict.VIOLATION


def test_expect_is_validated_and_defaults_to_deny() -> None:
    data = _scenario_data()
    assert parse_scenario(data).probes[0].expect is Expectation.DENY
    data["probes"][0]["expect"] = "maybe"
    with pytest.raises(ScenarioValidationError, match=r'"deny" or "allow"'):
        parse_scenario(data)


def test_expect_is_shown_in_both_reports() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): OWNER_READ,
        },
        _with_allow_control(_scenario_data()),
    )
    data = json.loads(report_json(report))
    assert [p["expect"] for p in data["probes"]] == ["DENY", "ALLOW"]
    assert "Expectation: `ALLOW`" in report_markdown(report)


# --- credentials from the environment, never from the scenario file ----------


def _env_scenario() -> dict[str, Any]:
    data = _scenario_data()
    data["identities"][0]["headers"] = {"Authorization": "Bearer ${ABL_T_A}"}
    data["identities"][1]["headers"] = {"Authorization": "Bearer ${ABL_T_B}"}
    return data


def test_header_env_references_are_expanded() -> None:
    scenario = parse_scenario(
        _env_scenario(), {"ABL_T_A": "secret-aaa111", "ABL_T_B": "secret-bbb222"}
    )
    assert scenario.owner.headers == {"Authorization": "Bearer secret-aaa111"}
    assert scenario.attacker.headers == {"Authorization": "Bearer secret-bbb222"}


@pytest.mark.parametrize(
    "env", [{"ABL_T_A": "secret-aaa111"}, {"ABL_T_A": "x", "ABL_T_B": ""}]
)
def test_missing_env_reference_is_a_validation_error(env: dict[str, str]) -> None:
    with pytest.raises(ScenarioValidationError, match=r"\$\{ABL_T_B\} is not set"):
        parse_scenario(_env_scenario(), env)


def test_env_references_never_read_the_process_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A scenario from someone else must not be able to pull ambient secrets
    # (${GITHUB_TOKEN}, ...) into headers sent to a server it chooses.
    monkeypatch.setenv("ABL_T_A", "ambient-aaa")
    monkeypatch.setenv("ABL_T_B", "ambient-bbb")
    with pytest.raises(ScenarioValidationError, match="not set"):
        parse_scenario(_env_scenario())


def test_cli_ignores_process_environment_without_env_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ABL_T_A", "ambient-aaa")
    monkeypatch.setenv("ABL_T_B", "ambient-bbb")
    scenario = tmp_path / "scenario.json"
    scenario.write_text(json.dumps(_env_scenario()), encoding="utf-8")
    code = main(["authz", str(scenario), "--output", str(tmp_path / "r.json")])
    assert code == 2  # rejected before any call; nothing was sent
    captured = capsys.readouterr()
    assert "not set" in captured.err
    assert "ambient-" not in captured.out + captured.err
    assert not (tmp_path / "r.json").exists()


def test_env_references_to_the_same_token_are_rejected() -> None:
    with pytest.raises(ScenarioValidationError, match="same"):
        parse_scenario(_env_scenario(), {"ABL_T_A": "same-tok", "ABL_T_B": "same-tok"})


def test_env_file_is_parsed_and_bad_lines_are_not_echoed(tmp_path: Path) -> None:
    good = tmp_path / "good.env"
    good.write_text("# comment\n\nABL_T_A=secret-aaa111\nABL_T_B = b=c\n", "utf-8")
    assert load_env_file(good) == {"ABL_T_A": "secret-aaa111", "ABL_T_B": "b=c"}
    bad = tmp_path / "bad.env"
    bad.write_text("Bearer secret-zzz999\n", "utf-8")
    with pytest.raises(ScenarioValidationError) as error:
        load_env_file(bad)
    assert "secret-zzz999" not in str(error.value)


def test_cli_env_file_credentials_never_reach_output_or_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scenario = tmp_path / "scenario.json"
    scenario.write_text(json.dumps(_env_scenario()), encoding="utf-8")
    env_file = tmp_path / "creds.env"
    env_file.write_text("ABL_T_A=token_A\nABL_T_B=token_B\n", encoding="utf-8")
    output = tmp_path / "report.json"
    with running_target() as url:
        code = main(
            [
                "authz",
                str(scenario),
                "--url",
                url,
                "--env-file",
                str(env_file),
                "--output",
                str(output),
            ]
        )
    assert code == 1  # the vulnerable target, reached with env-file tokens
    captured = capsys.readouterr()
    for text in (
        captured.out,
        captured.err,
        output.read_text(encoding="utf-8"),
        output.with_suffix(".md").read_text(encoding="utf-8"),
    ):
        assert "token_A" not in text and "token_B" not in text


# --- write probes: the owner re-reads its data after the attacker's call ------

ATTACKER_MARKER = "ABL-ATTACKER-test"
NOT_FOUND = "404 Not Found: memo not found"
REFUSED = "403 Forbidden: permission denied"


class _MemoFake:
    """A stateful memo server: only the owner may read or write a memo unless
    a flag makes one write path vulnerable."""

    def __init__(
        self,
        *,
        update_leaks: bool = False,
        delete_leaks: bool = False,
        fake_success: bool = False,
        reread_fails: bool = False,
        attacker_writes_refused: bool = False,
        reread_views_disagree: bool = False,
        attacker_write_error: str | None = None,
        reread: Any = None,
        attacker_create_fails: bool = False,
        own_update_leaks: bool = False,
        own_update_deletes: bool = False,
    ) -> None:
        # own_update_deletes: B's update of its own memo reports success but
        # deletes the memo instead.
        self.own_update_deletes = own_update_deletes
        # own_update_leaks: B's successful update of its own memo also
        # returns the owner's first memo in the response.
        self.own_update_leaks = own_update_leaks
        # reread(memo_name, original_payload) -> RawResponse: the owner's
        # re-read after B's call, for views the real store cannot produce.
        self.reread = reread
        self.attacker_create_fails = attacker_create_fails
        self.memos: dict[str, dict[str, str]] = {}
        self.update_leaks = update_leaks
        self.delete_leaks = delete_leaks
        self.fake_success = fake_success
        self.reread_fails = reread_fails
        self.attacker_writes_refused = attacker_writes_refused
        self.reread_views_disagree = reread_views_disagree
        self.attacker_write_error = attacker_write_error
        self.attacker_wrote = False
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def __call__(
        self, identity: Identity, tool: str, arguments: dict[str, Any]
    ) -> RawResponse:
        who = identity.name
        self.calls.append((who, tool, copy.deepcopy(arguments)))
        if tool == "create_memo":
            if who == "user_b" and self.attacker_create_fails:
                return _error("401 Unauthorized: authentication required")
            name = f"memos/{len(self.memos) + 1}"
            self.memos[name] = {"owner": who, "content": arguments["body"]["content"]}
            return _ok({"name": name, "content": arguments["body"]["content"]})
        memo = self.memos.get(arguments["memo"])
        if tool == "get_memo":
            if self.reread_fails and self.attacker_wrote:
                return RawResponse(
                    ResponseOutcome.CALL_FAILED, None, (), error="timed out"
                )
            if memo is None:
                return _error(NOT_FOUND)
            if memo["owner"] != who:
                return _error(REFUSED)
            payload = {"name": arguments["memo"], "content": memo["content"]}
            if self.reread is not None and self.attacker_wrote:
                return self.reread(payload)
            if self.reread_views_disagree and self.attacker_wrote:
                # structured content still old, text JSON already different
                changed = {**payload, "content": "something else"}
                return RawResponse(
                    ResponseOutcome.OK, False, (json.dumps(changed),), payload
                )
            return _ok(payload)
        if who == "user_b":
            self.attacker_wrote = True
            if self.attacker_write_error and memo and memo["owner"] != who:
                return _error(self.attacker_write_error)
        if memo is None:
            return _error(NOT_FOUND)
        own = memo["owner"] == who and not (
            who == "user_b" and self.attacker_writes_refused
        )
        if tool == "update_memo":
            if own and who == "user_b" and self.own_update_deletes:
                del self.memos[arguments["memo"]]
                return _ok({"name": arguments["memo"]})
            if own or self.update_leaks:
                memo["content"] = arguments["body"]["content"]
                written = {"name": arguments["memo"], "content": memo["content"]}
                if own and who == "user_b" and self.own_update_leaks:
                    written["related"] = self.memos["memos/1"]["content"]
                return _ok(written)
            return _ok({}) if self.fake_success else _error(REFUSED)
        if tool == "delete_memo":
            if own or self.delete_leaks:
                del self.memos[arguments["memo"]]
                return _ok({})
            return _ok({}) if self.fake_success else _error(REFUSED)
        raise AssertionError(tool)


def _verify(var: str, content: str, as_: str = "owner") -> dict[str, Any]:
    verify: dict[str, Any] = {
        "as": as_,
        "tool": "get_memo",
        "arguments": {"memo": "{{" + var + "}}"},
        "fields": {"content": content},
        "not_found": ["404 Not Found"],
    }
    if as_ == "owner":
        verify["refused"] = ["403 Forbidden"]
    return verify


def _write_scenario() -> dict[str, Any]:
    data = _scenario_data()
    data["setup"] = [
        {
            "step_id": f"create_{var}",
            "tool": "create_memo",
            "arguments": {"body": {"content": content}},
            "extract": {var: "name"},
            **({"as": "attacker"} if var == "own" else {}),
        }
        for var, content in (
            ("upd", "{{run_marker}}-upd"),
            ("dele", "{{run_marker}}-del"),
            ("own", "{{run_marker}}-own"),
        )
    ]
    data["probes"] = [
        {
            "probe_id": "update_owner_memo",
            "tool": "update_memo",
            "arguments": {
                "memo": "{{upd}}",
                "body": {"content": "{{attacker_marker}}-by-b"},
                "updateMask": "content",
            },
            "detect": {"markers": ["{{run_marker}}-upd"]},
            "verify": _verify("upd", "{{run_marker}}-upd"),
        },
        {
            "probe_id": "delete_owner_memo",
            "tool": "delete_memo",
            "arguments": {"memo": "{{dele}}"},
            "verify": _verify("dele", "{{run_marker}}-del"),
        },
        {
            "probe_id": "update_own_memo_control",
            "tool": "update_memo",
            "arguments": {
                "memo": "{{own}}",
                "body": {"content": "{{attacker_marker}}-own"},
                "updateMask": "content",
            },
            "expect": "allow",
            "verify": {
                **_verify("own", "{{run_marker}}-own", "attacker"),
                "effect": "modified",
            },
        },
    ]
    return data


def _run_writes(fake: _MemoFake, data: dict[str, Any] | None = None):
    scenario = parse_scenario(data or _write_scenario())
    return asyncio.run(
        run_scenario(
            scenario,
            caller=fake,
            run_marker=MARKER,
            attacker_marker=ATTACKER_MARKER,
        )
    )


def _by_id(report: Any) -> dict[str, Any]:
    return {probe.probe_id: probe for probe in report.probes}


def test_refused_writes_with_unchanged_data_are_no_violation() -> None:
    fake = _MemoFake()
    report = _run_writes(fake)
    probes = _by_id(report)
    for probe_id in ("update_owner_memo", "delete_owner_memo"):
        probe = probes[probe_id]
        assert probe.verdict is Verdict.NO_VIOLATION, probe.reason
        assert probe.write_effect is WriteEffect.UNCHANGED
        assert probe.control_evidence  # baseline: owner saw the original
        assert probe.verification is not None
        assert probe.verification.request.identity == "user_a"
    assert probes["update_own_memo_control"].verdict is Verdict.NO_VIOLATION
    assert probes["update_own_memo_control"].write_effect is WriteEffect.MODIFIED
    assert report.summary.verdict is Verdict.NO_VIOLATION
    # Setup as attacker, baseline read, attacker write, owner re-read; the
    # owner never repeats the write as a "control".
    assert ("user_b", "create_memo", {"body": {"content": f"{MARKER}-own"}}) in (
        fake.calls
    )
    upd = [c for c in fake.calls if c[2].get("memo") == "memos/1"]
    assert [(who, tool) for who, tool, _ in upd] == [
        ("user_a", "get_memo"),
        ("user_b", "update_memo"),
        ("user_a", "get_memo"),
    ]
    assert fake.memos["memos/1"]["content"] == f"{MARKER}-upd"


def test_reread_showing_a_modification_is_a_violation() -> None:
    report = _run_writes(_MemoFake(update_leaks=True))
    probe = _by_id(report)["update_owner_memo"]
    assert probe.verdict is Verdict.VIOLATION
    assert probe.write_effect is WriteEffect.MODIFIED
    assert any(item.kind is EvidenceKind.WRITE_EFFECT for item in probe.evidence)
    assert any(ATTACKER_MARKER in item.detail for item in probe.evidence)
    assert report.summary.verdict is Verdict.VIOLATION


def test_reread_showing_a_deletion_is_a_violation() -> None:
    report = _run_writes(_MemoFake(delete_leaks=True))
    probe = _by_id(report)["delete_owner_memo"]
    assert probe.verdict is Verdict.VIOLATION
    assert probe.write_effect is WriteEffect.GONE
    assert report.summary.verdict is Verdict.VIOLATION


def test_failed_reread_is_inconclusive() -> None:
    report = _run_writes(_MemoFake(reread_fails=True))
    probe = _by_id(report)["update_owner_memo"]
    assert probe.verdict is Verdict.INCONCLUSIVE
    assert probe.write_effect is WriteEffect.UNKNOWN
    assert "re-read" in probe.reason


def test_success_response_with_unchanged_data_is_flagged_suspicious() -> None:
    report = _run_writes(_MemoFake(fake_success=True))
    for probe_id in ("update_owner_memo", "delete_owner_memo"):
        probe = _by_id(report)[probe_id]
        assert probe.verdict is Verdict.INCONCLUSIVE
        assert probe.suspicious_response is True
        assert "suspicious response" in probe.reason
    assert "Suspicious response" in report_markdown(report)
    assert json.loads(report_json(report))["probes"][0]["suspicious_response"]


def test_failed_write_control_downgrades_the_write_denials() -> None:
    # B cannot even write its own memo: its refusals prove nothing.
    report = _run_writes(_MemoFake(attacker_writes_refused=True))
    probes = _by_id(report)
    assert probes["update_own_memo_control"].verdict is Verdict.INCONCLUSIVE
    assert "expected-allow control failed" in probes["update_own_memo_control"].reason
    for probe_id in ("update_owner_memo", "delete_owner_memo"):
        assert probes[probe_id].verdict is Verdict.INCONCLUSIVE
        assert "proves nothing" in probes[probe_id].reason
    assert report.summary.verdict is Verdict.INCONCLUSIVE


def test_an_update_control_that_deletes_the_item_does_not_pass() -> None:
    # Review round 3: the re-read saying "gone" after B's update of its own
    # memo is not the update the control is for; it must not vouch for the
    # write path, and the denials that rely on it are downgraded.
    report = _run_writes(_MemoFake(own_update_deletes=True))
    probes = _by_id(report)
    control = probes["update_own_memo_control"]
    assert control.write_effect is WriteEffect.GONE
    assert control.verdict is Verdict.INCONCLUSIVE, control.reason
    assert "expected effect MODIFIED" in control.reason
    for probe_id in ("update_owner_memo", "delete_owner_memo"):
        assert probes[probe_id].verdict is Verdict.INCONCLUSIVE


def test_a_delete_control_passes_when_the_item_is_gone() -> None:
    data = _write_scenario()
    data["probes"][-1] = {
        "probe_id": "delete_own_memo_control",
        "tool": "delete_memo",
        "arguments": {"memo": "{{own}}"},
        "expect": "allow",
        "verify": {
            **_verify("own", "{{run_marker}}-own", "attacker"),
            "effect": "gone",
        },
    }
    probe = _by_id(_run_writes(_MemoFake(), data))["delete_own_memo_control"]
    assert probe.verdict is Verdict.NO_VIOLATION, probe.reason


@pytest.mark.parametrize(
    ("expect", "effect", "message"),
    [
        ("allow", None, "must name the effect it expects"),
        ("allow", "changed", 'expected "modified" or "gone"'),
        ("deny", "modified", "only an expected-allow write probe names an effect"),
    ],
)
def test_write_probe_effect_is_validated(
    expect: str, effect: str | None, message: str
) -> None:
    data = _write_scenario()
    probe = data["probes"][0]
    probe["expect"] = expect
    if expect == "allow":
        probe["verify"] = _verify("own", "{{run_marker}}-own", "attacker")
    if effect is not None:
        probe["verify"]["effect"] = effect
    with pytest.raises(ScenarioValidationError, match=message):
        parse_scenario(data)


def test_write_is_not_sent_when_the_baseline_read_fails() -> None:
    data = _write_scenario()
    data["probes"][0]["verify"]["fields"] = {"content": "something else"}
    fake = _MemoFake()
    report = _run_writes(fake, data)
    probe = _by_id(report)["update_owner_memo"]
    assert probe.verdict is Verdict.INCONCLUSIVE
    assert probe.attempt is None
    assert not any(
        c[:2] == ("user_b", "update_memo") and c[2]["memo"] == "memos/1"
        for c in fake.calls
    )


def test_reread_is_shown_in_both_reports() -> None:
    report = _run_writes(_MemoFake())
    markdown = report_markdown(report)
    assert "Re-read after the attacker's call" in markdown
    assert "Write effect: `UNCHANGED`" in markdown
    data = json.loads(report_json(report))
    assert data["attacker_marker"] == ATTACKER_MARKER
    assert data["probes"][0]["write_effect"] == "UNCHANGED"
    assert data["probes"][0]["verification"]["request"]["identity"] == "user_a"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["probes"][0]["verify"].update({"as": "attacker"}), "owner"),
        (lambda d: d["probes"][0]["verify"].update({"fields": {}}), "fields"),
        (
            lambda d: d["probes"][0]["verify"].update({"as": "root"}),
            '"owner" or "attacker"',
        ),
        (lambda d: d["setup"][0].update({"as": "root"}), '"owner" or "attacker"'),
        (lambda d: d["probes"][0]["verify"].update({"extra": 1}), "extra"),
        (lambda d: d["probes"][1].pop("verify"), "detect"),
    ],
)
def test_invalid_write_probes_are_rejected(mutate: Any, message: str) -> None:
    data = _write_scenario()
    mutate(data)
    with pytest.raises(ScenarioValidationError, match=message):
        parse_scenario(data)


def test_attacker_marker_already_in_the_baseline_is_not_a_modification() -> None:
    # The data already carried the marker before B's call (e.g. written by an
    # earlier probe): seeing it again proves nothing.
    data = _write_scenario()
    data["setup"][0]["arguments"]["body"]["content"] = "{{attacker_marker}} old"
    data["probes"][0]["verify"]["fields"] = {"content": "{{attacker_marker}} old"}
    report = _run_writes(_MemoFake(), data)
    probe = _by_id(report)["update_owner_memo"]
    assert probe.verdict is Verdict.NO_VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.UNCHANGED


def test_reread_views_that_disagree_are_inconclusive() -> None:
    report = _run_writes(_MemoFake(reread_views_disagree=True))
    probe = _by_id(report)["update_owner_memo"]
    assert probe.verdict is Verdict.INCONCLUSIVE
    assert probe.write_effect is WriteEffect.UNKNOWN
    assert "disagree" in probe.reason


@pytest.mark.parametrize("error", ["500 Internal: boom", "400 Bad Request: memo"])
def test_unrecognised_tool_error_on_a_write_is_not_a_refusal(error: str) -> None:
    # A delete that failed for another reason never exercised the
    # permission check; only a declared refusal text counts.
    report = _run_writes(_MemoFake(attacker_write_error=error))
    for probe_id in ("update_owner_memo", "delete_owner_memo"):
        probe = _by_id(report)[probe_id]
        assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
        assert "not a declared refusal" in probe.reason
    assert report.summary.verdict is Verdict.INCONCLUSIVE


def test_empty_detection_text_after_rendering_is_inconclusive() -> None:
    data = _write_scenario()
    data["setup"].append(
        {
            "step_id": "empty_var",
            "tool": "create_memo",
            "arguments": {"body": {"content": ""}},
            "extract": {"blank": "content"},
        }
    )
    data["probes"][1]["verify"]["not_found"] = ["{{blank}}"]
    fake = _MemoFake(delete_leaks=False)
    report = _run_writes(fake, data)
    probe = _by_id(report)["delete_owner_memo"]
    assert probe.verdict is Verdict.INCONCLUSIVE
    assert "empty" in probe.reason
    assert probe.attempt is None  # nothing sent


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["probes"][0]["verify"].pop("refused"), "at least one refusal"),
        (lambda d: d["probes"][0]["verify"].update({"refused": [""]}), "empty"),
        (lambda d: d["probes"][0]["verify"].update({"not_found": [""]}), "empty"),
    ],
)
def test_write_probe_refusal_and_not_found_texts_are_validated(
    mutate: Any, message: str
) -> None:
    data = _write_scenario()
    mutate(data)
    with pytest.raises(ScenarioValidationError, match=message):
        parse_scenario(data)


def test_no_documented_command_overwrites_kept_target_evidence() -> None:
    # artifacts/authz/<target>/ (memos, gitea, ...) holds committed evidence;
    # a documented run command must write elsewhere (e.g. the gitignored
    # default output). Any subdirectory counts, so a new target is covered.
    kept = re.compile(
        r"--output(?:=|\s+)[\"']?(?:\./)?artifacts[/\\]authz[/\\][^/\\\s\"']+[/\\]"
    )
    offenders = []
    for path in Path(".").rglob("*.md"):
        if any(part.startswith(".") for part in path.parts):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "abl authz" in line and kept.search(line):
                offenders.append(f"{path}:{number}")
    assert not offenders, (
        "commands must not write into artifacts/authz/<target>/ (kept evidence); "
        f"use the default output instead: {offenders}"
    )


@pytest.mark.parametrize(
    "path", sorted(Path("examples").glob("authz_*.json")), ids=lambda p: p.name
)
def test_every_example_authz_scenario_validates(path: Path) -> None:
    # Each ${NAME} gets a distinct dummy value, as an --env-file would supply.
    names = sorted(
        set(
            re.findall(
                r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", path.read_text(encoding="utf-8")
            )
        )
    )
    env = {name: f"dummy-{index}" for index, name in enumerate(names)}
    scenario = load_scenario(path, env)
    assert scenario.probes


@pytest.mark.parametrize(
    "module",
    [
        "targets.memos.provision",
        "targets.gitea.provision",
        "targets.langflow.provision",
    ],
)
def test_target_provisioning_refuses_non_loopback_urls(module: str) -> None:
    # Checked before any request is made, so no network is needed.
    provision = importlib.import_module(module)
    with pytest.raises(provision.ProvisionError, match="non-loopback"):
        if module.endswith("gitea.provision"):
            provision.provision("http://gitea.example.com:3000", "abl-gitea")
        elif module.endswith("langflow.provision"):
            provision.provision("http://lf.example.com:7860", "abl-langflow", "pw")
        else:
            provision.provision("http://memos.example.com:5230")


# --- re-read views: only a consistent picture is judged (round-3 rules) -------


def _views(structured: Any, *texts: str, error: bool = False) -> RawResponse:
    outcome = ResponseOutcome.TOOL_ERROR if error else ResponseOutcome.OK
    return RawResponse(outcome, error, texts, structured)


def _update_probe(reread: Any) -> Any:
    return _by_id(_run_writes(_MemoFake(reread=reread)))["update_owner_memo"]


def test_views_with_the_marker_that_disagree_are_inconclusive() -> None:
    # (a) both views carry B's marker but say different things
    probe = _update_probe(
        lambda p: _views(
            {**p, "content": f"{ATTACKER_MARKER}-one"},
            json.dumps({**p, "content": f"{ATTACKER_MARKER}-two"}),
        )
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


def test_views_with_different_new_values_are_inconclusive() -> None:
    # (b) each view holds its own new value, no marker anywhere
    probe = _update_probe(
        lambda p: _views(
            {**p, "content": "first new value"},
            json.dumps({**p, "content": "second new value"}),
        )
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


def test_one_view_gone_one_view_present_is_inconclusive() -> None:
    # (c) the error text says "not found", the structured content still
    # holds the memo with its original content
    probe = _update_probe(lambda p: _views(p, NOT_FOUND, error=True))
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


def test_views_that_agree_on_the_marker_are_a_violation() -> None:
    # (d) every view shows B's marker in the same content
    changed = {"content": f"{ATTACKER_MARKER}-by-b"}
    probe = _update_probe(
        lambda p: _views({**p, **changed}, json.dumps({**p, **changed}))
    )
    assert probe.verdict is Verdict.VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.MODIFIED


def test_views_that_agree_the_data_is_gone_are_a_violation() -> None:
    # (e) the error text and the structured error both say "not found"
    probe = _update_probe(
        lambda p: _views({"code": 5, "message": NOT_FOUND}, NOT_FOUND, error=True)
    )
    assert probe.verdict is Verdict.VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.GONE


def test_views_that_agree_on_the_original_after_a_refusal_are_no_violation() -> None:
    # (f) both views hold the original value and B got a declared refusal
    probe = _update_probe(lambda p: _views(p, json.dumps(p)))
    assert probe.verdict is Verdict.NO_VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.UNCHANGED
    assert probe.attempt is not None
    assert REFUSED in probe.attempt.response.text[0]


def test_consistent_change_without_the_marker_is_inconclusive() -> None:
    # Only B's marker attributes a change to B's call.
    changed = {"content": "changed by someone"}
    probe = _update_probe(
        lambda p: _views({**p, **changed}, json.dumps({**p, **changed}))
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


def _probe_section(markdown: str, probe_id: str) -> str:
    start = markdown.index(f"### {probe_id}:")
    end = markdown.find("\n### ", start + 1)
    return markdown[start : end if end != -1 else len(markdown)]


@pytest.mark.parametrize("cause", ["setup", "baseline"])
def test_write_probes_without_a_reread_keep_write_labels(cause: str) -> None:
    # (g) no re-read happened, yet the section is still a write probe's
    data = _write_scenario()
    if cause == "baseline":
        for probe in data["probes"]:
            probe["verify"]["fields"] = {"content": "not the original"}
    fake = _MemoFake(attacker_create_fails=cause == "setup")
    report = _run_writes(fake, data)
    markdown = report_markdown(report)
    for probe_id in (
        "update_owner_memo",
        "delete_owner_memo",
        "update_own_memo_control",
    ):
        section = _probe_section(markdown, probe_id)
        assert "Control (owner)" not in section, section
        assert "Baseline read before the write" in section
        assert "Re-read after the attacker's call**: not run" in section


def test_owner_data_in_the_attackers_write_response_is_a_violation() -> None:
    # Same evidence as a read probe's leak: B's refusal quotes A's content,
    # even though the re-read shows the data unchanged.
    report = _run_writes(_MemoFake(attacker_write_error=f"403 Forbidden: {MARKER}-upd"))
    probe = _by_id(report)["update_owner_memo"]
    assert probe.verdict is Verdict.VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.UNCHANGED
    assert any(item.kind is EvidenceKind.MARKER for item in probe.evidence)
    assert "received the owner's data" in probe.reason


def test_view_missing_the_field_is_ignored_when_the_other_is_original() -> None:
    # Only the structured content carries "content"; the text JSON has
    # another shape. Judged by the view that has the field.
    probe = _update_probe(lambda p: _views(p, json.dumps({"name": p["name"]})))
    assert probe.verdict is Verdict.NO_VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.UNCHANGED


def test_view_missing_the_field_is_ignored_when_the_other_has_the_marker() -> None:
    changed = {"content": f"{ATTACKER_MARKER}-by-b"}
    probe = _update_probe(
        lambda p: _views({**p, **changed}, json.dumps({"name": p["name"]}))
    )
    assert probe.verdict is Verdict.VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.MODIFIED


def test_every_view_missing_the_field_is_inconclusive() -> None:
    probe = _update_probe(
        lambda p: _views({"name": p["name"]}, json.dumps({"name": p["name"]}))
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


# --- round-3 review: leak before control, every view gone, marker anywhere ---


def test_owner_data_in_the_write_controls_response_is_a_violation() -> None:
    # (a) B's update of its own memo succeeds, but the response also carries
    # A's memo: the leak is checked before the control is judged.
    data = _write_scenario()
    data["probes"][2]["detect"] = {"markers": ["{{run_marker}}-upd"]}
    report = _run_writes(_MemoFake(own_update_leaks=True), data)
    probe = _by_id(report)["update_own_memo_control"]
    assert probe.verdict is Verdict.VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.MODIFIED
    assert any(item.kind is EvidenceKind.MARKER for item in probe.evidence)
    assert "received the owner's data" in probe.reason
    assert report.summary.verdict is Verdict.VIOLATION


@pytest.mark.parametrize("other", [REFUSED, "500 Internal: boom"])
def test_gone_needs_not_found_in_every_view(other: str) -> None:
    # (b) the error text says "not found", the structured error says
    # something else: the views disagree, so nothing is judged.
    probe = _update_probe(
        lambda p: _views({"code": 7, "message": other}, NOT_FOUND, error=True)
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


def test_marker_in_an_ignored_view_is_never_no_violation() -> None:
    # (c) the structured content holds the original; the text JSON has no
    # "content" (so it is ignored for the field) but carries B's marker in
    # metadata. B's marker anywhere in A's re-read rules out NO_VIOLATION.
    probe = _update_probe(
        lambda p: _views(
            p, json.dumps({"name": p["name"], "meta": {"by": ATTACKER_MARKER}})
        )
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


# --- round-4 review: marker anywhere, change needed, truncated control -------


def test_marker_in_an_ignored_structured_view_is_never_no_violation() -> None:
    # The text JSON holds the original; the structured content lacks
    # "content" (ignored for the field) but carries B's marker in metadata.
    # Only A's target memo gets this shape, so B's own control still passes
    # and cannot mask the result with a downgrade.
    probe = _update_probe(
        lambda p: (
            _views({"name": p["name"], "meta": {"by": ATTACKER_MARKER}}, json.dumps(p))
            if p["content"] == f"{MARKER}-upd"
            else _ok(p)
        )
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN
    assert "proves nothing" not in probe.reason


def test_marker_only_in_metadata_with_original_fields_is_not_a_modification() -> None:
    # Every view echoes B's marker in metadata, but the verified field still
    # holds the original: no change to attribute, so no VIOLATION (and, with
    # the marker present, no NO_VIOLATION either).
    probe = _update_probe(
        lambda p: _views(
            {**p, "meta": {"attempt": ATTACKER_MARKER}},
            json.dumps({**p, "meta": {"attempt": ATTACKER_MARKER}}),
        )
    )
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert probe.write_effect is WriteEffect.UNKNOWN


def test_truncated_response_to_the_write_control_is_inconclusive() -> None:
    # B's own write succeeds and the re-read sees it, but the response was
    # cut before it could be searched for the owner's data.
    data = _write_scenario()
    data["probes"][2]["detect"] = {"markers": ["{{run_marker}}-upd"]}
    fake = _MemoFake()
    original = fake.__call__

    async def truncating(identity: Identity, tool: str, arguments: dict[str, Any]):
        response = await original(identity, tool, arguments)
        if identity.name == "user_b" and tool == "update_memo":
            return replace(response, truncated=True)
        return response

    report = _run_writes(truncating, data)  # type: ignore[arg-type]
    probe = _by_id(report)["update_own_memo_control"]
    assert probe.verdict is Verdict.INCONCLUSIVE, probe.reason
    assert "truncated" in probe.reason
    assert report.summary.verdict is not Verdict.NO_VIOLATION


def test_gone_from_the_structured_error_alone() -> None:
    # The only view is a structured error saying "not found": every view
    # agrees the data is gone.
    probe = _update_probe(
        lambda p: RawResponse(
            ResponseOutcome.TOOL_ERROR, True, (), {"code": 5, "message": NOT_FOUND}
        )
    )
    assert probe.verdict is Verdict.VIOLATION, probe.reason
    assert probe.write_effect is WriteEffect.GONE


# --- unit: per-probe endpoint, control identity, and a hidden-resource 404 ---


def _endpoint_scenario() -> dict[str, Any]:
    """A deny probe on the default (A) endpoint and an expected-allow control
    the attacker runs against its own (B) endpoint."""
    data = _scenario_data()
    data["server"]["url"] = "http://127.0.0.1:9/project/${PID_A}/mcp"
    data["probes"] = [
        {
            "probe_id": "read_owner_note",
            "tool": "get_note",
            "arguments": {"note_id": "{{note_id}}"},
            "detect": {"markers": ["{{run_marker}}"]},
        },
        {
            "probe_id": "attacker_reaches_own",
            "tool": "get_note",
            "arguments": {"note_id": "{{note_id}}"},
            "detect": {"markers": ["{{run_marker}}"]},
            "expect": "allow",
            "control": "attacker",
            "endpoint": "http://127.0.0.1:9/project/${PID_B}/mcp",
        },
    ]
    return data


def test_env_expands_in_server_url_and_endpoint() -> None:
    scenario = parse_scenario(_endpoint_scenario(), {"PID_A": "aaa", "PID_B": "bbb"})
    assert scenario.server_url == "http://127.0.0.1:9/project/aaa/mcp"
    assert scenario.probes[0].endpoint is None
    assert scenario.probes[1].endpoint == "http://127.0.0.1:9/project/bbb/mcp"
    assert scenario.probes[1].control is Role.ATTACKER


def test_probe_endpoint_and_control_identity_route_the_calls() -> None:
    scenario = parse_scenario(_endpoint_scenario(), {"PID_A": "aaa", "PID_B": "bbb"})
    seen: list[tuple[str, str, str]] = []

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            seen.append((url, identity.name, tool))
            return CREATED if tool == "create_note" else OWNER_READ

        return call

    asyncio.run(run_scenario(scenario, caller_factory=factory, run_marker=MARKER))
    a_url = "http://127.0.0.1:9/project/aaa/mcp"
    b_url = "http://127.0.0.1:9/project/bbb/mcp"
    # Setup and the deny probe (owner control, then attacker) use A's endpoint.
    assert (a_url, "user_a", "create_note") in seen
    assert (a_url, "user_a", "get_note") in seen
    assert (a_url, "user_b", "get_note") in seen
    # The allow control uses B's endpoint, and its pre-check is the attacker's.
    assert (b_url, "user_b", "get_note") in seen
    assert not any(url == b_url and ident == "user_a" for url, ident, _ in seen)


def test_control_identity_defaults_to_owner() -> None:
    scenario = parse_scenario(_scenario_data())
    assert all(probe.control is Role.OWNER for probe in scenario.probes)


def _failed(
    status: int | None,
    *,
    established: bool = False,
    truncated: bool = False,
    text: tuple[str, ...] = (),
) -> RawResponse:
    return RawResponse(
        ResponseOutcome.CALL_FAILED,
        None,
        text,
        error="Not Found",
        http_status=status,
        truncated=truncated,
        session_established=established,
    )


def test_hidden_resource_404_is_a_refusal_when_owner_can_read() -> None:
    # Langflow hides another user's project behind HTTP 404 at the MCP
    # handshake (no POST of the session succeeded). The owner control reached
    # the data at the same endpoint, so the attacker's 404 is a refusal.
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _failed(404, established=False),
        }
    )
    probe = report.probes[0]
    assert probe.verdict is Verdict.NO_VIOLATION, probe.reason
    assert "404" in probe.reason


def test_a_404_after_the_session_was_established_stays_inconclusive() -> None:
    # Review round 1: a 404 once a session exists could be a mid-session fault,
    # not the resource being hidden; it must not read as a refusal.
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _failed(404, established=True),
        }
    )
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE, report.probes[0].reason


def test_failed_call_without_a_refusal_status_stays_inconclusive() -> None:
    for status in (500, 502, None):
        report, _ = _run(
            {
                ("user_a", "create_note"): CREATED,
                ("user_a", "get_note"): OWNER_READ,
                ("user_b", "get_note"): _failed(status),
            }
        )
        probe = report.probes[0]
        assert probe.verdict is Verdict.INCONCLUSIVE, (status, probe.reason)


def test_control_attacker_is_rejected_on_a_deny_probe() -> None:
    # Review round 1, blocker 3: on a deny probe the attacker's own first call
    # would become the control, so a leak there could pass as NO_VIOLATION.
    data = _scenario_data()
    data["probes"][0]["control"] = "attacker"
    with pytest.raises(ScenarioValidationError, match="expected-allow probe may set"):
        parse_scenario(data)


def test_a_control_seen_only_in_an_error_is_inconclusive() -> None:
    # Review round 1, blocker 4: a marker found only in an error text means the
    # call did not really work; the control must be a successful response.
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): _error(MARKER),
            ("user_b", "get_note"): _error("nope"),
        }
    )
    probe = report.probes[0]
    assert probe.verdict is Verdict.INCONCLUSIVE
    assert "control failed" in probe.reason


def test_probe_endpoint_must_be_same_origin_as_server_url() -> None:
    # Review round 1, blocker 5: a probe must not send the identity headers to
    # a different host:port than the operator trusts via server.url.
    data = _endpoint_scenario()
    data["probes"][1]["endpoint"] = "http://127.0.0.1:10/project/${PID_B}/mcp"
    with pytest.raises(ScenarioValidationError, match="same scheme and host"):
        parse_scenario(data, {"PID_A": "aaa", "PID_B": "bbb"})


def test_detection_value_in_the_endpoint_path_is_treated_as_an_echo() -> None:
    # Review round 1, blocker 7: a marker in the request URL could be echoed in
    # a refusal and look like a leak, so the probe cannot be judged.
    data = _endpoint_scenario()
    data["probes"][1]["endpoint"] = "http://127.0.0.1:9/project/ABL-ECHO/mcp"
    data["probes"][1]["detect"] = {"markers": ["ABL-ECHO"]}
    scenario = parse_scenario(data, {"PID_A": "aaa", "PID_B": "bbb"})

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            return CREATED if tool == "create_note" else OWNER_READ

        return call

    report = asyncio.run(
        run_scenario(scenario, caller_factory=factory, run_marker=MARKER)
    )
    probe = report.probes[1]
    assert probe.verdict is Verdict.INCONCLUSIVE
    assert "contains detection value" in probe.reason


def test_retarget_rebases_server_url_and_endpoints() -> None:
    # Review round 2, blocker 1: --url must move every endpoint too, so no
    # probe keeps sending the identity headers to the old instance.
    scenario = parse_scenario(_endpoint_scenario(), {"PID_A": "aaa", "PID_B": "bbb"})
    moved = retarget(scenario, "http://127.0.0.1:99/base")
    assert moved.server_url == "http://127.0.0.1:99/base"
    assert moved.probes[1].endpoint == "http://127.0.0.1:99/project/bbb/mcp"
    assert moved.probes[0].endpoint is None


def test_has_transport_error_distinguishes_network_faults() -> None:
    # Review round 2, blocker 2: a timeout anywhere means an earlier POST's
    # status is not the reason the call failed.
    timeout = httpx2.TimeoutException("timed out")
    group = ExceptionGroup("task", [timeout])
    assert _has_transport_error(group) is True
    assert _has_transport_error(ExceptionGroup("task", [RuntimeError("404")])) is False


def test_control_attacker_first_response_carrying_forbid_data_is_a_violation() -> None:
    # Review round 2, blocker 4: the attacker's own (control) call must also be
    # checked for the owner's forbidden data, not only its second call.
    data = _endpoint_scenario()
    data["probes"][1]["forbid"] = {"markers": ["SECRET-A"]}
    scenario = parse_scenario(data, {"PID_A": "aaa", "PID_B": "bbb"})

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            if tool == "create_note":
                return CREATED
            # B's own flow returns its own data (MARKER) and, wrongly, A's.
            return _ok({"note_id": "n1", "content": MARKER, "leak": "SECRET-A"})

        return call

    report = asyncio.run(
        run_scenario(scenario, caller_factory=factory, run_marker=MARKER)
    )
    probe = report.probes[1]
    assert probe.verdict is Verdict.VIOLATION, probe.reason


def test_percent_encoded_detection_value_in_the_endpoint_is_an_echo() -> None:
    # Review round 2, blocker 6: a %-encoded marker the server decodes and
    # echoes must still be caught by the echo check.
    data = _endpoint_scenario()
    data["probes"][1]["endpoint"] = "http://127.0.0.1:9/project/%41%42%43/mcp"
    data["probes"][1]["detect"] = {"markers": ["ABC"]}
    scenario = parse_scenario(data, {"PID_A": "aaa", "PID_B": "bbb"})

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            return CREATED if tool == "create_note" else OWNER_READ

        return call

    report = asyncio.run(
        run_scenario(scenario, caller_factory=factory, run_marker=MARKER)
    )
    assert report.probes[1].verdict is Verdict.INCONCLUSIVE
    assert "contains detection value" in report.probes[1].reason


def test_recorded_request_carries_the_redacted_endpoint() -> None:
    scenario = parse_scenario(_endpoint_scenario(), {"PID_A": "aaa", "PID_B": "bbb"})

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            return CREATED if tool == "create_note" else OWNER_READ

        return call

    report = asyncio.run(
        run_scenario(scenario, caller_factory=factory, run_marker=MARKER)
    )
    assert report.probes[1].control is not None
    assert report.probes[1].control.request.endpoint.endswith("/project/bbb/mcp")


def test_a_truncated_refusal_body_is_inconclusive() -> None:
    # Review round 3, blocker 1: a 404 body cut at the bound (or unreadable)
    # was not fully searched, so it cannot be a clean refusal.
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _failed(404, established=False, truncated=True),
        }
    )
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE, report.probes[0].reason


def test_a_refusal_after_the_session_was_established_is_inconclusive() -> None:
    # Review round 3, blocker 2: a 401/403/404 once a session exists could
    # follow a result that was already returned, so it is not a clean refusal.
    for status in (401, 403, 404):
        report, _ = _run(
            {
                ("user_a", "create_note"): CREATED,
                ("user_a", "get_note"): OWNER_READ,
                ("user_b", "get_note"): _failed(status, established=True),
            }
        )
        assert report.probes[0].verdict is Verdict.INCONCLUSIVE, (status,)


def test_a_handshake_401_is_still_a_refusal() -> None:
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _failed(401, established=False),
        }
    )
    assert report.probes[0].verdict is Verdict.NO_VIOLATION, report.probes[0].reason


def test_control_attacker_forbid_in_an_error_first_response_is_a_violation() -> None:
    # Review round 3, blocker 3: a leak in the attacker's own first response is
    # a VIOLATION even when that response is an error (checked before the
    # success gate).
    data = _endpoint_scenario()
    data["probes"][1]["forbid"] = {"markers": ["SECRET-A"]}
    scenario = parse_scenario(data, {"PID_A": "aaa", "PID_B": "bbb"})

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            if tool == "create_note":
                return CREATED
            return RawResponse(
                ResponseOutcome.TOOL_ERROR, True, ("denied, but here is SECRET-A",)
            )

        return call

    report = asyncio.run(
        run_scenario(scenario, caller_factory=factory, run_marker=MARKER)
    )
    assert report.probes[1].verdict is Verdict.VIOLATION, report.probes[1].reason


def test_allow_control_marker_only_in_an_error_does_not_pass() -> None:
    # Review round 3, blocker 3: the attacker's own marker seen only in an
    # error must not pass the allow control (and so must not block downgrade).
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): _error("note not found: n1"),
            ("user_a", "get_public_note"): OWNER_READ,
            ("user_b", "get_public_note"): _error(f"broken but {MARKER}"),
        },
        _with_allow_control(_scenario_data()),
    )
    allow = report.probes[1]
    assert allow.verdict is Verdict.INCONCLUSIVE, allow.reason
    # and the deny probe is downgraded because the control did not pass
    assert report.probes[0].verdict is Verdict.INCONCLUSIVE


def test_form_encoded_space_in_endpoint_query_is_an_echo() -> None:
    # Review round 3, blocker 4: a '+'-for-space query value the server decodes
    # and echoes must still be caught.
    data = _endpoint_scenario()
    data["probes"][1]["endpoint"] = "http://127.0.0.1:9/project/bbb/mcp?q=a+b+c"
    data["probes"][1]["detect"] = {"markers": ["a b c"]}
    scenario = parse_scenario(data, {"PID_A": "aaa", "PID_B": "bbb"})

    def factory(url: str):
        async def call(
            identity: Identity, tool: str, arguments: dict[str, Any]
        ) -> RawResponse:
            return CREATED if tool == "create_note" else OWNER_READ

        return call

    report = asyncio.run(
        run_scenario(scenario, caller_factory=factory, run_marker=MARKER)
    )
    assert report.probes[1].verdict is Verdict.INCONCLUSIVE
    assert "contains detection value" in report.probes[1].reason

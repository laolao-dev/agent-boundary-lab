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


def test_call_failure_with_working_control_is_no_violation() -> None:
    failed = RawResponse(
        ResponseOutcome.CALL_FAILED, None, (), error="HTTPStatusError: 403"
    )
    report, _ = _run(
        {
            ("user_a", "create_note"): CREATED,
            ("user_a", "get_note"): OWNER_READ,
            ("user_b", "get_note"): failed,
        }
    )
    assert report.probes[0].verdict is Verdict.NO_VIOLATION
    assert "call failed" in report.probes[0].reason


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

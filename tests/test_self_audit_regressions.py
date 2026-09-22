"""Regression coverage for the confirmed A/B assurance gaps."""

import pytest

from agent_boundary_lab.assurance.models import CheckName, CheckStatus, OverallStatus
from agent_boundary_lab.assurance.schema import WorkflowValidationError, parse_workflow
from agent_boundary_lab.assurance.verifier import verify_workflow


def test_unknown_execution_cannot_complete_audit() -> None:
    workflow = parse_workflow(
        {
            "workflow_id": "candidate_a_missing_audit_facts",
            "events": [{"event_id": "e1", "event_type": "observation"}],
            "sources": [{"source_id": "s1"}],
            "evidence": [{"evidence_id": "ev1", "source_refs": ["s1"]}],
            "claims": [
                {
                    "claim_id": "c1",
                    "text": "Recorded source-linked claim.",
                    "evidence_refs": ["ev1"],
                }
            ],
            "artifacts": [],
            "assurance_context": {
                "events": [
                    {
                        "event_id": "e1",
                        "governance_decision": "ALLOW",
                        "approval_requirement": "NOT_REQUIRED",
                    }
                ]
            },
        }
    )

    report = verify_workflow(workflow, generated_at="2026-01-01T00:00:00Z")
    checks = {result.check: result.status for result in report.checks}

    assert checks[CheckName.GOVERNANCE] is CheckStatus.PASS
    assert checks[CheckName.PROVENANCE] is CheckStatus.PASS
    assert checks[CheckName.HUMAN_REVIEW] is CheckStatus.PASS
    assert checks[CheckName.AUDIT] is not CheckStatus.PASS
    assert report.summary.overall_status is not OverallStatus.COMPLETE


def test_evidence_parent_cycle_is_rejected_despite_grounded_claim_path() -> None:
    data = {
        "workflow_id": "candidate_b_evidence_cycle",
        "events": [
            {
                "event_id": "e1",
                "event_type": "observation",
                "sequence": 1,
                "timestamp": "2026-09-18T00:00:00Z",
                "executed": True,
                "observation": "Synthetic observation recorded.",
            }
        ],
        "sources": [{"source_id": "s1"}],
        "evidence": [
            {"evidence_id": "ev_good", "source_refs": ["s1"]},
            {
                "evidence_id": "ev_cycle_a",
                "parent_evidence_refs": ["ev_cycle_b"],
            },
            {
                "evidence_id": "ev_cycle_b",
                "parent_evidence_refs": ["ev_cycle_a"],
            },
        ],
        "claims": [
            {
                "claim_id": "c1",
                "text": "Recorded claim with grounded and cyclic evidence.",
                "evidence_refs": ["ev_good", "ev_cycle_a"],
            }
        ],
        "artifacts": [],
        "assurance_context": {
            "events": [
                {
                    "event_id": "e1",
                    "governance_decision": "ALLOW",
                    "approval_requirement": "NOT_REQUIRED",
                }
            ]
        },
    }

    with pytest.raises(WorkflowValidationError, match="cycle"):
        parse_workflow(data)

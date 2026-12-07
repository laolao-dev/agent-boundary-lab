"""Cross-identity (A/B) authorization probe for MCP servers (OWASP MCP07)."""

from agent_boundary_lab.authz.models import AuthzReport, Scenario, Verdict
from agent_boundary_lab.authz.report import report_json, report_markdown
from agent_boundary_lab.authz.runner import run_scenario
from agent_boundary_lab.authz.scenario import (
    ScenarioValidationError,
    load_scenario,
    parse_scenario,
)

__all__ = [
    "AuthzReport",
    "Scenario",
    "ScenarioValidationError",
    "Verdict",
    "load_scenario",
    "parse_scenario",
    "report_json",
    "report_markdown",
    "run_scenario",
]

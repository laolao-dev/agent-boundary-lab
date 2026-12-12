"""Cross-identity (A/B) authorization probe for MCP servers (OWASP MCP07)."""

from agent_boundary_lab.authz.models import (
    AuthzReport,
    Expectation,
    Scenario,
    Verdict,
)
from agent_boundary_lab.authz.report import report_json, report_markdown
from agent_boundary_lab.authz.runner import run_scenario
from agent_boundary_lab.authz.scenario import (
    ScenarioValidationError,
    load_env_file,
    load_scenario,
    parse_scenario,
    retarget,
)

__all__ = [
    "AuthzReport",
    "Expectation",
    "Scenario",
    "ScenarioValidationError",
    "Verdict",
    "load_env_file",
    "load_scenario",
    "parse_scenario",
    "report_json",
    "report_markdown",
    "retarget",
    "run_scenario",
]

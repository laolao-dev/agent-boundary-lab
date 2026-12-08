"""Command-line interface for Agent Boundary Lab."""

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, replace
from pathlib import Path
from urllib.parse import urlparse

from agent_boundary_lab.assurance.models import ArtifactRole, OverallStatus
from agent_boundary_lab.assurance.schema import WorkflowValidationError, load_workflow
from agent_boundary_lab.assurance.verifier import verify_workflow
from agent_boundary_lab.authz import (
    ScenarioValidationError,
    Verdict,
    load_env_file,
    load_scenario,
    report_json,
    report_markdown,
    run_scenario,
)
from agent_boundary_lab.langsmith_adapter import (
    LangSmithImportError,
    LangSmithTraceAdapter,
)

DEFAULT_REPORT_PATH = Path("artifacts/assurance_report.json")
DEFAULT_AUTHZ_REPORT_PATH = Path("artifacts/authz_report.json")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="abl")
    subparsers = parser.add_subparsers(dest="command", required=True)
    verify = subparsers.add_parser(
        "verify", help="verify a research-workflow JSON document"
    )
    verify.add_argument("workflow", type=Path)
    verify.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help=f"report path (default: {DEFAULT_REPORT_PATH.as_posix()})",
    )
    importer = subparsers.add_parser(
        "import", help="normalize an external trace into a workflow"
    )
    formats = importer.add_subparsers(dest="import_format", required=True)
    langsmith = formats.add_parser(
        "langsmith", help="import one LangSmith CLI trace-export JSONL file"
    )
    langsmith.add_argument("input", type=Path)
    langsmith.add_argument("--output", type=Path, required=True)
    authz = subparsers.add_parser(
        "authz",
        help="probe an MCP server for cross-identity (A/B) data access",
    )
    authz.add_argument("scenario", type=Path)
    authz.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_AUTHZ_REPORT_PATH,
        help=(
            "JSON report path; Markdown is written next to it with .md "
            f"(default: {DEFAULT_AUTHZ_REPORT_PATH.as_posix()})"
        ),
    )
    authz.add_argument("--url", help="override the scenario's server URL")
    authz.add_argument(
        "--env-file",
        type=Path,
        help=(
            "KEY=VALUE file for ${KEY} references in header values (e.g. "
            "credentials kept out of the scenario); values are never printed"
        ),
    )
    return parser


def _authz(
    scenario_path: Path, output: Path, url: str | None, env_file: Path | None = None
) -> int:
    try:
        # Only the explicit --env-file feeds ${NAME}; never os.environ.
        env = load_env_file(env_file) if env_file is not None else {}
        scenario = load_scenario(scenario_path, env)
    except ScenarioValidationError as error:
        print(f"SCENARIO_VALIDATION_ERROR: {error}", file=sys.stderr)
        return 2
    if url is not None:
        if urlparse(url).scheme not in {"http", "https"}:
            print(
                f"SCENARIO_VALIDATION_ERROR: --url: not http(s): {url}", file=sys.stderr
            )
            return 2
        scenario = replace(scenario, server_url=url)
    markdown = output.with_suffix(".md")
    # Checked before any call: a report must not overwrite the scenario, and
    # the JSON and Markdown copies must not overwrite each other.
    if output.suffix.lower() == ".md":
        print(
            "SCENARIO_VALIDATION_ERROR: --output: must not end in .md "
            "(the Markdown copy is written next to the JSON report)",
            file=sys.stderr,
        )
        return 2
    if scenario_path.resolve() in {output.resolve(), markdown.resolve()}:
        print(
            "SCENARIO_VALIDATION_ERROR: --output: would overwrite the scenario file",
            file=sys.stderr,
        )
        return 2

    report = asyncio.run(run_scenario(scenario))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report_json(report), encoding="utf-8", newline="\n")
    markdown.write_text(report_markdown(report), encoding="utf-8", newline="\n")
    summary = report.summary
    print(f"scenario_id={report.scenario_id}")
    print(f"server={report.server_url}")
    print(f"verdict={summary.verdict.value}")
    print(
        f"probes={summary.probes} violations={summary.violations} "
        f"no_violations={summary.no_violations} inconclusive={summary.inconclusive}"
    )
    for probe in report.probes:
        print(
            f"probe {probe.probe_id} [expect={probe.expect.value}]: "
            f"{probe.verdict.value}: {probe.reason}"
        )
    print(f"report={output}")
    print(f"markdown={markdown}")
    return 0 if summary.verdict is Verdict.NO_VIOLATION else 1


def _import_langsmith(input_path: Path, output: Path) -> int:
    try:
        workflow = LangSmithTraceAdapter().import_file(input_path)
    except LangSmithImportError as error:
        print(f"LANGSMITH_IMPORT_ERROR: {error}", file=sys.stderr)
        return 2

    created = False
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            created = True
            stream.write(
                json.dumps(
                    asdict(workflow), indent=2, sort_keys=True, ensure_ascii=False
                )
                + "\n"
            )
    except OSError as error:
        if created:
            output.unlink(missing_ok=True)
        print(
            f"LANGSMITH_IMPORT_ERROR: {input_path}: cannot write {output}: {error}",
            file=sys.stderr,
        )
        return 2

    final_output = any(
        artifact.artifact_role is ArtifactRole.FINAL_OUTPUT
        for artifact in workflow.artifacts
    )
    print(f"workflow_id={workflow.workflow_id}")
    print(f"events={len(workflow.events)}")
    print(f"candidate_sources={len(workflow.sources)}")
    print(f"final_output_identified={str(final_output).lower()}")
    print("provenance_governance_approval=unknown")
    print(f"workflow={output}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    args = _parser().parse_args(argv)
    if args.command == "authz":
        return _authz(args.scenario, args.output, args.url, args.env_file)
    if args.command == "import":
        if args.import_format == "langsmith":
            return _import_langsmith(args.input, args.output)
        return 2
    if args.command != "verify":
        return 2
    try:
        workflow = load_workflow(args.workflow)
    except WorkflowValidationError as error:
        print(f"WORKFLOW_VALIDATION_ERROR: {error}", file=sys.stderr)
        return 2

    report = verify_workflow(workflow)
    output: Path = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"workflow_id={report.workflow_id}")
    print(f"status={report.summary.overall_status.value}")
    print(f"findings={report.summary.total_findings}")
    print(f"report={output}")
    return 0 if report.summary.overall_status is OverallStatus.COMPLETE else 1


if __name__ == "__main__":
    raise SystemExit(main())

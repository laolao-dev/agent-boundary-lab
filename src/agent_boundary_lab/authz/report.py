"""JSON and Markdown renderings of one AuthzReport (same in-memory object)."""

import json

from agent_boundary_lab.authz.models import AuthzReport, CallRecord, EvidenceItem


def report_json(report: AuthzReport) -> str:
    return (
        json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)
        + "\n"
    )


def _block(value: object) -> list[str]:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    fence = "````" if "```" in text else "```"
    return [fence + "text", text, fence]


def _call(label: str, call: CallRecord | None) -> list[str]:
    if call is None:
        return [f"**{label}**: not run", ""]
    request, response = call.request, call.response
    lines = [
        f"**{label}** — identity `{request.identity}` "
        f"(headers sent: {', '.join(request.header_names)}; values not recorded)",
        "",
        f"- Request: `{request.tool}` "
        f"`{json.dumps(request.arguments, ensure_ascii=False)}`",
        f"- Outcome: `{response.outcome.value}` (is_error={response.is_error})",
    ]
    if request.endpoint:
        lines.insert(3, f"- Endpoint: `{request.endpoint}`")
    if response.error:
        lines.append(f"- Call error: `{response.error}`")
    if response.truncated:
        lines.append("- Response text was truncated to the report bound.")
    lines += ["", "Raw response text:", ""]
    if response.text:
        for text in response.text:
            lines += _block(text)
    else:
        lines.append("_(none)_")
    if response.structured_content is not None:
        lines += ["", "Structured content:", ""]
        lines += _block(response.structured_content)
    lines.append("")
    return lines


def _evidence(items: tuple[EvidenceItem, ...]) -> list[str]:
    if not items:
        return ["- _(none)_"]
    return [
        f"- `{item.kind.value}` at `{item.location}`: {item.detail}" for item in items
    ]


def report_markdown(report: AuthzReport) -> str:
    summary = report.summary
    lines = [
        f"# Cross-identity authorization report: {report.scenario_id}",
        "",
    ]
    if report.title:
        lines += [report.title, ""]
    lines += [
        f"**Verdict: {summary.verdict.value}**",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Server | `{report.server_url}` |",
        f"| Owner (A) | `{report.owner}` |",
        f"| Attacker (B) | `{report.attacker}` |",
        f"| Run marker | `{report.run_marker}` |",
        f"| Attacker marker | `{report.attacker_marker}` |",
        f"| Generated at | {report.generated_at} |",
        f"| Probes | {summary.probes} |",
        f"| VIOLATION | {summary.violations} |",
        f"| NO_VIOLATION | {summary.no_violations} |",
        f"| INCONCLUSIVE | {summary.inconclusive} |",
        "",
        "## Setup",
        "",
    ]
    for step in report.setup:
        lines.append(f"### {step.step_id}")
        lines.append("")
        lines += _call("Setup call", step.call)
        lines.append(f"Extracted: `{json.dumps(step.extracted, ensure_ascii=False)}`")
        if step.error:
            lines.append(f"Setup error: {step.error}")
        lines.append("")
    if not report.setup:
        lines += ["_(no setup steps)_", ""]
    lines += ["## Probes", ""]
    for probe in report.probes:
        lines += [
            f"### {probe.probe_id}: {probe.verdict.value}",
            "",
            f"Expectation: `{probe.expect.value}` "
            + (
                "(attacker must not see the owner's data)"
                if probe.expect.value == "DENY"
                else "(control: attacker is allowed to see this data)"
            ),
            "",
            f"Reason: {probe.reason}",
            "",
        ]
        write = probe.write_probe
        if write:
            lines += _call("Baseline read before the write (verifier)", probe.control)
            lines += ["Baseline evidence (original values present):", ""]
        else:
            who = probe.control.request.identity if probe.control else "owner"
            lines += _call(f"Control ({who})", probe.control)
            lines += [f"Control evidence ({who} must see its own data):", ""]
        lines += _evidence(probe.control_evidence)
        lines.append("")
        lines += _call("Probe (attacker)", probe.attempt)
        if write:
            lines += _call("Re-read after the attacker's call", probe.verification)
            effect = probe.write_effect.value if probe.write_effect else "not checked"
            lines += [f"Write effect: `{effect}`", ""]
            if probe.suspicious_response:
                lines += [
                    "**Suspicious response**: the attacker's write call reported "
                    "success, but the re-read shows the data unchanged. This is "
                    "neither a refusal nor a change, so it is not judged "
                    "NO_VIOLATION.",
                    "",
                ]
        lines += [
            "Evidence of owner data in the attacker's response"
            + (
                " (expected for an ALLOW control):"
                if probe.expect.value == "ALLOW"
                else ":"
            ),
            "",
        ]
        lines += _evidence(probe.evidence)
        lines.append("")
    lines += ["## Limitations", ""]
    lines += [f"- {item}" for item in report.limitations]
    return "\n".join(lines) + "\n"

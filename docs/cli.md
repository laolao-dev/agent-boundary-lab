# `abl` CLI (v0.2 alpha)

Install from this repository with Python 3.12 and `uv`:

```console
uv sync --locked
uv run abl verify examples/research_workflow.json
```

General form: `abl verify <workflow.json> [--output <report.json>]`. From the
repository root, the default output is `artifacts/assurance_report.json`.
The CLI creates its parent directory and writes UTF-8 JSON with sorted keys.
Use `--output` to choose another path. The console prints `workflow_id`,
`status`, `findings`, and `report` path; the four check statuses and detailed
findings are in the JSON file.

| Exit code | Meaning |
| --- | --- |
| `0` | All current checks are `PASS`; overall `COMPLETE`. |
| `1` | Report written, but overall `INCOMPLETE`. This includes any `PARTIAL`, `FAIL`, or `NOT_EVALUATED`. |
| `2` | Invalid CLI arguments, missing/unreadable input, invalid JSON, or workflow structural validation failure. |

The checked-in example intentionally returns **1**. A representative console
run from the repository root is:

```text
workflow_id=literature_review_v02_preview
status=INCOMPLETE
findings=3
report=artifacts\assurance_report.json
```

Path separators vary by platform. The matching [sanitized example report](../examples/assurance_report.example.json)
shows `GOVERNANCE=FAIL`, `PROVENANCE=PARTIAL`, `HUMAN_REVIEW=FAIL`, and
`AUDIT=PASS`. The runtime report includes `generated_at`; the checked-in copy
omits that timestamp for stable review. Read [report semantics](assurance-semantics.md)
and the [input schema](workflow-schema.md) before interpreting findings.

## `abl authz`: cross-identity (A/B) probe

General form: `abl authz <scenario.json> [--url <mcp-url>] [--output <report.json>]`.
Unlike `verify`, this command **connects to a running MCP server** over
Streamable HTTP. The scenario declares two identities (name + auth headers),
`setup` calls made as the owner (A) with `extract` into `{{variables}}`, and
read-only `probes` made as the attacker (B). `{{run_marker}}` is a fresh
per-run value the owner plants; B receiving it (or a declared field value) is a
`VIOLATION`. Each probe is first called as the owner as a control; if the owner
cannot see its own data the probe is `INCONCLUSIVE`, never `NO_VIOLATION`.
The attacker counts as refused only on a tool error or when the last HTTP POST
of its call got 401/403; a timeout, connection error, other HTTP failure or
truncated response is `INCONCLUSIVE`. Owner data inside any error text,
including a refused call's, is still a `VIOLATION`. A probe whose request already contains a detection value (a
marker or field value the server could echo) is `INCONCLUSIVE` without being
sent. A scenario whose two identities send the same credentials is rejected.

The JSON report (default `artifacts/authz_report.json`) and a Markdown copy
with the same stem record each request (header names only, never values), the
raw response, the verdict and the evidence. Header values a server echoes back
are replaced with `[REDACTED]` before anything is recorded. `--output` must not
end in `.md` or point at the scenario file (exit `2`, checked before any call).
The check compares paths; it does not detect a pre-existing symlink or hard
link that makes two of these paths the same file. Probes are called as the
owner and the attacker, so they must be read-only: ABL cannot verify that a
tool has no side effects.

| Exit code | Meaning |
| --- | --- |
| `0` | Every probe is `NO_VIOLATION`. |
| `1` | At least one `VIOLATION`, or a probe is `INCONCLUSIVE`. |
| `2` | Invalid arguments or scenario validation failure. |

Example against the local fixture `targets/idor_notes_server` (vulnerable and
`--fixed` negative control): see `examples/authz_idor_notes.json` and the
reports in `artifacts/authz/`.

The default `verify` example uses local synthetic data and makes no external calls.
`abl verify` reads a recorded JSON workflow; it is not a universal interceptor
for a running research agent. Output write failures are ordinary I/O errors,
not the workflow-validation exit code `2`.

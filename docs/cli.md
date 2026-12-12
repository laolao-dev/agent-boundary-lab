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

General form: `abl authz <scenario.json> [--url <mcp-url>] [--env-file <file>] [--output <report.json>]`.
Unlike `verify`, this command **connects to a running MCP server** over
Streamable HTTP. The scenario declares two identities (name + auth headers),
`setup` calls made as the owner (A) (or, with `"as": "attacker"`, as B) with
`extract` into `{{variables}}` (a step may also `check` result paths against
expected values, e.g. `"check": {"private": "true"}`: booleans and null are
compared in JSON spelling, and a mismatch or missing path stops the run as a
setup failure, `INCONCLUSIVE`), and `probes` made as the attacker (B). `{{run_marker}}` is a fresh
per-run value the owner plants; B receiving it (or a declared field value) is a
`VIOLATION`. Each probe is first called as the owner as a control; if the owner
cannot see its own data the probe is `INCONCLUSIVE`, never `NO_VIOLATION`. A
probe may set `"control": "attacker"` to make that pre-check call as the
attacker instead of the owner (default `"owner"`): an expected-allow control
over the attacker's own, separately-addressed resource needs this, since the
owner cannot reach it.
The attacker counts as refused on a tool error or when the HTTP POST of its
call got 401/403. A read probe also accepts 404, but only when it refused the
MCP handshake (no POST of the session succeeded): the control reached the data
at the same endpoint, so such a 404 is the server hiding the resource (as
Langflow hides another user's project), not a missing endpoint. A 404 after the
session was established, a timeout, a connection error, other HTTP failure or a
truncated response is `INCONCLUSIVE`. A tool result that already arrived is not
discarded if tearing the session down then fails. Owner data inside any error text,
including a refused call's, is still a `VIOLATION`. A probe whose request already contains a detection value (a
marker or field value the server could echo) is `INCONCLUSIVE` without being
sent. A scenario whose two identities send the same credentials is rejected.

A probe may set `"expect": "allow"` (default `"deny"`): the attacker is
entitled to that data (for example a public item), so the probe is a control
showing the attacker's credentials and call path work. If the attacker cannot
read it, that probe is `INCONCLUSIVE` and every deny probe's `NO_VIOLATION` in
the run is downgraded to `INCONCLUSIVE` (a refusal may only mean the
attacker's token is broken); a `VIOLATION` stays a `VIOLATION`. An
expected-allow read probe may also set `forbid` (`markers` and/or `fields`,
like `detect`): owner data that must not come back with the allowed data, for
example a search control that must not also list the private item. Finding it
is a `VIOLATION`; a `forbid` value already in the request makes the probe
`INCONCLUSIVE`, as for `detect`. Deny probes and write probes do not take
`forbid` (their `detect` already is the leak check).

A probe with a `verify` block is a **write probe** (for example B updating or
deleting A's item). The owner never repeats a write as a control. Instead the
verifier (`"as": "owner"`, required for deny probes) calls `verify.tool` before
the attacker's call, and must see every `verify.fields` path holding its
original value, or the write is not sent (`INCONCLUSIVE`). It calls it again
afterwards. The re-read's views (structured content, each text item that
parses as JSON, and the error text of a tool error) are judged only when they
all agree. A view that holds none of the verified fields (another response
shape) is left out; if every view lacks a verified field, the probe is
`INCONCLUSIVE`:

- every view contains `{{attacker_marker}}` (a fresh per-run value for content
  B writes; ignored if the baseline already contained it), the views agree
  on every verified field and the marker is in a verified field (a marker
  only in metadata, with the fields unchanged, is `INCONCLUSIVE`), or the re-read is a tool error where every view
  (each error text, the structured content) contains a `verify.not_found`
  text and no view still holds a verified field: `VIOLATION`;
- anything else that is not "unchanged" is `INCONCLUSIVE`: the re-read fails,
  is truncated or lacks a verified field; views disagree on a field (with or
  without the marker, even if each holds a different new value); the marker
  is in some views only; the error says "not found" while another view still
  holds the data or says something else (for example a `403`); or every view
  shows the same new value but no marker (the change cannot be attributed to
  B's call);
- every view holds the original values, `{{attacker_marker}}` appears
  nowhere in the re-read (not in a view left out for lacking the fields, not
  in metadata, not in error text), and B refused: `NO_VIOLATION`. B's marker
  anywhere in the owner's re-read rules out `NO_VIOLATION`: at best the probe
  is `INCONCLUSIVE`, never a missed write. A
  deny write probe must list `verify.refused` texts (for example `403 Forbidden`); only a tool error
  containing one, or an HTTP 401/403, is a refusal. Any other tool error is
  `INCONCLUSIVE`: the write may have failed before any permission check;
- data unchanged but B's call reported success: `INCONCLUSIVE`, flagged as a
  suspicious response in both reports.

`not_found` and `refused` texts may not be empty; one that becomes empty after
`{{variable}}` substitution makes the probe `INCONCLUSIVE` without sending
anything (an empty text would match every error).

An expected-allow write probe (B writing its own item, verified as the
attacker) must set `verify.effect` to `"modified"` (an update) or `"gone"`
(a delete); a deny write probe may not set it. The control passes only if
B's call succeeds and the re-read shows exactly that effect by the same rules
(B's marker in every view, or every view saying it is gone), so an update
that deleted the item does not pass as an update.
`detect` is optional on write probes; if given, owner data in B's write
response (including a refusal's error text) is a `VIOLATION` whatever the
re-read shows: the same evidence as a read probe's leak. This is checked
first, so it holds for an expected-allow write control too: B's own write
succeeding does not excuse owner data in its response. With `detect` set, a
control whose response was truncated is `INCONCLUSIVE`, not passed. Write probes change data on a vulnerable
server: run them only against a disposable instance.

Header values, `server.url` and a probe's `endpoint` may reference `${NAME}`,
so credentials and per-deployment ids (for example a Langflow project id in the
MCP URL) stay out of the scenario file. Names resolve **only** from the
`KEY=VALUE` lines of `--env-file` (blank lines and `#` comments ignored), never
from the process environment: a scenario someone else wrote, pointed at their
own server, cannot pull `${GITHUB_TOKEN}` or any other ambient secret into a
header. An unset or empty name is a validation error (exit `2`, before any
call); values are never printed. Only run a scenario whose `server.url` you
trust with the env file's credentials.

A probe may set `endpoint` to its own MCP URL, overriding `server.url` for both
its control and attacker calls. It must be the **same origin** (scheme and
host:port) as `server.url`, so the identity headers are never sent to another
host; only the path and query may differ. Use it when the resource owner is
encoded in the URL rather than in a header — for example a per-project endpoint
`.../mcp/project/${PROJECT_A}/streamable` for the deny probe and
`.../project/${PROJECT_B}/streamable` for the attacker's own-resource control
(which also sets `"control": "attacker"`). `--url` retargets the whole scenario:
it replaces `server.url` and rebases every `endpoint` onto the new origin,
keeping each path, so no probe is left pointing at the old instance.

Put credentials in **headers**, never in `server.url` or `endpoint`: those URLs
are recorded in the report (with known header values redacted), but a secret
placed only in the URL is not scrubbed. `server.url` and `endpoint` do accept
`${NAME}` for non-secret, per-deployment ids such as a project id.

The JSON report (default `artifacts/authz_report.json`) and a Markdown copy
with the same stem record each request (header names only, never values), the
raw response, the verdict and the evidence. Header values a server echoes back
are replaced with `[REDACTED]` before anything is recorded. `--output` must not
end in `.md` or point at the scenario file (exit `2`, checked before any call).
The check compares paths; it does not detect a pre-existing symlink or hard
link that makes two of these paths the same file. Read probes (no `verify`) are
called as the owner and the attacker, so they must be read-only: ABL cannot
verify that a tool has no side effects.

| Exit code | Meaning |
| --- | --- |
| `0` | Every probe is `NO_VIOLATION`. |
| `1` | At least one `VIOLATION`, or a probe is `INCONCLUSIVE`. |
| `2` | Invalid arguments or scenario validation failure. |

Example against the local fixture `targets/idor_notes_server` (vulnerable and
`--fixed` negative control): see `examples/authz_idor_notes.json` and the
reports in `artifacts/authz/`. Real target: a local, pinned Memos 26.11.3
instance (`targets/memos/`, `examples/authz_memos.json`, results and coverage
in `artifacts/authz/memos/`), and a local, pinned Gitea 28.4.0 reached through
gitea-mcp 1.13.0 (`targets/gitea/`, `examples/authz_gitea.json`, results and
coverage in `artifacts/authz/gitea/`).

The default `verify` example uses local synthetic data and makes no external calls.
`abl verify` reads a recorded JSON workflow; it is not a universal interceptor
for a running research agent. Output write failures are ordinary I/O errors,
not the workflow-validation exit code `2`.

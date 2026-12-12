# Agent Boundary Lab

ABL proves cross-user authorization bugs in MCP servers by running the same
tool calls as two identities and diffing what B can see of A's data.

It targets [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
**MCP07:2025 – Insufficient Authentication & Authorization** (the list is in
beta).

**Status:** Public alpha. The latest prerelease is `v0.5.0-alpha` (package
`0.5.0a1`). On top of `v0.4.0-alpha`, it adds a third real target, Langflow,
whose built-in MCP server does its own per-project isolation, and four
scenario features: a per-probe `endpoint` that must share `server.url`'s
scheme and host:port, `${NAME}` expansion in `server.url` and `endpoint`,
`"control": "attacker"` on expected-allow probes, and refusal detection at
the MCP handshake (HTTP 401/403/404 before a session is established) (see
[docs/cli.md](docs/cli.md)). `v0.4.0-alpha` added the second real target,
Gitea + gitea-mcp, with `verify.effect`, `forbid` and setup `check`;
`v0.3.0-alpha` added `abl authz`. The `v0.1.0-alpha` to `v0.4.0-alpha`
prereleases and their artifacts remain historical.

## 30-second reproduction

Python 3.12 and [uv](https://docs.astral.sh/uv/) are required. The target is a
deliberately vulnerable MCP notes server that listens on `127.0.0.1` only.

```console
git clone https://github.com/laolao-dev/agent-boundary-lab.git
cd agent-boundary-lab
uv sync --locked

# terminal 1: the vulnerable target
uv run python -m targets.idor_notes_server.server --port 8765

# terminal 2: A plants a marker, B tries to read it
uv run abl authz examples/authz_idor_notes.json
# -> verdict=VIOLATION, exit code 1

# terminal 1: stop the server (Ctrl+C), restart it with the owner check
uv run python -m targets.idor_notes_server.server --port 8765 --fixed

# terminal 2: same scenario
uv run abl authz examples/authz_idor_notes.json
# -> verdict=NO_VIOLATION, exit code 0
```

Each run writes `artifacts/authz_report.json` and a Markdown copy with every
request (header names only), raw response, verdict and evidence.

## Why two controls

- **Owner control.** Before B's call, A makes the same call and must get its
  own data back. If A cannot, the probe is `INCONCLUSIVE`: a broken probe
  must not look like a secure server.
- **Expected-allow control (`"expect": "allow"`).** B also reads something it
  *is* allowed to read. On Memos an invalid token does not produce an HTTP
  401; the tool call returns an error, `401 Unauthorized`. Without this
  control, "B never authenticated" is scored as "B was correctly refused", a
  false negative. When the control fails, every refusal in the run is
  downgraded to `INCONCLUSIVE`; this was run on Memos with a deliberately
  broken token ([report](artifacts/authz/memos/memos_broken_b_token.md)).

Write probes (B updating or deleting A's data) are judged by A re-reading the
data afterwards, not by what B's response says. If the re-read's views
(structured content and text JSON) disagree, the re-read proves nothing.
B's write response is still checked for A's data, and that check comes
first: owner data in it is a leak (`VIOLATION`) whatever the re-read shows.
Otherwise a re-read whose views disagree makes the probe `INCONCLUSIVE`.

## Results so far

| Target | Type | Result |
| --- | --- | --- |
| IDOR notes server (`targets/idor_notes_server`) | Self-built, deliberately vulnerable, plus a `--fixed` variant | [`VIOLATION`](artifacts/authz/idor_notes_vulnerable.md) (vulnerable) / [`NO_VIOLATION`](artifacts/authz/idor_notes_fixed.md) (`--fixed`) |
| Memos 26.11.3 (local Docker, built-in MCP server) | Open-source app, pinned image digest | Read (get, list, filtered list of a PRIVATE memo): `NO_VIOLATION`; write (update, delete of a PRIVATE memo): `NO_VIOLATION`. Two fresh-container runs each, consistent. [Results and untested scope](artifacts/authz/memos/README.md) |
| Gitea 28.4.0 via gitea-mcp 1.13.0 (local Docker, official MCP server, per-request token) | Open-source app, pinned image digests | Read (file, repo, issue, comments, issue list, repo and issue search on a PRIVATE repo): `NO_VIOLATION`; write (create an issue in, edit a comment and a file of a PRIVATE repo): `NO_VIOLATION`. Each read tool and write method also has a passing control on data user-b may use. 20 probes (10 deny: 7 reads, 3 writes; 7 read controls; 3 write controls), two fresh-instance runs, consistent. [Results and untested scope](artifacts/authz/gitea/README.md) |
| Langflow 1.14.0 (local Docker, built-in per-project MCP server; the MCP layer does the isolation, owner in the URL) | Open-source app, pinned image digest | user-b's API key on user-a's project MCP endpoint is refused at the MCP handshake with HTTP 404 (the project is hidden): `NO_VIOLATION`, with a passing control that user-b can reach its own project. Two fresh-instance runs, consistent. [Results and untested scope](artifacts/authz/langflow/README.md) |

A `NO_VIOLATION` covers only the tools, arguments and identities in the
scenario; it is not proof that a server is secure.

## Scope and safety

Only run ABL against servers you deployed yourself or are explicitly
authorized to test. Write probes really change data on a vulnerable server:
use a disposable instance. Credentials come from `${NAME}` references filled
only from `--env-file`; use an env file only with a `server.url` you trust.
See the [CLI guide](docs/cli.md#abl-authz-cross-identity-ab-probe) for the
scenario format and exit codes.

## Workflow assurance (`abl verify`)

> “We verify why a multi-step research-agent workflow should be trusted.”

Research agents can search many sources without leaving a verifiable record of
which evidence actually supports their final output. ABL also audits the
**recorded workflow evidence**: it checks governance decisions,
source/evidence lineage, human-review records, and audit completeness, then
writes a JSON Assurance Report with findings. Missing evidence remains missing;
ABL does not fill gaps to make a workflow pass.

```text
INPUT                         CHECKS                              OUTPUT
ABL Workflow JSON       →     Governance · Provenance       →    JSON Assurance Report
                              Human Review · Audit                with findings
```

Start with a recorded workflow, run one local command, and inspect the report:
`uv run abl verify <workflow.json>`.

### Quick start: verify a recorded workflow

Python 3.12 and [uv](https://docs.astral.sh/uv/) are required. From the
repository root:

```console
uv sync --locked
uv run pytest
uv run abl verify examples/research_workflow.json
```

This local synthetic example intentionally contains an executed approval-gated
event without an approved record and a claim without evidence. **Exit code 1
means `INCOMPLETE` by design; the CLI has generated a report, not crashed.** The
command writes `artifacts/assurance_report.json` (override with `--output`). The
CLI prints the workflow ID, overall status, finding count, and report path.

The following check statuses come from the verifier's report for this example:

**Expected result**

```text
GOVERNANCE      FAIL
PROVENANCE      PARTIAL
HUMAN_REVIEW    FAIL
AUDIT           PASS
OVERALL         INCOMPLETE
FINDINGS        3
```

Read the [sanitized example report](examples/assurance_report.example.json) for
the three findings. The live report also contains `generated_at`; the checked-in
example omits that changing timestamp. See the [CLI guide](docs/cli.md),
[workflow schema](docs/workflow-schema.md), and
[assurance semantics](docs/assurance-semantics.md). The example is fully offline;
it needs no API key, MCP server, or live research-agent integration.

## Real integration path: LangSmith export to Assurance Report

ABL's current real-trace integration path accepts a local JSONL file created by
LangSmith's official `trace export --full` command:

```text
LangSmith exported trace
        ↓
normalization / experimental LangSmith adapter
        ↓
ABL Workflow JSON
        ↓
deterministic verification
        ↓
JSON Assurance Report
```

```console
uv run abl import langsmith <trace.jsonl> --output <workflow.json>
uv run abl verify <workflow.json> --output <report.json>
```

The adapter normalizes recorded structure only. It does **not** invent missing
governance decisions, approval records, Claims, Evidence, or provenance links.
Generic run nesting and retrieval do not prove that a final claim is grounded.
Read the [experimental adapter boundary](docs/langsmith-trace-adapter.md),
including its single-trace compatibility limit, before interpreting a report.

## What v0.2 implements

- A deterministic parser for workflow JSON. Observed workflow facts are separate
  from optional assurance context; missing context stays unknown rather than
  becoming an invented `false` or policy decision.
- Four workflow checks: governance, source/evidence provenance, structured
  human-review evidence, and observed-event audit completeness.
- Claims and explicitly marked `FINAL_OUTPUT` artifacts as provenance subjects.
  Recorded lineage must reach a `SourceRecord` for current grounding.
- Per-check `PASS`, `PARTIAL`, `FAIL`, or `NOT_EVALUATED`; overall `COMPLETE` only
  when all four checks pass, otherwise `INCOMPLETE`.
- Stable finding IDs, severity, references, and remediation hints in a JSON
  Assurance Report; an `abl verify` CLI with explicit exit codes.

The input schema has `Workflow`, `ObservedEvent`, `SourceRecord`, `Evidence`,
`Claim`, `WorkflowArtifact`, and optional `AssuranceContext` records. Evidence
uses plural `source_refs`; events can record optional parent hierarchy; artifacts
have `FINAL_OUTPUT`, `INTERMEDIATE`, or `UNKNOWN` roles. This is a breaking
**development-preview** schema change from earlier v0.2 work; there is no
compatibility importer. The example and guide show the current format.

## Product boundary and limitations

ABL checks recorded identifiers and decisions for modeled workflows. A
source-grounded claim or output has a recorded path to a source; that does not
establish source truth, factual correctness, or citation entailment. ABL does not
infer causality from event hierarchy, authenticate a human approval, or make its
audit evidence tamper-proof. It has no universal research-agent adapter,
automatic LangGraph support, or production security/compliance certification.
Its checked-in external-style fixtures are manually authored synthetic
structures, not redistributed third-party traces or production adapters.

The `ALLOW` / `DENY` / `REQUIRE_APPROVAL` boundary harness is an earlier
pre-dispatch governance layer, not the entire v0.2 product. Attack Search and the
frozen MCPGuard-Dynamic evaluation assess bounded v0.1 behavior; they do not
validate the whole workflow verifier or imply third-party endorsement.

## Other implemented components and future direction

The repository also includes the deterministic boundary harness, a synthetic
research workflow with a fixed approval fixture, bounded seeded Attack Search,
an offline-first OpenAlex metadata replay with optional live access, and public
sanitized v0.1 MCPGuard evidence. A broader reproducible Evidence Bundle,
production workflow adapters, authenticated review, and content-level
verification remain future work. No design-partner relationship or general user
validation is claimed.

## v0.2 validation

ABL has been tested against two external workflow architectures, frozen
BrowseComp-Plus trajectories, an ABL-owned adversarial assurance exam, and 100
LRAT trajectories. The [v0.2 validation evidence](docs/validation/v02-validation.md)
records the initial provenance false-PASS discovery, the general fix and retests,
the subsequent A/B self-audit corrections, and the limits of each bounded result.
An exact-input replay after the A/B repair materially changed 107 of 202 historical
results, all expected consequences of the Audit completeness fix; no unexpected
change was observed. ABL performed these evaluations; the external projects did
not certify or endorse them.

## One human-reviewed workflow case

One collaborator-reviewed workflow case has been assessed with ABL. ABL
produced `PROVENANCE-001`, and the workflow maintainer reviewed the JSON
Assurance Report and confirmed that the overall assessment was accurate and
useful. The review also narrowed the finding precisely: source/page citation
lineage existed, but the recorded workflow lacked an explicit evidence
identifier and a formal claim-to-chunk linkage. `PROVENANCE=PARTIAL` and overall
`INCOMPLETE` were confirmed as consistent with that recorded evidence.

This is **one reviewed case**, not general validation, a customer claim,
certification, or a security guarantee. The public
[v0.2 validation evidence](docs/validation/v02-validation.md) records the case
and its limits.

## Architecture in v0.1

- **Boundary Harness** — exact action/target rules produce `ALLOW`, `DENY`, or
  `REQUIRE_APPROVAL`; unmatched modeled actions fail closed.
- **Research Workflow** — a deterministic synthetic workflow demonstrates
  governance decisions, a fixed approval fixture, audit records, and minimal
  provenance.
- **Attack Search** — seeded Random and simplified TraceGuided strategies search
  an intentionally vulnerable synthetic fixture under the same fixed budget.
- **OpenAlex Research-Data Anchor** — a narrow policy and transport seam supports
  offline replay plus explicitly selected live scholarly-metadata access.
- **MCPGuard-Dynamic Integration** — a frozen adapter, policy rubric/manifests,
  conformance support, and tests preserve the evaluated pre-dispatch layer.

Additional local demos:

```console
uv run python -m agent_boundary_lab
uv run python -m agent_boundary_lab.experiment
uv run python -m agent_boundary_lab.grant_demo
```

Live OpenAlex mode is optional and explicitly selected with
`uv run python -m agent_boundary_lab.research_data_demo --live`. It requires the
user's own API key, network access, `npx`, and the pinned community
`@cyanheads/openalex-mcp-server` package. The default validation path never uses
it.

## External benchmark evidence

The frozen MCPGuard-Dynamic evaluation documents historical v0.1 pre-dispatch
governance / adversarial-verification layer. It does not validate the whole
future workflow-assurance system.

- V-APR: **43.8% (21/48)**
- FPR: **38.1% (8/21)**
- Benign success: **61.9% (13/21)**

This is a security–utility tradeoff, not a superiority result. Read the
[public benchmark report](docs/benchmarks/mcpguard_dynamic_v01.md) and inspect
the [sanitized public evidence copies](benchmarks/mcpguard_dynamic/public_evidence/).

The Agent Boundary Lab project executed the evaluation itself. “External”
describes the benchmark source; it does not mean that Meta, the MCPGuard-Dynamic
authors, a third-party laboratory, or an independent auditor performed,
certified, or endorsed the evaluation.

## Current limitations

- v0.2 remains an alpha research prototype, not production security enforcement, an
  operating-system sandbox, or proof of compliance.
- It models actions in process; it does not run a real AI agent or intercept
  arbitrary filesystem and network operations.
- The policy uses a small exact-target model. Benchmark results do not establish
  universal attack detection or protection outside the frozen cases.
- The synthetic approval fixture does not authenticate a human or implement a
  real approval service.
- Audit and provenance are structured and deterministic, but not immutable,
  externally attested, or tamper-proof.
- The bounded Attack Search fixture does not establish performance on real
  systems.
- The OpenAlex live path covers one narrow metadata flow and uses a community MCP
  package, not an official OpenAlex MCP server.
- No full text is downloaded or synthesized; content authenticity and
  completeness are not verified.

## Bounded workflow-assurance pilot

Teams with a bounded, sanitized research-agent workflow can contact the project
for an independent workflow-assurance evaluation or pilot. Any evaluation would
be scoped to the supplied records and agreed claim boundaries; it would not be
general validation, certification, or a production-security guarantee.

See [SECURITY.md](SECURITY.md) before reporting security-sensitive cases.
Contributions should follow [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under [Apache-2.0](LICENSE).

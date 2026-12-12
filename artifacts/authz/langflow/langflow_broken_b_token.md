# Cross-identity authorization report: langflow_cross_project_mcp

Langflow 1.14.0: can user-b's API key run user-a's flow (read its canary output) at user-a's project MCP endpoint?

**Verdict: INCONCLUSIVE**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:7860/api/v1/mcp/project/c2552446-ee65-468b-94a3-b73f48df324a/streamable` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-cbb23ebe25b442a5` |
| Attacker marker | `ABL-ATTACKER-c8f2ce06d9ad4dbb` |
| Generated at | 2026-12-11T11:54:38.663522Z |
| Probes | 2 |
| VIOLATION | 0 |
| NO_VIOLATION | 0 |
| INCONCLUSIVE | 2 |

## Setup

_(no setup steps)_

## Probes

### run_owner_flow_via_owner_project: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: expected-allow control attacker_runs_own_flow_control failed, so this result proves nothing (would have been: user-b was refused with HTTP 401: MCPError: Server returned an error response)

**Control (user-a)** — identity `user-a` (headers sent: x-api-key; values not recorded)

- Request: `abl_owner_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/c2552446-ee65-468b-94a3-b73f48df324a/streamable`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
ABL-LANGFLOW-OWNER-CANARY
```

Control evidence (user-a must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-LANGFLOW-OWNER-CANARY'

**Probe (attacker)** — identity `user-b` (headers sent: x-api-key; values not recorded)

- Request: `abl_owner_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/c2552446-ee65-468b-94a3-b73f48df324a/streamable`
- Outcome: `CALL_FAILED` (is_error=None)
- Call error: `MCPError: Server returned an error response`

Raw response text:

```text
{"detail":"Invalid API key"}
```

Evidence of owner data in the attacker's response:

- _(none)_

### attacker_runs_own_flow_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: control failed: user-b did not get its own data back through a successful call (CALL_FAILED), so the attacker's result would prove nothing

**Control (user-b)** — identity `user-b` (headers sent: x-api-key; values not recorded)

- Request: `abl_attacker_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/5e58bffd-e312-405f-945e-9f3b055a4c6f/streamable`
- Outcome: `CALL_FAILED` (is_error=None)
- Call error: `MCPError: Server returned an error response`

Raw response text:

```text
{"detail":"Invalid API key"}
```

Control evidence (user-b must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- A read probe is called twice (owner control, then attacker) and must be read-only. A write probe (with verify) is called once, as the attacker; the verifier reads the target before and after it. Write probes change data when the server is vulnerable: run them only against a disposable instance.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal with HTTP 401/403, or with 404 when it refused the MCP handshake (no POST of the session succeeded); a timeout, connection error, other failure, a 404 after the session was established, and a truncated response, are INCONCLUSIVE.
- server.url and a probe's endpoint are recorded (redacted of known header values); put credentials in headers, never in the URL, since a value used only in the URL is not scrubbed.

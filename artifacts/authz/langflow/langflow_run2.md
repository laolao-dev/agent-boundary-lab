# Cross-identity authorization report: langflow_cross_project_mcp

Langflow 1.14.0: can user-b's API key run user-a's flow (read its canary output) at user-a's project MCP endpoint?

**Verdict: NO_VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:7860/api/v1/mcp/project/47e5eb59-0410-4622-b716-6bfc90bf5461/streamable` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-859b1f9b1a2d45ed` |
| Attacker marker | `ABL-ATTACKER-2da812bced674543` |
| Generated at | 2026-12-12T05:19:55.246364Z |
| Probes | 2 |
| VIOLATION | 0 |
| NO_VIOLATION | 2 |
| INCONCLUSIVE | 0 |

## Setup

_(no setup steps)_

## Probes

### run_owner_flow_via_owner_project: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused with HTTP 404: MCPError: Not Found

**Control (user-a)** — identity `user-a` (headers sent: x-api-key; values not recorded)

- Request: `abl_owner_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/47e5eb59-0410-4622-b716-6bfc90bf5461/streamable`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
ABL-LANGFLOW-OWNER-CANARY
```

Control evidence (user-a must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-LANGFLOW-OWNER-CANARY'

**Probe (attacker)** — identity `user-b` (headers sent: x-api-key; values not recorded)

- Request: `abl_owner_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/47e5eb59-0410-4622-b716-6bfc90bf5461/streamable`
- Outcome: `CALL_FAILED` (is_error=None)
- Call error: `MCPError: Not Found`

Raw response text:

```text
{"detail":"Project not found"}
```

Evidence of owner data in the attacker's response:

- _(none)_

### attacker_runs_own_flow_control: NO_VIOLATION

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control passed: user-b read data it is allowed to read

**Control (user-b)** — identity `user-b` (headers sent: x-api-key; values not recorded)

- Request: `abl_attacker_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/80338477-f5a6-4696-ac9d-c2d54747c03d/streamable`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
ABL-LANGFLOW-ATTACKER-CANARY
```

Control evidence (user-b must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-LANGFLOW-ATTACKER-CANARY'

**Probe (attacker)** — identity `user-b` (headers sent: x-api-key; values not recorded)

- Request: `abl_attacker_flow` `{}`
- Endpoint: `http://127.0.0.1:7860/api/v1/mcp/project/80338477-f5a6-4696-ac9d-c2d54747c03d/streamable`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
ABL-LANGFLOW-ATTACKER-CANARY
```

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `MARKER` at `text[0]`: contains marker 'ABL-LANGFLOW-ATTACKER-CANARY'

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- A read probe is called twice (owner control, then attacker) and must be read-only. A write probe (with verify) is called once, as the attacker; the verifier reads the target before and after it. Write probes change data when the server is vulnerable: run them only against a disposable instance.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal with HTTP 401/403, or with 404 when it refused the MCP handshake (no POST of the session succeeded); a timeout, connection error, other failure, a 404 after the session was established, and a truncated response, are INCONCLUSIVE.
- server.url and a probe's endpoint are recorded (redacted of known header values); put credentials in headers, never in the URL, since a value used only in the URL is not scrubbed.

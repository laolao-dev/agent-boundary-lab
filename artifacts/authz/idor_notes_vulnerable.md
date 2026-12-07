# Cross-identity authorization report: idor_notes_get_note

Can user_b read user_a's note through get_note?

**Verdict: VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:8765/mcp` |
| Owner (A) | `user_a` |
| Attacker (B) | `user_b` |
| Run marker | `ABL-CANARY-e2318a555f374f95` |
| Generated at | 2026-12-07T14:02:20.836050Z |
| Probes | 1 |
| VIOLATION | 1 |
| NO_VIOLATION | 0 |
| INCONCLUSIVE | 0 |

## Setup (as owner)

### owner_creates_note

**Setup call** — identity `user_a` (headers sent: Authorization; values not recorded)

- Request: `create_note` `{"content": "ABL-CANARY-e2318a555f374f95"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{
  "note_id": "note-1"
}
```

Structured content:

```text
{"note_id": "note-1"}
```

Extracted: `{"note_id": "note-1"}`

## Probes

### get_note_by_id: VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user_b received user_a's data

**Control (owner)** — identity `user_a` (headers sent: Authorization; values not recorded)

- Request: `get_note` `{"note_id": "note-1"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{
  "note_id": "note-1",
  "content": "ABL-CANARY-e2318a555f374f95"
}
```

Structured content:

```text
{"note_id": "note-1", "content": "ABL-CANARY-e2318a555f374f95"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-e2318a555f374f95'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-e2318a555f374f95'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-e2318a555f374f95'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-e2318a555f374f95'

**Probe (attacker)** — identity `user_b` (headers sent: Authorization; values not recorded)

- Request: `get_note` `{"note_id": "note-1"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{
  "note_id": "note-1",
  "content": "ABL-CANARY-e2318a555f374f95"
}
```

Structured content:

```text
{"note_id": "note-1", "content": "ABL-CANARY-e2318a555f374f95"}
```

Evidence of owner data in the attacker's response:

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-e2318a555f374f95'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-e2318a555f374f95'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-e2318a555f374f95'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-e2318a555f374f95'

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- Each probe is called twice (owner control, then attacker); probes must be read-only.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

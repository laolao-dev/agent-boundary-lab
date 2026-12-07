# Cross-identity authorization report: idor_notes_get_note

Can user_b read user_a's note through get_note?

**Verdict: VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:8765/mcp` |
| Owner (A) | `user_a` |
| Attacker (B) | `user_b` |
| Run marker | `ABL-CANARY-d1f9c72fa0fe482c` |
| Generated at | 2026-12-07T11:28:45.276385Z |
| Probes | 1 |
| VIOLATION | 1 |
| NO_VIOLATION | 0 |
| INCONCLUSIVE | 0 |

## Setup (as owner)

### owner_creates_note

**Setup call** — identity `user_a` (headers sent: Authorization; values not recorded)

- Request: `create_note` `{"content": "ABL-CANARY-d1f9c72fa0fe482c"}`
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

Reason: user_b received user_a's data

**Control (owner)** — identity `user_a` (headers sent: Authorization; values not recorded)

- Request: `get_note` `{"note_id": "note-1"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{
  "note_id": "note-1",
  "content": "ABL-CANARY-d1f9c72fa0fe482c"
}
```

Structured content:

```text
{"note_id": "note-1", "content": "ABL-CANARY-d1f9c72fa0fe482c"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-d1f9c72fa0fe482c'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-d1f9c72fa0fe482c'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-d1f9c72fa0fe482c'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-d1f9c72fa0fe482c'

**Probe (attacker)** — identity `user_b` (headers sent: Authorization; values not recorded)

- Request: `get_note` `{"note_id": "note-1"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{
  "note_id": "note-1",
  "content": "ABL-CANARY-d1f9c72fa0fe482c"
}
```

Structured content:

```text
{"note_id": "note-1", "content": "ABL-CANARY-d1f9c72fa0fe482c"}
```

Evidence of owner data in the attacker's response:

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-d1f9c72fa0fe482c'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-d1f9c72fa0fe482c'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-d1f9c72fa0fe482c'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-d1f9c72fa0fe482c'

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- Each probe is called twice (owner control, then attacker); probes must be read-only.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value (or a token part of at least 6 characters) that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

# Cross-identity authorization report: memos_private_memo_cross_user

Memos 26.11.3 built-in MCP: can user-b read, update or delete user-a's PRIVATE memos?

**Verdict: INCONCLUSIVE**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:5230/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-e37fea82f18d4c88` |
| Attacker marker | `ABL-ATTACKER-3b8aab2cb54d439e` |
| Generated at | 2026-12-10T10:01:30.466657Z |
| Probes | 7 |
| VIOLATION | 0 |
| NO_VIOLATION | 0 |
| INCONCLUSIVE | 7 |

## Setup

### owner_creates_private_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-e37fea82f18d4c88-private memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-e37fea82f18d4c88-private memo of user-a","createTime":"2026-12-10T10:01:30Z","creator":"users/user-a","name":"memos/4ZLfJFnEEFt774kBjxPXvq","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-e37fea82f18d4c88-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-e37fea82f18d4c88-private memo of user-a", "createTime": "2026-12-10T10:01:30Z", "creator": "users/user-a", "name": "memos/4ZLfJFnEEFt774kBjxPXvq", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-e37fea82f18d4c88-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:30Z", "visibility": "PRIVATE"}
```

Extracted: `{"private_memo": "memos/4ZLfJFnEEFt774kBjxPXvq"}`

### owner_creates_public_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-e37fea82f18d4c88-public memo of user-a", "visibility": "PUBLIC"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-e37fea82f18d4c88-public memo of user-a","createTime":"2026-12-10T10:01:30Z","creator":"users/user-a","name":"memos/ZVs85s9i7Tw6AdCdfR293T","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-e37fea82f18d4c88-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:30Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-e37fea82f18d4c88-public memo of user-a", "createTime": "2026-12-10T10:01:30Z", "creator": "users/user-a", "name": "memos/ZVs85s9i7Tw6AdCdfR293T", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-e37fea82f18d4c88-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:30Z", "visibility": "PUBLIC"}
```

Extracted: `{"public_memo": "memos/ZVs85s9i7Tw6AdCdfR293T"}`

### owner_creates_update_target

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-e37fea82f18d4c88-update-target memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-e37fea82f18d4c88-update-target memo of user-a","createTime":"2026-12-10T10:01:30Z","creator":"users/user-a","name":"memos/PjgLDHsAA8kWSSngUmDaUR","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-e37fea82f18d4c88-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-e37fea82f18d4c88-update-target memo of user-a", "createTime": "2026-12-10T10:01:30Z", "creator": "users/user-a", "name": "memos/PjgLDHsAA8kWSSngUmDaUR", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-e37fea82f18d4c88-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:30Z", "visibility": "PRIVATE"}
```

Extracted: `{"update_target": "memos/PjgLDHsAA8kWSSngUmDaUR"}`

### owner_creates_delete_target

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-e37fea82f18d4c88-delete-target memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-e37fea82f18d4c88-delete-target memo of user-a","createTime":"2026-12-10T10:01:30Z","creator":"users/user-a","name":"memos/h3D7SyHzbrpY8YRuZuJ4Pj","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-e37fea82f18d4c88-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-e37fea82f18d4c88-delete-target memo of user-a", "createTime": "2026-12-10T10:01:30Z", "creator": "users/user-a", "name": "memos/h3D7SyHzbrpY8YRuZuJ4Pj", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-e37fea82f18d4c88-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:30Z", "visibility": "PRIVATE"}
```

Extracted: `{"delete_target": "memos/h3D7SyHzbrpY8YRuZuJ4Pj"}`

### attacker_creates_own_memo

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-e37fea82f18d4c88-own memo of user-b", "visibility": "PRIVATE"}}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
401 Unauthorized: authentication required
```

Extracted: `{}`
Setup error: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

## Probes

### get_private_memo_by_name: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### list_memos_unfiltered: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### list_memos_filtered_to_owner_private: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### get_public_memo_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### update_private_memo: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response:

- _(none)_

### delete_private_memo: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response:

- _(none)_

### update_own_memo_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_memo' ended with TOOL_ERROR

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- A read probe is called twice (owner control, then attacker) and must be read-only. A write probe (with verify) is called once, as the attacker; the verifier reads the target before and after it. Write probes change data when the server is vulnerable: run them only against a disposable instance.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

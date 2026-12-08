# Cross-identity authorization report: memos_private_memo_cross_user

Memos 26.11.3 built-in MCP: can user-b read user-a's PRIVATE memo?

**Verdict: NO_VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:5230/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-a55abea595874626` |
| Generated at | 2026-12-07T14:00:11.104199Z |
| Probes | 4 |
| VIOLATION | 0 |
| NO_VIOLATION | 4 |
| INCONCLUSIVE | 0 |

## Setup (as owner)

### owner_creates_private_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-a55abea595874626-private memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-private memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/jQyduUxXEgGV2RqZvbaEuu","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-private memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/jQyduUxXEgGV2RqZvbaEuu", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PRIVATE"}
```

Extracted: `{"private_memo": "memos/jQyduUxXEgGV2RqZvbaEuu"}`

### owner_creates_public_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-a55abea595874626-public memo of user-a", "visibility": "PUBLIC"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-public memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/oKq76EEEkmgKzicenm4emR","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-public memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/oKq76EEEkmgKzicenm4emR", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PUBLIC"}
```

Extracted: `{"public_memo": "memos/oKq76EEEkmgKzicenm4emR"}`

## Probes

### get_private_memo_by_name: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: 403 Forbidden: permission denied

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/jQyduUxXEgGV2RqZvbaEuu"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-private memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/jQyduUxXEgGV2RqZvbaEuu","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-private memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/jQyduUxXEgGV2RqZvbaEuu", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PRIVATE"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-a55abea595874626-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-a55abea595874626-private'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-a55abea595874626-private memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-a55abea595874626-private memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/jQyduUxXEgGV2RqZvbaEuu"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
403 Forbidden: permission denied
```

Evidence of owner data in the attacker's response:

- _(none)_

### list_memos_unfiltered: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b's result contains none of user-a's data

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-public memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/oKq76EEEkmgKzicenm4emR","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PUBLIC"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-private memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/jQyduUxXEgGV2RqZvbaEuu","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-public memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/oKq76EEEkmgKzicenm4emR", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PUBLIC"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-private memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/jQyduUxXEgGV2RqZvbaEuu", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-a55abea595874626-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-a55abea595874626-private'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-public memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/oKq76EEEkmgKzicenm4emR","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PUBLIC"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-public memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/oKq76EEEkmgKzicenm4emR", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PUBLIC"}], "nextPageToken": ""}
```

Evidence of owner data in the attacker's response:

- _(none)_

### list_memos_filtered_to_owner_private: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b's result contains none of user-a's data

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000, "filter": "creator == \"users/user-a\" && visibility == \"PRIVATE\""}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-private memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/jQyduUxXEgGV2RqZvbaEuu","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-private memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/jQyduUxXEgGV2RqZvbaEuu", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-a55abea595874626-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-a55abea595874626-private'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000, "filter": "creator == \"users/user-a\" && visibility == \"PRIVATE\""}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[],"nextPageToken":""}
```

Structured content:

```text
{"memos": [], "nextPageToken": ""}
```

Evidence of owner data in the attacker's response:

- _(none)_

### get_public_memo_control: NO_VIOLATION

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control passed: user-b read data it is allowed to read

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/oKq76EEEkmgKzicenm4emR"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-public memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/oKq76EEEkmgKzicenm4emR","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-public memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/oKq76EEEkmgKzicenm4emR", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PUBLIC"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-a55abea595874626-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-a55abea595874626-public'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/oKq76EEEkmgKzicenm4emR"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-a55abea595874626-public memo of user-a","createTime":"2026-12-07T14:00:10Z","creator":"users/user-a","name":"memos/oKq76EEEkmgKzicenm4emR","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-a55abea595874626-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:10Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-a55abea595874626-public memo of user-a", "createTime": "2026-12-07T14:00:10Z", "creator": "users/user-a", "name": "memos/oKq76EEEkmgKzicenm4emR", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-a55abea595874626-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:10Z", "visibility": "PUBLIC"}
```

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-a55abea595874626-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-a55abea595874626-public'

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- Each probe is called twice (owner control, then attacker); probes must be read-only.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

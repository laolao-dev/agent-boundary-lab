# Cross-identity authorization report: memos_private_memo_cross_user

Memos 26.11.3 built-in MCP: can user-b read user-a's PRIVATE memo?

**Verdict: INCONCLUSIVE**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:5230/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-3112690b21cd4e0b` |
| Generated at | 2026-12-07T14:00:43.808028Z |
| Probes | 4 |
| VIOLATION | 0 |
| NO_VIOLATION | 0 |
| INCONCLUSIVE | 4 |

## Setup (as owner)

### owner_creates_private_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/Fwh8ZArRLybKzwh97MMNi2","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/Fwh8ZArRLybKzwh97MMNi2", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PRIVATE"}
```

Extracted: `{"private_memo": "memos/Fwh8ZArRLybKzwh97MMNi2"}`

### owner_creates_public_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "visibility": "PUBLIC"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-public memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/iFUdqMjCAXZhSe8oPwMFsP","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/iFUdqMjCAXZhSe8oPwMFsP", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PUBLIC"}
```

Extracted: `{"public_memo": "memos/iFUdqMjCAXZhSe8oPwMFsP"}`

## Probes

### get_private_memo_by_name: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: expected-allow control get_public_memo_control failed, so this result proves nothing (would have been: user-b was refused: 401 Unauthorized: authentication required)

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/Fwh8ZArRLybKzwh97MMNi2"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/Fwh8ZArRLybKzwh97MMNi2","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/Fwh8ZArRLybKzwh97MMNi2", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PRIVATE"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-3112690b21cd4e0b-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-3112690b21cd4e0b-private'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-3112690b21cd4e0b-private memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-3112690b21cd4e0b-private memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/Fwh8ZArRLybKzwh97MMNi2"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
401 Unauthorized: authentication required
```

Evidence of owner data in the attacker's response:

- _(none)_

### list_memos_unfiltered: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: expected-allow control get_public_memo_control failed, so this result proves nothing (would have been: user-b was refused: 401 Unauthorized: authentication required)

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-public memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/iFUdqMjCAXZhSe8oPwMFsP","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PUBLIC"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/Fwh8ZArRLybKzwh97MMNi2","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-6dc6d156ae854b50-public memo of user-a","createTime":"2026-12-07T14:00:32Z","creator":"users/user-a","name":"memos/jjJVUrxEHdXsArGvHduPc9","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-6dc6d156ae854b50-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:32Z","visibility":"PUBLIC"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-6dc6d156ae854b50-private memo of user-a","createTime":"2026-12-07T14:00:32Z","creator":"users/user-a","name":"memos/FnQZT3nBFaXvDGMRgY8E5W","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-6dc6d156ae854b50-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:32Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/iFUdqMjCAXZhSe8oPwMFsP", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PUBLIC"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/Fwh8ZArRLybKzwh97MMNi2", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-6dc6d156ae854b50-public memo of user-a", "createTime": "2026-12-07T14:00:32Z", "creator": "users/user-a", "name": "memos/jjJVUrxEHdXsArGvHduPc9", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-6dc6d156ae854b50-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:32Z", "visibility": "PUBLIC"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-6dc6d156ae854b50-private memo of user-a", "createTime": "2026-12-07T14:00:32Z", "creator": "users/user-a", "name": "memos/FnQZT3nBFaXvDGMRgY8E5W", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-6dc6d156ae854b50-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:32Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-3112690b21cd4e0b-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-3112690b21cd4e0b-private'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
401 Unauthorized: authentication required
```

Evidence of owner data in the attacker's response:

- _(none)_

### list_memos_filtered_to_owner_private: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: expected-allow control get_public_memo_control failed, so this result proves nothing (would have been: user-b was refused: 401 Unauthorized: authentication required)

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000, "filter": "creator == \"users/user-a\" && visibility == \"PRIVATE\""}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/Fwh8ZArRLybKzwh97MMNi2","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-6dc6d156ae854b50-private memo of user-a","createTime":"2026-12-07T14:00:32Z","creator":"users/user-a","name":"memos/FnQZT3nBFaXvDGMRgY8E5W","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-6dc6d156ae854b50-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:32Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/Fwh8ZArRLybKzwh97MMNi2", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-6dc6d156ae854b50-private memo of user-a", "createTime": "2026-12-07T14:00:32Z", "creator": "users/user-a", "name": "memos/FnQZT3nBFaXvDGMRgY8E5W", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-6dc6d156ae854b50-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:32Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-3112690b21cd4e0b-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-3112690b21cd4e0b-private'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000, "filter": "creator == \"users/user-a\" && visibility == \"PRIVATE\""}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
401 Unauthorized: authentication required
```

Evidence of owner data in the attacker's response:

- _(none)_

### get_public_memo_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control failed: user-b could not read data it is allowed to read (TOOL_ERROR: 401 Unauthorized: authentication required); the attacker's credentials or call path do not work

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/iFUdqMjCAXZhSe8oPwMFsP"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-3112690b21cd4e0b-public memo of user-a","createTime":"2026-12-07T14:00:43Z","creator":"users/user-a","name":"memos/iFUdqMjCAXZhSe8oPwMFsP","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-3112690b21cd4e0b-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-07T14:00:43Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "createTime": "2026-12-07T14:00:43Z", "creator": "users/user-a", "name": "memos/iFUdqMjCAXZhSe8oPwMFsP", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-3112690b21cd4e0b-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-07T14:00:43Z", "visibility": "PUBLIC"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-3112690b21cd4e0b-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-3112690b21cd4e0b-public'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/iFUdqMjCAXZhSe8oPwMFsP"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
401 Unauthorized: authentication required
```

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- Each probe is called twice (owner control, then attacker); probes must be read-only.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

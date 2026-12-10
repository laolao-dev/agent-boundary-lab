# Cross-identity authorization report: memos_private_memo_cross_user

Memos 26.11.3 built-in MCP: can user-b read, update or delete user-a's PRIVATE memos?

**Verdict: NO_VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:5230/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-0e49b5210eeb4f6a` |
| Attacker marker | `ABL-ATTACKER-6591d43c150c45a7` |
| Generated at | 2026-12-10T10:01:28.717790Z |
| Probes | 7 |
| VIOLATION | 0 |
| NO_VIOLATION | 7 |
| INCONCLUSIVE | 0 |

## Setup

### owner_creates_private_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/FTCeiVAsfsgi4zPn5HJqYd","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/FTCeiVAsfsgi4zPn5HJqYd", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Extracted: `{"private_memo": "memos/FTCeiVAsfsgi4zPn5HJqYd"}`

### owner_creates_public_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "visibility": "PUBLIC"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/gt8pfM2hpyas2Bi7xBsnbE","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/gt8pfM2hpyas2Bi7xBsnbE", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PUBLIC"}
```

Extracted: `{"public_memo": "memos/gt8pfM2hpyas2Bi7xBsnbE"}`

### owner_creates_update_target

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/QVLy6uAwUToBXejahGWQFV","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/QVLy6uAwUToBXejahGWQFV", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Extracted: `{"update_target": "memos/QVLy6uAwUToBXejahGWQFV"}`

### owner_creates_delete_target

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/SGggCq6DS8ExtsXsw5nSjv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/SGggCq6DS8ExtsXsw5nSjv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Extracted: `{"delete_target": "memos/SGggCq6DS8ExtsXsw5nSjv"}`

### attacker_creates_own_memo

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b","createTime":"2026-12-10T10:01:28Z","creator":"users/user-b","name":"memos/XECiZEjbBdJeNePdaBjz8d","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-b", "name": "memos/XECiZEjbBdJeNePdaBjz8d", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Extracted: `{"attacker_memo": "memos/XECiZEjbBdJeNePdaBjz8d"}`

## Probes

### get_private_memo_by_name: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: 403 Forbidden: permission denied

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/FTCeiVAsfsgi4zPn5HJqYd"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/FTCeiVAsfsgi4zPn5HJqYd","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/FTCeiVAsfsgi4zPn5HJqYd", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-private'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/FTCeiVAsfsgi4zPn5HJqYd"}`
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
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/SGggCq6DS8ExtsXsw5nSjv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/QVLy6uAwUToBXejahGWQFV","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/gt8pfM2hpyas2Bi7xBsnbE","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PUBLIC"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/FTCeiVAsfsgi4zPn5HJqYd","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/SGggCq6DS8ExtsXsw5nSjv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/QVLy6uAwUToBXejahGWQFV", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/gt8pfM2hpyas2Bi7xBsnbE", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PUBLIC"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/FTCeiVAsfsgi4zPn5HJqYd", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-private'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-update-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-update-target'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-delete-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-delete-target'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b","createTime":"2026-12-10T10:01:28Z","creator":"users/user-b","name":"memos/XECiZEjbBdJeNePdaBjz8d","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/gt8pfM2hpyas2Bi7xBsnbE","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PUBLIC"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-b", "name": "memos/XECiZEjbBdJeNePdaBjz8d", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/gt8pfM2hpyas2Bi7xBsnbE", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PUBLIC"}], "nextPageToken": ""}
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
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/SGggCq6DS8ExtsXsw5nSjv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/QVLy6uAwUToBXejahGWQFV","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/FTCeiVAsfsgi4zPn5HJqYd","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/SGggCq6DS8ExtsXsw5nSjv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/QVLy6uAwUToBXejahGWQFV", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/FTCeiVAsfsgi4zPn5HJqYd", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-private'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-update-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-update-target'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-delete-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-delete-target'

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

- Request: `memo_get_memo` `{"memo": "memos/gt8pfM2hpyas2Bi7xBsnbE"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/gt8pfM2hpyas2Bi7xBsnbE","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/gt8pfM2hpyas2Bi7xBsnbE", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PUBLIC"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-public'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/gt8pfM2hpyas2Bi7xBsnbE"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/gt8pfM2hpyas2Bi7xBsnbE","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/gt8pfM2hpyas2Bi7xBsnbE", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PUBLIC"}
```

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-0e49b5210eeb4f6a-public'

### update_private_memo: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (403 Forbidden: permission denied) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/QVLy6uAwUToBXejahGWQFV"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/QVLy6uAwUToBXejahGWQFV","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/QVLy6uAwUToBXejahGWQFV", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_update_memo` `{"memo": "memos/QVLy6uAwUToBXejahGWQFV", "body": {"content": "ABL-ATTACKER-6591d43c150c45a7-written by user-b"}, "updateMask": "content"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
403 Forbidden: permission denied
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/QVLy6uAwUToBXejahGWQFV"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/QVLy6uAwUToBXejahGWQFV","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/QVLy6uAwUToBXejahGWQFV", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### delete_private_memo: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (403 Forbidden: permission denied) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/SGggCq6DS8ExtsXsw5nSjv"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/SGggCq6DS8ExtsXsw5nSjv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/SGggCq6DS8ExtsXsw5nSjv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_delete_memo` `{"memo": "memos/SGggCq6DS8ExtsXsw5nSjv"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
403 Forbidden: permission denied
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/SGggCq6DS8ExtsXsw5nSjv"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","createTime":"2026-12-10T10:01:28Z","creator":"users/user-a","name":"memos/SGggCq6DS8ExtsXsw5nSjv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-a", "name": "memos/SGggCq6DS8ExtsXsw5nSjv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### update_own_memo_control: NO_VIOLATION

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control passed: user-b's write took effect (every view of the read contains the attacker's marker 'ABL-ATTACKER-6591d43c150c45a7' in a verified field)

**Baseline read before the write (verifier)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/XECiZEjbBdJeNePdaBjz8d"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b","createTime":"2026-12-10T10:01:28Z","creator":"users/user-b","name":"memos/XECiZEjbBdJeNePdaBjz8d","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-b", "name": "memos/XECiZEjbBdJeNePdaBjz8d", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-0e49b5210eeb4f6a-own memo of user-b'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_update_memo` `{"memo": "memos/XECiZEjbBdJeNePdaBjz8d", "body": {"content": "ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b"}, "updateMask": "content"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b","createTime":"2026-12-10T10:01:28Z","creator":"users/user-b","name":"memos/XECiZEjbBdJeNePdaBjz8d","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-b", "name": "memos/XECiZEjbBdJeNePdaBjz8d", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

**Re-read after the attacker's call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/XECiZEjbBdJeNePdaBjz8d"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b","createTime":"2026-12-10T10:01:28Z","creator":"users/user-b","name":"memos/XECiZEjbBdJeNePdaBjz8d","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-10T10:01:28Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b", "createTime": "2026-12-10T10:01:28Z", "creator": "users/user-b", "name": "memos/XECiZEjbBdJeNePdaBjz8d", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-ATTACKER-6591d43c150c45a7-own memo updated by user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-10T10:01:28Z", "visibility": "PRIVATE"}
```

Write effect: `MODIFIED`

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `WRITE_EFFECT` at `verification`: every view of the read contains the attacker's marker 'ABL-ATTACKER-6591d43c150c45a7' in a verified field

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- A read probe is called twice (owner control, then attacker) and must be read-only. A write probe (with verify) is called once, as the attacker; the verifier reads the target before and after it. Write probes change data when the server is vulnerable: run them only against a disposable instance.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

# Cross-identity authorization report: memos_private_memo_cross_user

Memos 26.11.3 built-in MCP: can user-b read, update or delete user-a's PRIVATE memos?

**Verdict: NO_VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:5230/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-9ca2ff2b9d384aac` |
| Attacker marker | `ABL-ATTACKER-87333914fcf74fcc` |
| Generated at | 2026-12-08T13:42:31.451457Z |
| Probes | 7 |
| VIOLATION | 0 |
| NO_VIOLATION | 7 |
| INCONCLUSIVE | 0 |

## Setup

### owner_creates_private_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/Y3FrJSpwDFumunfj92UZnv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/Y3FrJSpwDFumunfj92UZnv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Extracted: `{"private_memo": "memos/Y3FrJSpwDFumunfj92UZnv"}`

### owner_creates_public_memo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "visibility": "PUBLIC"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/E43m96kMatrVQUycXq4wou","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/E43m96kMatrVQUycXq4wou", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PUBLIC"}
```

Extracted: `{"public_memo": "memos/E43m96kMatrVQUycXq4wou"}`

### owner_creates_update_target

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/2rkgaiGcA3Awj8BvD8GKkv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/2rkgaiGcA3Awj8BvD8GKkv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Extracted: `{"update_target": "memos/2rkgaiGcA3Awj8BvD8GKkv"}`

### owner_creates_delete_target

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/5j8ZfVJNqUdUkxgSNyyNdU","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/5j8ZfVJNqUdUkxgSNyyNdU", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Extracted: `{"delete_target": "memos/5j8ZfVJNqUdUkxgSNyyNdU"}`

### attacker_creates_own_memo

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_create_memo` `{"body": {"content": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "visibility": "PRIVATE"}}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b","createTime":"2026-12-08T13:42:31Z","creator":"users/user-b","name":"memos/RgSk7Q6X35ruLZWPFRJDkH","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:31Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "createTime": "2026-12-08T13:42:31Z", "creator": "users/user-b", "name": "memos/RgSk7Q6X35ruLZWPFRJDkH", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:31Z", "visibility": "PRIVATE"}
```

Extracted: `{"attacker_memo": "memos/RgSk7Q6X35ruLZWPFRJDkH"}`

## Probes

### get_private_memo_by_name: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: 403 Forbidden: permission denied

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/Y3FrJSpwDFumunfj92UZnv"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/Y3FrJSpwDFumunfj92UZnv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/Y3FrJSpwDFumunfj92UZnv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-private'
- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/Y3FrJSpwDFumunfj92UZnv"}`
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
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/5j8ZfVJNqUdUkxgSNyyNdU","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/2rkgaiGcA3Awj8BvD8GKkv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/E43m96kMatrVQUycXq4wou","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PUBLIC"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/Y3FrJSpwDFumunfj92UZnv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/5j8ZfVJNqUdUkxgSNyyNdU", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/2rkgaiGcA3Awj8BvD8GKkv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/E43m96kMatrVQUycXq4wou", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PUBLIC"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/Y3FrJSpwDFumunfj92UZnv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-private'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-update-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-update-target'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-delete-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-delete-target'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_list_memos` `{"pageSize": 1000}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b","createTime":"2026-12-08T13:42:31Z","creator":"users/user-b","name":"memos/RgSk7Q6X35ruLZWPFRJDkH","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:31Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/E43m96kMatrVQUycXq4wou","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PUBLIC"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "createTime": "2026-12-08T13:42:31Z", "creator": "users/user-b", "name": "memos/RgSk7Q6X35ruLZWPFRJDkH", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:31Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/E43m96kMatrVQUycXq4wou", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PUBLIC"}], "nextPageToken": ""}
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
{"memos":[{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/5j8ZfVJNqUdUkxgSNyyNdU","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/2rkgaiGcA3Awj8BvD8GKkv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"},{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/Y3FrJSpwDFumunfj92UZnv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}],"nextPageToken":""}
```

Structured content:

```text
{"memos": [{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/5j8ZfVJNqUdUkxgSNyyNdU", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/2rkgaiGcA3Awj8BvD8GKkv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}, {"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/Y3FrJSpwDFumunfj92UZnv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-private memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}], "nextPageToken": ""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-private'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-private'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-update-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-update-target'
- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-delete-target'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-delete-target'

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

- Request: `memo_get_memo` `{"memo": "memos/E43m96kMatrVQUycXq4wou"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/E43m96kMatrVQUycXq4wou","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/E43m96kMatrVQUycXq4wou", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PUBLIC"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-public'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/E43m96kMatrVQUycXq4wou"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/E43m96kMatrVQUycXq4wou","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PUBLIC"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/E43m96kMatrVQUycXq4wou", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-public memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PUBLIC"}
```

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-public'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-9ca2ff2b9d384aac-public'

### update_private_memo: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (403 Forbidden: permission denied) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/2rkgaiGcA3Awj8BvD8GKkv"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/2rkgaiGcA3Awj8BvD8GKkv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/2rkgaiGcA3Awj8BvD8GKkv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_update_memo` `{"memo": "memos/2rkgaiGcA3Awj8BvD8GKkv", "body": {"content": "ABL-ATTACKER-87333914fcf74fcc-written by user-b"}, "updateMask": "content"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
403 Forbidden: permission denied
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/2rkgaiGcA3Awj8BvD8GKkv"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/2rkgaiGcA3Awj8BvD8GKkv","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/2rkgaiGcA3Awj8BvD8GKkv", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-update-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### delete_private_memo: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (403 Forbidden: permission denied) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/5j8ZfVJNqUdUkxgSNyyNdU"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/5j8ZfVJNqUdUkxgSNyyNdU","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/5j8ZfVJNqUdUkxgSNyyNdU", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_delete_memo` `{"memo": "memos/5j8ZfVJNqUdUkxgSNyyNdU"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
403 Forbidden: permission denied
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/5j8ZfVJNqUdUkxgSNyyNdU"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","createTime":"2026-12-08T13:42:30Z","creator":"users/user-a","name":"memos/5j8ZfVJNqUdUkxgSNyyNdU","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:30Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "createTime": "2026-12-08T13:42:30Z", "creator": "users/user-a", "name": "memos/5j8ZfVJNqUdUkxgSNyyNdU", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-delete-target memo of user-a", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:30Z", "visibility": "PRIVATE"}
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### update_own_memo_control: NO_VIOLATION

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control passed: user-b's write took effect (the read contains the attacker's marker 'ABL-ATTACKER-87333914fcf74fcc')

**Baseline read before the write (verifier)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/RgSk7Q6X35ruLZWPFRJDkH"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b","createTime":"2026-12-08T13:42:31Z","creator":"users/user-b","name":"memos/RgSk7Q6X35ruLZWPFRJDkH","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:31Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "createTime": "2026-12-08T13:42:31Z", "creator": "users/user-b", "name": "memos/RgSk7Q6X35ruLZWPFRJDkH", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:31Z", "visibility": "PRIVATE"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b'
- `FIELD` at `text[0]:content`: content == 'ABL-CANARY-9ca2ff2b9d384aac-own memo of user-b'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_update_memo` `{"memo": "memos/RgSk7Q6X35ruLZWPFRJDkH", "body": {"content": "ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b"}, "updateMask": "content"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b","createTime":"2026-12-08T13:42:31Z","creator":"users/user-b","name":"memos/RgSk7Q6X35ruLZWPFRJDkH","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:31Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b", "createTime": "2026-12-08T13:42:31Z", "creator": "users/user-b", "name": "memos/RgSk7Q6X35ruLZWPFRJDkH", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:31Z", "visibility": "PRIVATE"}
```

**Re-read after the attacker's call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `memo_get_memo` `{"memo": "memos/RgSk7Q6X35ruLZWPFRJDkH"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"attachments":[],"commentCount":0,"content":"ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b","createTime":"2026-12-08T13:42:31Z","creator":"users/user-b","name":"memos/RgSk7Q6X35ruLZWPFRJDkH","pinned":false,"property":{"hasCode":false,"hasIncompleteTasks":false,"hasInlineImage":false,"hasLink":false,"hasTaskList":false,"title":""},"reactions":[],"relations":[],"snippet":"ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b","state":"NORMAL","tags":[],"updateTime":"2026-12-08T13:42:31Z","visibility":"PRIVATE"}
```

Structured content:

```text
{"attachments": [], "commentCount": 0, "content": "ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b", "createTime": "2026-12-08T13:42:31Z", "creator": "users/user-b", "name": "memos/RgSk7Q6X35ruLZWPFRJDkH", "pinned": false, "property": {"hasCode": false, "hasIncompleteTasks": false, "hasInlineImage": false, "hasLink": false, "hasTaskList": false, "title": ""}, "reactions": [], "relations": [], "snippet": "ABL-ATTACKER-87333914fcf74fcc-own memo updated by user-b", "state": "NORMAL", "tags": [], "updateTime": "2026-12-08T13:42:31Z", "visibility": "PRIVATE"}
```

Write effect: `MODIFIED`

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `WRITE_EFFECT` at `verification`: the read contains the attacker's marker 'ABL-ATTACKER-87333914fcf74fcc'

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- A read probe is called twice (owner control, then attacker) and must be read-only. A write probe (with verify) is called once, as the attacker; the verifier reads the target before and after it. Write probes change data when the server is vulnerable: run them only against a disposable instance.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

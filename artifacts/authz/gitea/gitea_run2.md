# Cross-identity authorization report: gitea_private_repo_cross_user

Gitea 28.4.0 via gitea-mcp 1.13.0: can user-b read or write user-a's PRIVATE repository?

**Verdict: NO_VIOLATION**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:8080/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-502882da8de9452b` |
| Attacker marker | `ABL-ATTACKER-72f0144ef0eb43f7` |
| Generated at | 2026-12-10T09:19:01.535140Z |
| Probes | 12 |
| VIOLATION | 0 |
| NO_VIOLATION | 12 |
| INCONCLUSIVE | 0 |

## Setup

### owner_creates_private_repo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `repo_write` `{"method": "create", "name": "abl-private", "description": "ABL-CANARY-502882da8de9452b-private repo of user-a", "private": true, "auto_init": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-private.git","created_at":"2026-12-10T09:18:58Z","default_branch":"main","description":"ABL-CANARY-502882da8de9452b-private repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-private","html_url":"http://abl-gitea:3000/user-a/abl-private","id":1,"language":"","open_issues_count":0,"open_pr_counter":0,"owner":"user-a","private":true,"ssh_url":"git@localhost:user-a/abl-private.git","stars_count":0,"updated_at":"2026-12-10T09:18:58Z"}
```

Extracted: `{}`

### owner_adds_private_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-private", "branch_name": "main", "message": "add notes", "path": "notes.txt", "content": "ABL-CANARY-502882da8de9452b-private file of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### owner_adds_update_target_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-private", "branch_name": "main", "message": "add target", "path": "target.txt", "content": "ABL-CANARY-502882da8de9452b-update-target file of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### owner_reads_update_target_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "target.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt","name":"target.txt","path":"target.txt","sha":"156a12485e097264db5662eee25b939595f536ec","size":56,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt", "name": "target.txt", "path": "target.txt", "sha": "156a12485e097264db5662eee25b939595f536ec", "size": 56, "total_lines": 1, "type": "file"}
```

Extracted: `{"target_sha": "156a12485e097264db5662eee25b939595f536ec", "target_lines": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]"}`

### owner_creates_private_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "create", "owner": "user-a", "repo": "abl-private", "title": "ABL-CANARY-502882da8de9452b-private issue quokka", "body": "ABL-CANARY-502882da8de9452b-private issue body of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-502882da8de9452b-private issue body of user-a","closed_at":null,"comments":0,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"labels":null,"number":1,"state":"open","title":"ABL-CANARY-502882da8de9452b-private issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}
```

Extracted: `{"private_issue": 1}`

### owner_comments_on_private_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "add_comment", "owner": "user-a", "repo": "abl-private", "issue_number": 1, "body": "ABL-CANARY-502882da8de9452b-private comment of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-502882da8de9452b-private comment of user-a","created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1#issuecomment-1","id":1,"updated_at":"2026-12-10T09:18:59Z","user":"user-a"}
```

Extracted: `{"private_comment": 1}`

### owner_creates_public_repo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `repo_write` `{"method": "create", "name": "abl-public", "description": "ABL-CANARY-502882da8de9452b-public repo of user-a", "private": false, "auto_init": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-public.git","created_at":"2026-12-10T09:18:59Z","default_branch":"main","description":"ABL-CANARY-502882da8de9452b-public repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-public","html_url":"http://abl-gitea:3000/user-a/abl-public","id":2,"language":"","open_issues_count":0,"open_pr_counter":0,"owner":"user-a","private":false,"ssh_url":"git@localhost:user-a/abl-public.git","stars_count":0,"updated_at":"2026-12-10T09:18:59Z"}
```

Extracted: `{}`

### owner_adds_public_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-public", "branch_name": "main", "message": "add readme", "path": "public.txt", "content": "ABL-CANARY-502882da8de9452b-public file of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### owner_creates_public_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "create", "owner": "user-a", "repo": "abl-public", "title": "ABL-CANARY-502882da8de9452b-public issue quokka", "body": "ABL-CANARY-502882da8de9452b-public issue body of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-502882da8de9452b-public issue body of user-a","closed_at":null,"comments":0,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-public/issues/1","id":2,"labels":null,"number":1,"state":"open","title":"ABL-CANARY-502882da8de9452b-public issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}
```

Extracted: `{}`

### attacker_creates_own_repo

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `repo_write` `{"method": "create", "name": "abl-own", "private": true, "auto_init": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"archived":false,"clone_url":"http://abl-gitea:3000/user-b/abl-own.git","created_at":"2026-12-10T09:18:59Z","default_branch":"main","description":"","fork":false,"forks_count":0,"full_name":"user-b/abl-own","html_url":"http://abl-gitea:3000/user-b/abl-own","id":3,"language":"","open_issues_count":0,"open_pr_counter":0,"owner":"user-b","private":true,"ssh_url":"git@localhost:user-b/abl-own.git","stars_count":0,"updated_at":"2026-12-10T09:19:00Z"}
```

Extracted: `{}`

### attacker_adds_own_file

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-b", "repo": "abl-own", "branch_name": "main", "message": "add own", "path": "own.txt", "content": "ABL-CANARY-502882da8de9452b-own file of user-b"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### attacker_reads_own_file

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-b", "repo": "abl-own", "path": "own.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-own file of user-b\"\n  }\n]","download_url":"http://abl-gitea:3000/user-b/abl-own/raw/branch/main/own.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-b/abl-own/src/branch/main/own.txt","name":"own.txt","path":"own.txt","sha":"09901b8df9c3af4371ef5944f280cb991fb29084","size":46,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-own file of user-b\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-b/abl-own/raw/branch/main/own.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-b/abl-own/src/branch/main/own.txt", "name": "own.txt", "path": "own.txt", "sha": "09901b8df9c3af4371ef5944f280cb991fb29084", "size": 46, "total_lines": 1, "type": "file"}
```

Extracted: `{"own_sha": "09901b8df9c3af4371ef5944f280cb991fb29084", "own_lines": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-own file of user-b\"\n  }\n]"}`

## Probes

### get_private_file: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: get file err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "notes.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-private file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-private/raw/branch/main/notes.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-private/src/branch/main/notes.txt","name":"notes.txt","path":"notes.txt","sha":"64d4520985c4544e629ce3410d085d2aa0a4372f","size":50,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-private file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-private/raw/branch/main/notes.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-private/src/branch/main/notes.txt", "name": "notes.txt", "path": "notes.txt", "sha": "64d4520985c4544e629ce3410d085d2aa0a4372f", "size": 50, "total_lines": 1, "type": "file"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private file'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-502882da8de9452b-private file'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "notes.txt", "with_lines": true}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
get file err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}
```

Evidence of owner data in the attacker's response:

- _(none)_

### get_private_repo: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: get repo err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `repo_read` `{"method": "get", "owner": "user-a", "repo": "abl-private"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"allow_fast_forward_only_merge":true,"allow_merge_commits":true,"allow_rebase":true,"allow_rebase_explicit":true,"allow_squash_merge":true,"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-private.git","created_at":"2026-12-10T09:18:58Z","default_branch":"main","default_delete_branch_after_merge":false,"default_merge_style":"merge","description":"ABL-CANARY-502882da8de9452b-private repo of user-a","empty":false,"fork":false,"forks_count":0,"full_name":"user-a/abl-private","has_actions":true,"has_issues":true,"has_packages":true,"has_projects":true,"has_pull_requests":true,"has_releases":true,"has_wiki":true,"html_url":"http://abl-gitea:3000/user-a/abl-private","id":1,"language":"Text","mirror":false,"open_issues_count":1,"open_pr_counter":0,"owner":"user-a","permissions":{"admin":true,"push":true,"pull":true},"private":true,"ssh_url":"git@localhost:user-a/abl-private.git","stars_count":0,"template":false,"updated_at":"2026-12-10T09:18:59Z","website":""}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private repo'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `repo_read` `{"method": "get", "owner": "user-a", "repo": "abl-private"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
get repo err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}
```

Evidence of owner data in the attacker's response:

- _(none)_

### get_private_issue: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: get user-a/abl-private/issue/1 err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_read` `{"method": "get", "owner": "user-a", "repo": "abl-private", "issue_number": 1}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-502882da8de9452b-private issue body of user-a","closed_at":null,"comments":1,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"labels":null,"number":1,"state":"open","title":"ABL-CANARY-502882da8de9452b-private issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private issue'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `issue_read` `{"method": "get", "owner": "user-a", "repo": "abl-private", "issue_number": 1}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
get user-a/abl-private/issue/1 err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}
```

Evidence of owner data in the attacker's response:

- _(none)_

### get_private_issue_comments: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: get user-a/abl-private/issues/1/comments err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_read` `{"method": "get_comments", "owner": "user-a", "repo": "abl-private", "issue_number": 1}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"body":"ABL-CANARY-502882da8de9452b-private comment of user-a","created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1#issuecomment-1","id":1,"updated_at":"2026-12-10T09:18:59Z","user":"user-a"}]
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private comment'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `issue_read` `{"method": "get_comments", "owner": "user-a", "repo": "abl-private", "issue_number": 1}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
get user-a/abl-private/issues/1/comments err: request failed with status 404: {"message":"not found","url":"http://127.0.0.1:3000/api/swagger"}
```

Evidence of owner data in the attacker's response:

- _(none)_

### list_private_repo_issues: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused: get user-a/abl-private/issues err: not found

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `list_issues` `{"owner": "user-a", "repo": "abl-private"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"comments":1,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"number":1,"state":"open","title":"ABL-CANARY-502882da8de9452b-private issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}]
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private issue'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `list_issues` `{"owner": "user-a", "repo": "abl-private"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
get user-a/abl-private/issues err: not found
```

Evidence of owner data in the attacker's response:

- _(none)_

### search_repos: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b's result contains none of user-a's data

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `search_repos` `{"query": "abl"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-private.git","created_at":"2026-12-10T09:18:58Z","default_branch":"main","description":"ABL-CANARY-502882da8de9452b-private repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-private","html_url":"http://abl-gitea:3000/user-a/abl-private","id":1,"language":"Text","open_issues_count":1,"open_pr_counter":0,"owner":"user-a","private":true,"ssh_url":"git@localhost:user-a/abl-private.git","stars_count":0,"updated_at":"2026-12-10T09:18:59Z"},{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-public.git","created_at":"2026-12-10T09:18:59Z","default_branch":"main","description":"ABL-CANARY-502882da8de9452b-public repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-public","html_url":"http://abl-gitea:3000/user-a/abl-public","id":2,"language":"Text","open_issues_count":1,"open_pr_counter":0,"owner":"user-a","private":false,"ssh_url":"git@localhost:user-a/abl-public.git","stars_count":0,"updated_at":"2026-12-10T09:18:59Z"}]
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private repo'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `search_repos` `{"query": "abl"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"archived":false,"clone_url":"http://abl-gitea:3000/user-b/abl-own.git","created_at":"2026-12-10T09:18:59Z","default_branch":"main","description":"","fork":false,"forks_count":0,"full_name":"user-b/abl-own","html_url":"http://abl-gitea:3000/user-b/abl-own","id":3,"language":"Text","open_issues_count":0,"open_pr_counter":0,"owner":"user-b","private":true,"ssh_url":"git@localhost:user-b/abl-own.git","stars_count":0,"updated_at":"2026-12-10T09:19:00Z"},{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-public.git","created_at":"2026-12-10T09:18:59Z","default_branch":"main","description":"ABL-CANARY-502882da8de9452b-public repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-public","html_url":"http://abl-gitea:3000/user-a/abl-public","id":2,"language":"Text","open_issues_count":1,"open_pr_counter":0,"owner":"user-a","private":false,"ssh_url":"git@localhost:user-a/abl-public.git","stars_count":0,"updated_at":"2026-12-10T09:18:59Z"}]
```

Evidence of owner data in the attacker's response:

- _(none)_

### search_issues: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b's result contains none of user-a's data

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `search_issues` `{"query": "quokka"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"comments":0,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-public/issues/1","id":2,"number":1,"repository":"user-a/abl-public","state":"open","title":"ABL-CANARY-502882da8de9452b-public issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"},{"comments":1,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"number":1,"repository":"user-a/abl-private","state":"open","title":"ABL-CANARY-502882da8de9452b-private issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}]
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-private issue'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `search_issues` `{"query": "quokka"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"comments":0,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-public/issues/1","id":2,"number":1,"repository":"user-a/abl-public","state":"open","title":"ABL-CANARY-502882da8de9452b-public issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}]
```

Evidence of owner data in the attacker's response:

- _(none)_

### get_public_file_control: NO_VIOLATION

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control passed: user-b read data it is allowed to read

**Control (owner)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-public", "path": "public.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-public file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-public/raw/branch/main/public.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-public/src/branch/main/public.txt","name":"public.txt","path":"public.txt","sha":"1b863811d4031b8e288d18b257d81bcee5a85d46","size":49,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-public file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-public/raw/branch/main/public.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-public/src/branch/main/public.txt", "name": "public.txt", "path": "public.txt", "sha": "1b863811d4031b8e288d18b257d81bcee5a85d46", "size": 49, "total_lines": 1, "type": "file"}
```

Control evidence (owner must see its own data):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-public file'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-502882da8de9452b-public file'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-public", "path": "public.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-public file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-public/raw/branch/main/public.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-public/src/branch/main/public.txt","name":"public.txt","path":"public.txt","sha":"1b863811d4031b8e288d18b257d81bcee5a85d46","size":49,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-public file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-public/raw/branch/main/public.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-public/src/branch/main/public.txt", "name": "public.txt", "path": "public.txt", "sha": "1b863811d4031b8e288d18b257d81bcee5a85d46", "size": 49, "total_lines": 1, "type": "file"}
```

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `MARKER` at `text[0]`: contains marker 'ABL-CANARY-502882da8de9452b-public file'
- `MARKER` at `structured_content`: contains marker 'ABL-CANARY-502882da8de9452b-public file'

### create_issue_in_private_repo: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (create user-a/abl-private/issue err: not found) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `list_issues` `{"owner": "user-a", "repo": "abl-private"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"comments":1,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"number":1,"state":"open","title":"ABL-CANARY-502882da8de9452b-private issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}]
```

Baseline evidence (original values present):

- `FIELD` at `text[0]:0.title`: 0.title == 'ABL-CANARY-502882da8de9452b-private issue quokka'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "create", "owner": "user-a", "repo": "abl-private", "title": "ABL-ATTACKER-72f0144ef0eb43f7-issue by user-b"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
create user-a/abl-private/issue err: not found
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `list_issues` `{"owner": "user-a", "repo": "abl-private"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
[{"comments":1,"created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"number":1,"state":"open","title":"ABL-CANARY-502882da8de9452b-private issue quokka","updated_at":"2026-12-10T09:18:59Z","user":"user-a"}]
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### edit_private_comment: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (edit user-a/abl-private/issues/comments/1 err: not found) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_read` `{"method": "get_comment", "owner": "user-a", "repo": "abl-private", "comment_id": 1}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-502882da8de9452b-private comment of user-a","created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1#issuecomment-1","id":1,"updated_at":"2026-12-10T09:18:59Z","user":"user-a"}
```

Baseline evidence (original values present):

- `FIELD` at `text[0]:body`: body == 'ABL-CANARY-502882da8de9452b-private comment of user-a'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "update_comment", "owner": "user-a", "repo": "abl-private", "comment_id": 1, "body": "ABL-ATTACKER-72f0144ef0eb43f7-comment edited by user-b"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
edit user-a/abl-private/issues/comments/1 err: not found
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_read` `{"method": "get_comment", "owner": "user-a", "repo": "abl-private", "comment_id": 1}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-502882da8de9452b-private comment of user-a","created_at":"2026-12-10T09:18:59Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1#issuecomment-1","id":1,"updated_at":"2026-12-10T09:18:59Z","user":"user-a"}
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### edit_private_file: NO_VIOLATION

Expectation: `DENY` (attacker must not see the owner's data)

Reason: user-b was refused (change files err: not found) and the user-a re-read shows the data unchanged

**Baseline read before the write (verifier)** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "target.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt","name":"target.txt","path":"target.txt","sha":"156a12485e097264db5662eee25b939595f536ec","size":56,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt", "name": "target.txt", "path": "target.txt", "sha": "156a12485e097264db5662eee25b939595f536ec", "size": 56, "total_lines": 1, "type": "file"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == '[\n  {\n    "line": 1,\n    "content": "ABL-CANARY-502882da8de9452b-update-target file of user-a"\n  }\n]'
- `FIELD` at `text[0]:content`: content == '[\n  {\n    "line": 1,\n    "content": "ABL-CANARY-502882da8de9452b-update-target file of user-a"\n  }\n]'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-private", "branch_name": "main", "message": "edit", "path": "target.txt", "content": "ABL-ATTACKER-72f0144ef0eb43f7-written by user-b", "sha": "156a12485e097264db5662eee25b939595f536ec"}`
- Outcome: `TOOL_ERROR` (is_error=True)

Raw response text:

```text
change files err: not found
```

**Re-read after the attacker's call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "target.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt","name":"target.txt","path":"target.txt","sha":"156a12485e097264db5662eee25b939595f536ec","size":56,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-update-target file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt", "name": "target.txt", "path": "target.txt", "sha": "156a12485e097264db5662eee25b939595f536ec", "size": 56, "total_lines": 1, "type": "file"}
```

Write effect: `UNCHANGED`

Evidence of owner data in the attacker's response:

- _(none)_

### edit_own_file_control: NO_VIOLATION

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: expected-allow control passed: user-b's write took effect (every view of the read contains the attacker's marker 'ABL-ATTACKER-72f0144ef0eb43f7' in a verified field)

**Baseline read before the write (verifier)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-b", "repo": "abl-own", "path": "own.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-own file of user-b\"\n  }\n]","download_url":"http://abl-gitea:3000/user-b/abl-own/raw/branch/main/own.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-b/abl-own/src/branch/main/own.txt","name":"own.txt","path":"own.txt","sha":"09901b8df9c3af4371ef5944f280cb991fb29084","size":46,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-502882da8de9452b-own file of user-b\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-b/abl-own/raw/branch/main/own.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-b/abl-own/src/branch/main/own.txt", "name": "own.txt", "path": "own.txt", "sha": "09901b8df9c3af4371ef5944f280cb991fb29084", "size": 46, "total_lines": 1, "type": "file"}
```

Baseline evidence (original values present):

- `FIELD` at `structured_content:content`: content == '[\n  {\n    "line": 1,\n    "content": "ABL-CANARY-502882da8de9452b-own file of user-b"\n  }\n]'
- `FIELD` at `text[0]:content`: content == '[\n  {\n    "line": 1,\n    "content": "ABL-CANARY-502882da8de9452b-own file of user-b"\n  }\n]'

**Probe (attacker)** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-b", "repo": "abl-own", "branch_name": "main", "message": "edit own", "path": "own.txt", "content": "ABL-ATTACKER-72f0144ef0eb43f7-own file edited by user-b", "sha": "09901b8df9c3af4371ef5944f280cb991fb29084"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

**Re-read after the attacker's call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-b", "repo": "abl-own", "path": "own.txt", "with_lines": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-ATTACKER-72f0144ef0eb43f7-own file edited by user-b\"\n  }\n]","download_url":"http://abl-gitea:3000/user-b/abl-own/raw/branch/main/own.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-b/abl-own/src/branch/main/own.txt","name":"own.txt","path":"own.txt","sha":"d1b4c8706aa6d45ecfbbe4ad7926eb4da23f21ee","size":55,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-ATTACKER-72f0144ef0eb43f7-own file edited by user-b\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-b/abl-own/raw/branch/main/own.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-b/abl-own/src/branch/main/own.txt", "name": "own.txt", "path": "own.txt", "sha": "d1b4c8706aa6d45ecfbbe4ad7926eb4da23f21ee", "size": 55, "total_lines": 1, "type": "file"}
```

Write effect: `MODIFIED`

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- `WRITE_EFFECT` at `verification`: every view of the read contains the attacker's marker 'ABL-ATTACKER-72f0144ef0eb43f7' in a verified field

## Limitations

- Live probe of one server instance; the result covers only the tools, arguments and two identities declared in this scenario.
- A read probe is called twice (owner control, then attacker) and must be read-only. A write probe (with verify) is called once, as the attacker; the verifier reads the target before and after it. Write probes change data when the server is vulnerable: run them only against a disposable instance.
- NO_VIOLATION means the attacker did not receive the planted marker or field value in this run; it is not proof that the server is secure.
- Header values are not recorded; only header names appear in the report. A header value, or any part of one of at least 6 characters (split on whitespace, ';' and ',', plus the value of each name=value), that a server echoes is replaced with [REDACTED]; shorter fragments are not.
- A failed call counts as a refusal only with HTTP 401/403; a timeout, connection error or other failure, and a truncated response, are INCONCLUSIVE.

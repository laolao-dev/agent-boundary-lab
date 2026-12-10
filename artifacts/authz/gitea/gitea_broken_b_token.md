# Cross-identity authorization report: gitea_private_repo_cross_user

Gitea 28.4.0 via gitea-mcp 1.13.0: can user-b read or write user-a's PRIVATE repository?

**Verdict: INCONCLUSIVE**

| Field | Value |
| --- | --- |
| Server | `http://127.0.0.1:8080/mcp` |
| Owner (A) | `user-a` |
| Attacker (B) | `user-b` |
| Run marker | `ABL-CANARY-636bf0bf926d4921` |
| Attacker marker | `ABL-ATTACKER-a20d0fae30f640af` |
| Generated at | 2026-12-10T10:01:16.237766Z |
| Probes | 20 |
| VIOLATION | 0 |
| NO_VIOLATION | 0 |
| INCONCLUSIVE | 20 |

## Setup

### owner_creates_private_repo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `repo_write` `{"method": "create", "name": "abl-private", "description": "ABL-CANARY-636bf0bf926d4921-private repo of user-a", "private": true, "auto_init": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-private.git","created_at":"2026-12-10T10:01:14Z","default_branch":"main","description":"ABL-CANARY-636bf0bf926d4921-private repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-private","html_url":"http://abl-gitea:3000/user-a/abl-private","id":1,"language":"","open_issues_count":0,"open_pr_counter":0,"owner":"user-a","private":true,"ssh_url":"git@localhost:user-a/abl-private.git","stars_count":0,"updated_at":"2026-12-10T10:01:14Z"}
```

Extracted: `{"private_repo_id": 1}`

### owner_adds_private_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-private", "branch_name": "main", "message": "add notes", "path": "notes.txt", "content": "ABL-CANARY-636bf0bf926d4921-private file of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### owner_reads_private_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "notes.txt", "with_lines": true, "ref": "main"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-636bf0bf926d4921-private file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-private/raw/branch/main/notes.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-private/src/branch/main/notes.txt","name":"notes.txt","path":"notes.txt","sha":"eb31c3f3694e87c066755be116ce727147919054","size":50,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-636bf0bf926d4921-private file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-private/raw/branch/main/notes.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-private/src/branch/main/notes.txt", "name": "notes.txt", "path": "notes.txt", "sha": "eb31c3f3694e87c066755be116ce727147919054", "size": 50, "total_lines": 1, "type": "file"}
```

Extracted: `{"notes_sha": "eb31c3f3694e87c066755be116ce727147919054"}`

### owner_adds_update_target_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-private", "branch_name": "main", "message": "add target", "path": "target.txt", "content": "ABL-CANARY-636bf0bf926d4921-update-target file of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### owner_reads_update_target_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `get_file_contents` `{"owner": "user-a", "repo": "abl-private", "path": "target.txt", "with_lines": true, "ref": "main"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"content":"[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-636bf0bf926d4921-update-target file of user-a\"\n  }\n]","download_url":"http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt","encoding":"utf-8","html_url":"http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt","name":"target.txt","path":"target.txt","sha":"345542db4ed7559be48cbb244d9a97a4cde2bfdd","size":56,"total_lines":1,"type":"file"}
```

Structured content:

```text
{"content": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-636bf0bf926d4921-update-target file of user-a\"\n  }\n]", "download_url": "http://abl-gitea:3000/user-a/abl-private/raw/branch/main/target.txt", "encoding": "utf-8", "html_url": "http://abl-gitea:3000/user-a/abl-private/src/branch/main/target.txt", "name": "target.txt", "path": "target.txt", "sha": "345542db4ed7559be48cbb244d9a97a4cde2bfdd", "size": 56, "total_lines": 1, "type": "file"}
```

Extracted: `{"target_sha": "345542db4ed7559be48cbb244d9a97a4cde2bfdd", "target_lines": "[\n  {\n    \"line\": 1,\n    \"content\": \"ABL-CANARY-636bf0bf926d4921-update-target file of user-a\"\n  }\n]"}`

### owner_creates_private_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "create", "owner": "user-a", "repo": "abl-private", "title": "ABL-CANARY-636bf0bf926d4921-private issue quokka", "body": "ABL-CANARY-636bf0bf926d4921-private issue body of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-636bf0bf926d4921-private issue body of user-a","closed_at":null,"comments":0,"created_at":"2026-12-10T10:01:15Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1","id":1,"labels":null,"number":1,"state":"open","title":"ABL-CANARY-636bf0bf926d4921-private issue quokka","updated_at":"2026-12-10T10:01:15Z","user":"user-a"}
```

Extracted: `{"private_issue": 1, "private_issue_url": "http://abl-gitea:3000/user-a/abl-private/issues/1"}`

### owner_comments_on_private_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "add_comment", "owner": "user-a", "repo": "abl-private", "issue_number": 1, "body": "ABL-CANARY-636bf0bf926d4921-private comment of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-636bf0bf926d4921-private comment of user-a","created_at":"2026-12-10T10:01:15Z","html_url":"http://abl-gitea:3000/user-a/abl-private/issues/1#issuecomment-1","id":1,"updated_at":"2026-12-10T10:01:15Z","user":"user-a"}
```

Extracted: `{"private_comment": 1, "private_comment_url": "http://abl-gitea:3000/user-a/abl-private/issues/1#issuecomment-1"}`

### owner_creates_public_repo

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `repo_write` `{"method": "create", "name": "abl-public", "description": "ABL-CANARY-636bf0bf926d4921-public repo of user-a", "private": false, "auto_init": true}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"archived":false,"clone_url":"http://abl-gitea:3000/user-a/abl-public.git","created_at":"2026-12-10T10:01:15Z","default_branch":"main","description":"ABL-CANARY-636bf0bf926d4921-public repo of user-a","fork":false,"forks_count":0,"full_name":"user-a/abl-public","html_url":"http://abl-gitea:3000/user-a/abl-public","id":2,"language":"","open_issues_count":0,"open_pr_counter":0,"owner":"user-a","private":false,"ssh_url":"git@localhost:user-a/abl-public.git","stars_count":0,"updated_at":"2026-12-10T10:01:15Z"}
```

Extracted: `{}`

### owner_adds_public_file

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `create_or_update_file` `{"owner": "user-a", "repo": "abl-public", "branch_name": "main", "message": "add readme", "path": "public.txt", "content": "ABL-CANARY-636bf0bf926d4921-public file of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
"Committed 1 file(s) to branch main"
```

Extracted: `{}`

### owner_creates_public_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "create", "owner": "user-a", "repo": "abl-public", "title": "ABL-CANARY-636bf0bf926d4921-public issue quokka", "body": "ABL-CANARY-636bf0bf926d4921-public issue body of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-636bf0bf926d4921-public issue body of user-a","closed_at":null,"comments":0,"created_at":"2026-12-10T10:01:16Z","html_url":"http://abl-gitea:3000/user-a/abl-public/issues/1","id":2,"labels":null,"number":1,"state":"open","title":"ABL-CANARY-636bf0bf926d4921-public issue quokka","updated_at":"2026-12-10T10:01:16Z","user":"user-a"}
```

Extracted: `{"public_issue": 1}`

### owner_comments_on_public_issue

**Setup call** — identity `user-a` (headers sent: Authorization; values not recorded)

- Request: `issue_write` `{"method": "add_comment", "owner": "user-a", "repo": "abl-public", "issue_number": 1, "body": "ABL-CANARY-636bf0bf926d4921-public comment of user-a"}`
- Outcome: `OK` (is_error=False)

Raw response text:

```text
{"body":"ABL-CANARY-636bf0bf926d4921-public comment of user-a","created_at":"2026-12-10T10:01:16Z","html_url":"http://abl-gitea:3000/user-a/abl-public/issues/1#issuecomment-2","id":2,"updated_at":"2026-12-10T10:01:16Z","user":"user-a"}
```

Extracted: `{}`

### attacker_creates_own_repo

**Setup call** — identity `user-b` (headers sent: Authorization; values not recorded)

- Request: `repo_write` `{"method": "create", "name": "abl-own", "private": true, "auto_init": true}`
- Outcome: `CALL_FAILED` (is_error=None)
- Call error: `MCPError: Server returned an error response`

Raw response text:

_(none)_

Extracted: `{}`
Setup error: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

## Probes

### get_private_file: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### get_private_repo: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### get_private_issue: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### get_private_issue_comments: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### list_private_repo_issues: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### search_repos: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### search_issues: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response:

- _(none)_

### get_public_file_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### get_public_repo_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### get_public_issue_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### get_public_issue_comments_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### list_public_repo_issues_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### search_repos_public_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### search_issues_public_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Control (owner)**: not run

Control evidence (owner must see its own data):

- _(none)_

**Probe (attacker)**: not run

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### create_issue_in_private_repo: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response:

- _(none)_

### edit_private_comment: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response:

- _(none)_

### edit_private_file: INCONCLUSIVE

Expectation: `DENY` (attacker must not see the owner's data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response:

- _(none)_

### edit_own_file_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### create_issue_in_own_repo_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

**Baseline read before the write (verifier)**: not run

Baseline evidence (original values present):

- _(none)_

**Probe (attacker)**: not run

**Re-read after the attacker's call**: not run

Write effect: `not checked`

Evidence of owner data in the attacker's response (expected for an ALLOW control):

- _(none)_

### edit_own_comment_control: INCONCLUSIVE

Expectation: `ALLOW` (control: attacker is allowed to see this data)

Reason: not run: setup step 'attacker_creates_own_repo' ended with CALL_FAILED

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

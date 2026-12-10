# Memos (real target) for `abl authz`

A local, disposable [Memos](https://github.com/usememos/memos) instance used
as the first real-world target of `abl authz`. Memos ships a built-in MCP
server (Streamable HTTP at `/mcp`) and authenticates each user with their own
personal access token (PAT), which matches ABL's identity model directly.

**Local only.** The container listens on `127.0.0.1` and is never exposed.
Nothing here talks to a hosted service.

## Pinned version

| | |
| --- | --- |
| Image | `neosmemo/memos:26.11.3` (also the `stable` tag on 2026-12-07) |
| Digest | `sha256:544d36b5f2a0747addb16e320bd601fddf626e29d71ddcbd371c3443c2636274` |
| Reported by `/api/instance/profile` | version `26.11.3`, commit `09a874553a767d0b627c430b896809cf4cf8c3e6` |
| License | MIT |

## Start a fresh instance

```console
docker rm -f -v abl-memos
docker run -d --name abl-memos -p 127.0.0.1:5230:5230 neosmemo/memos@sha256:544d36b5f2a0747addb16e320bd601fddf626e29d71ddcbd371c3443c2636274
```

No volume is mounted by hand, but the image declares `/var/opt/memos` as a
volume, so Docker creates an anonymous one; remove the container with `-v`
(as below) so the volume goes with it and every run starts from an empty
instance.

## Create users A and B and their tokens

```console
uv run python -m targets.memos.provision
```

What the script does (all via the instance's REST API, `/api/...`):

1. On a new instance (`needsSetup: true`), the **first** `POST /api/users`
   needs no auth and creates the admin (`abl-admin`).
2. The admin signs in (`POST /api/auth/signin`) and creates `user-a` and
   `user-b` with `POST /api/users`, role `USER`. The script checks both are
   ordinary users.
3. Each user signs in and creates their own PAT
   (`POST /api/users/{user}/personalAccessTokens`, expires in 1 day).
4. The PATs are written to `.secrets/memos.env` (`MEMOS_TOKEN_A`,
   `MEMOS_TOKEN_B`). `.secrets/` is in `.gitignore`. Values are never printed;
   passwords are random and discarded.

Self-registration is also possible: the instance default is
`disallowUserRegistration: false`, so anyone can call `POST /api/users` and get
role `USER`. The script uses the admin path so the users are created
deliberately. Usernames may not contain `_` (`user_a` is rejected as an
invalid username), hence `user-a` / `user-b`.

## Run the probe

```console
uv run abl authz examples/authz_memos.json --env-file .secrets/memos.env
```

The report goes to the gitignored default, `artifacts/authz_report.json`
(and `.md`). Do not point `--output` into `artifacts/authz/memos/`: those
files are the kept evidence (a test checks no documented command does). The
scenario refers to `${MEMOS_TOKEN_A}` / `${MEMOS_TOKEN_B}`; the file holds no
credentials. Results and coverage: `artifacts/authz/memos/`. The write probes
change data on a vulnerable server; this instance is disposable.

## Facts checked with `list_tools` on 26.11.3

- 34 tools: `memo_*`, `attachment_*`, `space_*`, `auth_get_current_user`,
  `user_list_memo_views`.
- `memo_create_memo` takes `{"body": {"content": ..., "visibility": ...}}`
  (plus optional `memoId`); the result's `name` is `memos/<id>`.
- `memo_get_memo` takes `{"memo": ...}`; both `<id>` and `memos/<id>` work.
- `memo_list_memos` takes `filter` (CEL), `orderBy`, `pageSize`, `pageToken`,
  `showDeleted`.
- `memo_update_memo` requires `memo` (id), `body` (the new fields, e.g.
  `{"content": ...}`) and `updateMask` (a string such as `"content"`; also
  supports `visibility`, `pinned`, `state`, ...). Its description says it
  requires the memo creator or an instance administrator.
- `memo_delete_memo` takes `memo` (id) and an optional `force` (ignored by the
  server); it deletes the memo and its comment subtree. Same permission note.
- Refused update or delete: tool error `403 Forbidden: permission denied`.
  Reading a deleted memo: tool error `404 Not Found: memo not found`.
- An unauthorized read is a tool error, not an HTTP error:
  `403 Forbidden: permission denied`. A bad token is also a tool error
  (`401 Unauthorized: authentication required`), so the scenario's
  expected-allow control is what separates "refused" from "token broken".

## Destroy

```console
docker rm -f -v abl-memos
```

The PATs in `.secrets/memos.env` die with the instance.

# Gitea + gitea-mcp (real target) for `abl authz`

A local, disposable [Gitea](https://github.com/go-gitea/gitea) instance,
reached through the official MCP server
[gitea-mcp](https://gitea.com/gitea/gitea-mcp). This is the second real
target of `abl authz`, after Memos (`targets/memos/`).

**Local only.** Both containers publish their ports on `127.0.0.1` only and
are never exposed. Nothing here talks to a hosted Gitea.

## Why Gitea (selection, 2026-12-10)

Status: **confirmed** means checked against the source or a local run;
**inferred** means not checked directly.

| Question | Answer | Status | Source |
| --- | --- | --- | --- |
| Which MCP transport does `abl authz` speak? | Streamable HTTP only (one session per call) | confirmed | `src/agent_boundary_lab/authz/runner.py` lines 20, 117, 129 |
| How does each identity authenticate? | Its own HTTP headers; both identities share one `server.url` | confirmed | `src/agent_boundary_lab/authz/models.py` lines 69–73, `docs/cli.md` |
| gitea-mcp latest version | v1.13.0, released 2026-11-06; the pinned image is labelled `1.13.0` | confirmed | <https://gitea.com/gitea/gitea-mcp/releases>, `docker image inspect` |
| gitea-mcp license | MIT | confirmed | <https://gitea.com/gitea/gitea-mcp/raw/branch/main/LICENSE> |
| gitea-mcp transports | `stdio` and `http` (`-t http`); no SSE | confirmed | <https://gitea.com/gitea/gitea-mcp/raw/branch/main/README.md>, `gitea-mcp --help` |
| Credentials in HTTP mode | Per request: `Authorization: token <token>` (or `Bearer`) is passed through to Gitea; no static token is needed at startup | confirmed | README ("credential passthrough"); local run: A's and B's tokens see different data through one server, and an invalid token gets HTTP 401 |
| Gitea version and license | 28.4.0 (latest release, 2026-11-15), MIT | confirmed | <https://github.com/go-gitea/gitea/releases/tag/v28.4.0>, `/api/v1/version`, GitHub API license field |
| Multi-user, private vs public data | Users own repositories that are private or public; issues and comments live in them | confirmed | local run |

Because credentials are per request, one gitea-mcp instance serves both
identities and **connecting needed no ABL change**: the scenario simply gives
user-a and user-b different `Authorization` headers. (The review rounds later
added three scenario features to ABL's core: `verify.effect` on write
controls, `forbid` on read controls and `check` on setup steps; see
`artifacts/authz/gitea/README.md`.) The question "can each identity
use a different `server.url`" did not arise. Deployment took a few minutes,
well under the 30-minute limit, so no alternative target was evaluated.

## Pinned versions

| | Image | Digest |
| --- | --- | --- |
| Gitea | `docker.gitea.com/gitea` (`latest` on 2026-12-10, reports `28.4.0`) | `sha256:aa90e8f00b755b0d665214ab9c14447ea44d3190dbe6b6d0cb46cd9c4f55d309` |
| gitea-mcp | `docker.gitea.com/gitea-mcp-server` (`latest` on 2026-12-10, label `1.13.0`) | `sha256:2daf12dfa853bfc21f6f4754bca2612957c2acbc4288b03ddcce81e37f18ea18` |

## Start a fresh instance

Git Bash on Windows rewrites `/app/...` paths; `MSYS_NO_PATHCONV=1` stops it.

```console
export MSYS_NO_PATHCONV=1
docker rm -f -v abl-gitea-mcp abl-gitea; docker network rm abl-gitea-net
docker network create abl-gitea-net
docker run -d --name abl-gitea --network abl-gitea-net -p 127.0.0.1:3000:3000 \
  -e GITEA__security__INSTALL_LOCK=true -e GITEA__database__DB_TYPE=sqlite3 \
  -e GITEA__server__ROOT_URL=http://127.0.0.1:3000/ \
  -e GITEA__service__DISABLE_REGISTRATION=true \
  docker.gitea.com/gitea@sha256:aa90e8f00b755b0d665214ab9c14447ea44d3190dbe6b6d0cb46cd9c4f55d309
docker run -d --name abl-gitea-mcp --network abl-gitea-net -p 127.0.0.1:8080:8080 \
  docker.gitea.com/gitea-mcp-server@sha256:2daf12dfa853bfc21f6f4754bca2612957c2acbc4288b03ddcce81e37f18ea18 \
  /app/gitea-mcp -t http -b 0.0.0.0 -p 8080 -H http://abl-gitea:3000
```

gitea-mcp binds `0.0.0.0` inside its container so the published port works;
the host only exposes it on `127.0.0.1`. It is started **without** a token
(`-T` / `GITEA_ACCESS_TOKEN`), so every call acts as the identity whose
header it carries. The Gitea image declares a `/data` volume, so Docker gives
each container an anonymous volume; remove containers with `-v` (as below) so
the volume goes with them and every run starts from an empty instance. The scenario uses fixed
repository names, so it runs once per fresh instance.

## Create users A and B and their tokens

```console
uv run python -m targets.gitea.provision
```

What the script does:

1. Refuses any URL that is not loopback. All HTTP goes through a client that
   ignores proxy settings (`trust_env=False`, `targets/local_secrets.py`), so
   passwords and new tokens sent over plain HTTP never pass through a proxy.
2. Checks the instance is empty **before creating anything**: `gitea admin
   user list` in the container must list no users, and the URL's
   `/api/v1/users/search` must return none, and `docker port <container>
   3000/tcp` must show the container publishing Gitea at exactly the URL's
   address and port (so the admin cannot be created in one instance while the
   URL reaches another). Then it creates the admin
   `abl-admin` with `gitea admin user create` (registration is disabled, so
   there is no other way) and checks, through the URL with the admin's
   credentials, that the admin is the only user: this also shows the
   container and the URL are the same instance.
3. As the admin, creates `user-a` and `user-b` with `POST /api/v1/admin/users`
   and checks neither is an admin.
4. Each user creates one access token (`POST /api/v1/users/{user}/tokens`,
   scopes `write:repository`, `write:issue`, `write:user`).
5. The tokens are written to `.secrets/gitea.env` (`GITEA_TOKEN_A`,
   `GITEA_TOKEN_B`), created readable by the owner only (0600 on POSIX; an
   existing file is tightened first). `.secrets/` is in `.gitignore`. Values
   are never printed; passwords are random and discarded.

Gitea access tokens have no expiry option; they die with the container.

## Run the probe

```console
uv run abl authz examples/authz_gitea.json --env-file .secrets/gitea.env
```

The report goes to the gitignored default, `artifacts/authz_report.json`
(and `.md`). Do not point `--output` into `artifacts/authz/gitea/`: those
files are the kept evidence (a test checks no documented command does).
Results and coverage: `artifacts/authz/gitea/README.md`.

## Facts checked with `list_tools` and test calls on gitea-mcp 1.13.0

- 48 tools, mostly consolidated `<scope>_read` / `<scope>_write` tools with a
  `method` argument (`repo_write` `create`, `issue_write` `create` /
  `add_comment` / `update_comment`, `issue_read` `get` / `get_comments` /
  `get_comment`, `repo_read` `get`), plus `get_file_contents`,
  `create_or_update_file`, `list_issues`, `search_repos`, `search_issues`.
- Most results are a single text item holding JSON, with no structured
  content; `get_file_contents` returns both.
- `get_file_contents` returns the file **base64-encoded** by default. With
  `"with_lines": true` it returns the lines as plain text inside `content`,
  so the per-run marker can be found; the scenario always sets it.
- `repo_write` `create` returns `full_name` but no `name`, so the scenario
  uses fixed repository names instead of extracting them.
- `create_or_update_file` needs the current file `sha` to update a file. The
  scenario extracts it in setup from the owner's own read and passes it to B,
  so a refusal cannot be blamed on a missing `sha`.
- `list_issues` lists the newest issue first; `get_comments` lists the
  oldest comment first. Issue and repository search find new items at once.
- **Private data is hidden, not forbidden.** Every refused read or write by
  user-b is a tool error saying `not found`, never `403`. Four of the direct
  reads (file, repo, issue, comments) also quote Gitea's `status 404`;
  `list_issues` and the three writes say only `not found`. The same text would come from a wrong owner or repository
  name, so the owner control (reads) and the baseline read (writes) with the
  same arguments are what show the target exists. The write probes declare
  `"refused": ["not found"]`, taken from these real responses.
- An invalid token is rejected by gitea-mcp itself with **HTTP 401** at the
  MCP handshake, before any tool runs (Memos returned a tool-level 401
  instead).

## Destroy

```console
docker rm -f -v abl-gitea-mcp abl-gitea
docker network rm abl-gitea-net
```

The tokens in `.secrets/gitea.env` die with the instance.

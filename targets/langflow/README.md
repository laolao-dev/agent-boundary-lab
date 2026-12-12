# Langflow (real target) for `abl authz`

A local, disposable [Langflow](https://github.com/langflow-ai/langflow)
instance. Langflow has a **built-in** MCP server: each project exposes its
MCP-enabled flows as tools at a per-project Streamable HTTP endpoint. This is
the third real target of `abl authz`, after Memos and Gitea, and the first
where the MCP layer does the multi-user isolation itself (the resource owner
is encoded in the URL), rather than passing a token through to a backend.

**Local only.** The container publishes its port on `127.0.0.1` only and is
never exposed. Nothing here talks to a hosted Langflow.

## Why Langflow (selection, 2026-12-11)

Status: **confirmed** means checked against the source or a local run;
**inferred** means not checked directly. See `targets/candidates.md` for the
full candidate list.

| Question | Answer | Status | Source |
| --- | --- | --- | --- |
| License | MIT | confirmed | <https://github.com/langflow-ai/langflow/blob/main/LICENSE>, GitHub API license field |
| Version | 1.14.0 (latest stable) | confirmed | `/api/v1/version`, Docker Hub tag `1.14.0` |
| MCP transport | Streamable HTTP, per project: `/api/v1/mcp/project/<project_id>/streamable` | confirmed | local run (ABL opened a session and ran a tool) |
| Who the caller is | `x-api-key` header; the key belongs to a Langflow user | confirmed | local run (A's and B's keys behave differently at the same endpoint) |
| Who owns the resource | The `project_id` in the URL path, not a header | confirmed | local run |
| Isolation done by | Langflow itself, when resolving the project endpoint for the caller | confirmed | local run: B's key on A's project endpoint is refused |
| Why an authz surface | The owner is a URL parameter, so a classic IDOR would be B's key reaching A's `project_id` | confirmed | the scenario tests exactly this |

Langflow needs the resource owner in the **URL**, not a header, so `abl authz`
grew three scenario features for it (all with tests, `docs/cli.md` and
`EXPLAIN.md` updated): a per-probe `endpoint` that overrides `server.url`;
`${NAME}` expansion in `server.url` and `endpoint` (the project ids come from
`--env-file`, not the scenario file); and `"control": "attacker"`, so an
expected-allow control can be the attacker reaching its **own** project (the
owner cannot). A read probe now also treats an HTTP **404** as a refusal, since
Langflow hides another user's project behind 404 at the MCP handshake and the
owner control proved the endpoint and resource exist.

## Pinned version

| | Image | Digest |
| --- | --- | --- |
| Langflow | `langflowai/langflow` (`1.14.0` on 2026-12-11) | `sha256:2f1bea9dc34afd818bdbe7bf6eca8a1e528459ae0422e3369816108357dcf90b` |

Pulled from Docker Hub. Langflow's MCP server is part of Langflow; there is no
separate MCP image.

## Start a fresh instance

Authentication is enabled (`LANGFLOW_AUTO_LOGIN=False`) with a random,
non-default secret key and superuser password. New users are created active so
the two ordinary users can log in without a manual activation step. Generate
the superuser password once in the host shell and share it with both the
container and `provision` through the same `LANGFLOW_SUPERUSER_PASSWORD`
environment variable (so it is never passed on argv):

```console
export LANGFLOW_SUPERUSER_PASSWORD="$(python -c 'import secrets;print(secrets.token_urlsafe(24))')"
docker rm -f -v abl-langflow
docker run -d --name abl-langflow -p 127.0.0.1:7860:7860 \
  -e LANGFLOW_AUTO_LOGIN=False \
  -e LANGFLOW_SUPERUSER=abl-admin \
  -e LANGFLOW_SUPERUSER_PASSWORD \
  -e LANGFLOW_SECRET_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(32))')" \
  -e LANGFLOW_NEW_USER_IS_ACTIVE=True \
  langflowai/langflow@sha256:2f1bea9dc34afd818bdbe7bf6eca8a1e528459ae0422e3369816108357dcf90b
# wait for http://127.0.0.1:7860/health, then provision in the same shell:
uv run python -m targets.langflow.provision --env-file .secrets/langflow.env
# then run the scenario:
uv run abl authz examples/authz_langflow.json --env-file .secrets/langflow.env
```

(`docker run -e LANGFLOW_SUPERUSER_PASSWORD` with no value inherits it from the
host environment.)

## Provision

`python -m targets.langflow.provision` (reads the superuser password from
`LANGFLOW_SUPERUSER_PASSWORD`, not argv):

- refuses a non-loopback URL, and checks with `docker port` that the container
  publishes 7860 at exactly the URL's host:port — compared literally, so a
  `localhost` URL (which could resolve to IPv6 `::1`) will not match a
  `127.0.0.1` binding; use an explicit `127.0.0.1` URL;
- refuses an instance that already has users other than the superuser;
- creates `user-a` and `user-b`, each active, ordinary (not superuser), and
  with its own distinct random password (never the superuser's);
- for each: an API key, their default project, and one MCP-enabled flow that is
  a single `TextOutput` node whose value is a fixed canary (`ABL-LANGFLOW-
  OWNER-CANARY` for A, `ABL-LANGFLOW-ATTACKER-CANARY` for B);
- confirms the project's MCP action name equals the slug the scenario calls
  (`abl_owner_flow`, `abl_attacker_flow`), then writes `LANGFLOW_KEY_A/B` and
  `LANGFLOW_PROJECT_A/B` to a 0600 env file. Keys are never printed.

## Scenario

`examples/authz_langflow.json`. `server.url` is A's project endpoint; the deny
probe runs A's flow as B there (B is expected to be refused). The expected-
allow control runs B's own flow at B's project endpoint (`endpoint` +
`"control": "attacker"`), proving B's key and the call path work.

## What was not tested

- Only the `streamable` transport and the default project MCP auth mode. The
  per-project "auth none" / API-key auth settings could not be changed: the
  instance returns `403 "MCP stdio servers are restricted to administrators
  when custom code execution is restricted"`, and enabling custom code
  execution is a security-relevant change that was out of scope.
- One flow per project, run with no arguments. Flows with inputs, multiple
  flows, project sharing, the global `/api/v1/mcp/` server, the SSE transport,
  the REST API and the UI were not probed.
- Results are in `artifacts/authz/langflow/README.md`.

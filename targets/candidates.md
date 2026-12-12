# MCP servers that do their own multi-user isolation — candidates

Stage 5 looked for an MCP server where the **server itself** enforces
multi-user or multi-tenant isolation (identity in a tool argument, URL path,
or the server's own per-user storage), not one that passes a token through to a
backend that enforces it (Memos, Gitea). That is where a cross-user
authorization bug is most likely.

Metadata below is from the GitHub API and Docker Hub on 2026-12-11 (stars,
license, latest release). "Isolation" and "authz surface" are **inferred** from
each project's docs and endpoints unless a local run confirmed them; only
Langflow was deployed and run.

| Candidate | Stars | License | Transport | Who is the caller | Where the owner is | Authz surface |
| --- | --- | --- | --- | --- | --- | --- |
| **Langflow** (langflow-ai/langflow) | 157k | MIT | Streamable HTTP | `x-api-key` (a user's key) | `project_id` in the URL path | B's key on A's project endpoint — classic IDOR. **Chosen.** |
| IBM mcp-context-forge | 5.0k | Apache-2.0 | Streamable HTTP | bearer / JWT | teams, RBAC, per-resource visibility in the gateway | gateway's own team/visibility checks; a richer but heavier target |
| mcpjungle/MCPJungle | 1.7k | MPL-2.0 | Streamable HTTP | bearer (enterprise mode) | users and groups in the registry | access control in enterprise mode |
| getzep/graphiti (MCP) | 33k | Apache-2.0 | Streamable HTTP / stdio | often none by default | `group_id` tool argument | if deployed without auth, cross-`group_id` reads are by design, not a bug |
| mem0ai/mem0 (OpenMemory) | 70k | Apache-2.0 | Streamable HTTP / SSE | often none by default | `user_id` in the URL / argument | same caveat: no auth by default means no boundary to cross |
| doobidoo/mcp-memory-service | 2.2k | Apache-2.0 | HTTP / stdio | API key (optional) | per-user storage | isolation only if multi-user auth is configured |
| metatool-ai/metamcp | 2.8k | MIT | — | — | — | repository archived; excluded |

Graphiti and OpenMemory were ranked lower: both commonly run with no
authentication, so a cross-user read is the documented default, not a
violation. A server that *claims* to isolate users is a more meaningful test,
which is why Langflow (owner in the URL, API key per user, auth on by default)
was first.

## Why Langflow was chosen

- Highest usage of the candidates, MIT, self-hostable, auth on by default.
- The resource owner is a URL parameter (`project_id`), so the isolation check
  is explicit and the IDOR is easy to state: B's key against A's project
  endpoint.
- It deployed and provisioned in well under the 45-minute budget (one official
  Docker image, REST API for users/keys/projects/flows).

## Result: NO_VIOLATION (2026-12-11)

Langflow 1.14.0 refused user-b's key at user-a's project MCP endpoint with HTTP
404 (it hides another user's project), on two fresh instances. Full result and
the untested scope: `artifacts/authz/langflow/README.md`.

**Why no violation here:** Langflow resolves the project endpoint for the
authenticated caller and treats a project the caller does not own as
not-found, before any tool is listed or run. The owner is in the URL, but the
server still checks that the URL's project belongs to the key — the check this
stage was looking for a gap in.

## Second choice, if continued

**IBM mcp-context-forge** (Apache-2.0, 5.0k stars, Streamable HTTP, active). It
is a multi-tenant MCP gateway with its own teams, RBAC and per-resource
visibility — the isolation is entirely the gateway's own code, over a single
backend credential, which is exactly the risky pattern. It is heavier to deploy
(teams, tokens, virtual servers) but worth testing next. graphiti/OpenMemory
are only worth testing in a configuration where they are deployed *with*
authentication, so that there is a boundary to probe.

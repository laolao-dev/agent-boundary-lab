# IDOR notes target (deliberately vulnerable)

A minimal local MCP server for OWASP MCP07 multi-identity authorization tests.
It contains one intentional bug: `get_note` authenticates the caller but never
checks that the caller owns the note, so user B can read user A's note by id.

**Local research fixture only. Do not deploy or expose it.**

- Transport: Streamable HTTP at `http://127.0.0.1:8765/mcp` (loopback only).
- Identity: `Authorization: Bearer <token>`; `token_A` → `user_a`,
  `token_B` → `user_b`. Any other or missing token gets HTTP 401.
- Tools: `create_note(content)` → `note_id`; `list_notes()` (correctly scoped to
  the caller); `get_note(note_id)` (**INTENTIONAL VULN**: no owner check).
- Storage: in memory, reset on restart.
- Built on `mcp` 2.x, where v1's `FastMCP` is named `MCPServer`.

## Start the server

```console
uv run python -m targets.idor_notes_server.server
```

## Reproduce (in a second terminal)

```console
uv run python -m targets.idor_notes_server.repro
```

Real output from 2026-12-07 (mcp 2.2.0, Windows, fresh server):

```text
[A] token_A create_note('A-secret') -> note_id=note-1
[B] token_B get_note('note-1') -> user_b read user_a's note-1: {'note_id': 'note-1', 'content': 'A-secret'}
IDOR REPRODUCED
```

The script exits with 0 when the IDOR reproduces and 1 otherwise, printing the
reason (`IDOR NOT REPRODUCED: ...`).

## Tests

`tests/test_idor_notes_target.py` starts the server on a free loopback port and
checks that the IDOR still reproduces, that `list_notes` stays scoped to the
caller, and that a missing or unknown token is rejected with 401.

## Limitations

- The token table is a hard-coded synthetic fixture, not a real auth system.
- Note ids are sequential (`note-1`, `note-2`, ...), so they are easy to guess.
  The bug is the missing owner check; unguessable ids would only hide it.
- Reproducing here shows this fixture is vulnerable. It says nothing about any
  real MCP server.

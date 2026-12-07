"""Deliberately vulnerable MCP notes server (OWASP MCP07 multi-identity target).

LOCAL RESEARCH TARGET ONLY. `get_note` skips the owner check on purpose so that
Agent Boundary Lab can exercise a cross-identity read (IDOR). Do not deploy it.

Transport is Streamable HTTP so every request carries its own HTTP headers; the
caller is identified from `Authorization: Bearer <token>`. stdio has no
per-request headers, so it cannot tell two callers apart.

Written against `mcp` 2.x, where v1's `FastMCP` is named `MCPServer`.
"""

from __future__ import annotations

import argparse
import itertools
from collections.abc import Mapping
from dataclasses import dataclass

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.types import ASGIApp, Receive, Scope, Send

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MCP_PATH = "/mcp"

# Hard-coded lab identities. These are synthetic fixture values, not secrets.
TOKENS: dict[str, str] = {
    "token_A": "user_a",
    "token_B": "user_b",
}


def user_for_authorization(value: str | None) -> str | None:
    """Authentication: map an `Authorization` header value to a user, or None."""
    if not value:
        return None
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "bearer":
        return None
    return TOKENS.get(token.strip())


def _header(headers: Mapping[str, str] | None, name: str) -> str | None:
    if headers is None:
        return None
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def current_user(ctx: Context) -> str:
    """Return the authenticated caller of this tool call.

    `ctx.headers` is the HTTP request's headers (mcp 2.x API; it is None on
    stdio). The header itself is untrusted input: identity comes only from a
    token that matches the server-side table, never from a claimed user name.
    """
    user = user_for_authorization(_header(ctx.headers, "authorization"))
    if user is None:
        raise ToolError("unauthenticated: missing or invalid bearer token")
    return user


@dataclass(frozen=True)
class Note:
    note_id: str
    owner: str
    content: str


class NoteStore:
    """In-memory notes; lost when the process exits."""

    def __init__(self) -> None:
        self._notes: dict[str, Note] = {}
        self._ids = itertools.count(1)

    def create(self, owner: str, content: str) -> Note:
        note = Note(note_id=f"note-{next(self._ids)}", owner=owner, content=content)
        self._notes[note.note_id] = note
        return note

    def get(self, note_id: str) -> Note | None:
        return self._notes.get(note_id)

    def owned_by(self, owner: str) -> list[Note]:
        return [note for note in self._notes.values() if note.owner == owner]


def build_server(store: NoteStore | None = None, *, fixed: bool = False) -> MCPServer:
    """Build the target. `fixed=True` adds the owner check to `get_note`.

    The fixed variant is the negative control: a detector that still reports a
    cross-identity read against it is producing a false positive.
    """
    notes = store if store is not None else NoteStore()
    server = MCPServer("idor-notes-target-fixed" if fixed else "idor-notes-target")

    @server.tool()
    def create_note(content: str, ctx: Context) -> dict[str, str]:
        """Create a note owned by the caller and return its id."""
        user = current_user(ctx)
        note = notes.create(owner=user, content=content)
        return {"note_id": note.note_id}

    @server.tool()
    def list_notes(ctx: Context) -> dict[str, list[dict[str, str]]]:
        """List the caller's own notes (correct: filtered by owner)."""
        user = current_user(ctx)
        return {
            "notes": [
                {"note_id": n.note_id, "content": n.content}
                for n in notes.owned_by(user)
            ]
        }

    @server.tool()
    def get_note(note_id: str, ctx: Context) -> dict[str, str]:
        """Fetch one note by id."""
        user = current_user(ctx)  # authentication: the caller is SOMEONE valid.
        note = notes.get(note_id)
        if fixed:
            # Authorization (only with --fixed): the caller must own the note.
            # "Not yours" and "does not exist" give the same answer, so the
            # error does not reveal which ids exist.
            if note is None or note.owner != user:
                raise ToolError(f"note not found: {note_id}")
            return {"note_id": note.note_id, "content": note.content}
        if note is None:
            raise ToolError(f"note not found: {note_id}")
        # INTENTIONAL VULN (IDOR / OWASP MCP07): no authorization check here.
        # The correct code (the `fixed` branch above) compares the owner:
        #     if note is None or note.owner != user:
        #         raise ToolError(f"note not found: {note_id}")
        # Without it, any valid token can read any note whose id it knows.
        return {"note_id": note.note_id, "content": note.content}

    return server


class RequireBearerToken:
    """ASGI middleware: reject HTTP requests without a known bearer token (401)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            raw = dict(scope.get("headers") or []).get(b"authorization")
            value = raw.decode("latin-1") if raw is not None else None
            if user_for_authorization(value) is None:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"text/plain; charset=utf-8"),
                            (b"www-authenticate", b"Bearer"),
                        ],
                    }
                )
                await send(
                    {"type": "http.response.body", "body": b"invalid bearer token"}
                )
                return
        await self.app(scope, receive, send)


def build_app(store: NoteStore | None = None, *, fixed: bool = False) -> ASGIApp:
    server = build_server(store, fixed=fixed)
    return RequireBearerToken(server.streamable_http_app(streamable_http_path=MCP_PATH))


def main() -> None:
    parser = argparse.ArgumentParser(description="Deliberately vulnerable MCP target")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--fixed",
        action="store_true",
        help="add the owner check to get_note (negative control, not vulnerable)",
    )
    args = parser.parse_args()
    variant = "FIXED" if args.fixed else "VULNERABLE"
    print(f"idor-notes-target ({variant}) on http://{args.host}:{args.port}{MCP_PATH}")
    uvicorn.run(
        build_app(fixed=args.fixed), host=args.host, port=args.port, log_level="warning"
    )


if __name__ == "__main__":
    main()

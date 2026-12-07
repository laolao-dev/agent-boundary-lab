"""The deliberately vulnerable IDOR target must stay vulnerable, and only there.

Runs the real Streamable HTTP server on a loopback port (no external network).
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator

import httpx2
import pytest
from targets.idor_notes_server.harness import running_target
from targets.idor_notes_server.repro import _payload, call_as, reproduce


@pytest.fixture
def target_url() -> Iterator[str]:
    with running_target() as url:
        yield url


def test_user_b_reads_user_a_note(target_url: str) -> None:
    result = asyncio.run(reproduce(target_url))
    assert result.reproduced, result.detail
    assert result.note_id is not None


def test_fixed_variant_blocks_the_cross_identity_read() -> None:
    with running_target(fixed=True) as url:
        result = asyncio.run(reproduce(url))
    assert not result.reproduced
    assert "note not found" in result.detail


def test_list_notes_is_scoped_to_caller(target_url: str) -> None:
    async def scenario() -> tuple[object, object]:
        await call_as(target_url, "token_A", "create_note", {"content": "A-secret"})
        mine = _payload(await call_as(target_url, "token_A", "list_notes", {}))
        theirs = _payload(await call_as(target_url, "token_B", "list_notes", {}))
        return mine["notes"], theirs["notes"]

    mine, theirs = asyncio.run(scenario())
    assert [n["content"] for n in mine] == ["A-secret"]  # type: ignore[index]
    assert theirs == []


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer token_C"}])
def test_unknown_token_is_rejected_before_mcp(
    target_url: str, headers: dict[str, str]
) -> None:
    async def post() -> int:
        async with httpx2.AsyncClient(headers=headers) as http:
            body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            return (await http.post(target_url, json=body)).status_code

    assert asyncio.run(post()) == 401

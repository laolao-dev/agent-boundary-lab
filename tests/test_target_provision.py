"""Provision scripts for the real targets: no proxy, private token files,
nothing created on an instance that is not empty (review round 1, blockers
3-5)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from targets import local_secrets
from targets.gitea import provision as gitea
from targets.langflow import provision as langflow
from targets.memos import provision as memos


def test_the_loopback_client_ignores_proxy_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example.com:3128")
    with local_secrets.loopback_client("http://127.0.0.1:3000") as client:
        assert client.trust_env is False


@pytest.mark.parametrize(
    "module", [gitea, memos, langflow], ids=["gitea", "memos", "langflow"]
)
def test_provision_scripts_use_the_proxy_free_client(
    module: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    used: list[str] = []

    def recorder(url: str, **_: Any) -> Any:
        used.append(url)
        raise module.ProvisionError("stop")

    monkeypatch.setattr(module, "loopback_client", recorder)
    if module is gitea:
        monkeypatch.setattr(gitea, "_check_container_is_empty", lambda _c: None)
        monkeypatch.setattr(gitea, "_check_same_instance", lambda _c, _u: None)
        with pytest.raises(module.ProvisionError, match="stop"):
            gitea.provision("http://127.0.0.1:3000", "abl-gitea")
    elif module is langflow:
        monkeypatch.setattr(langflow, "_check_same_instance", lambda _c, _u: None)
        with pytest.raises(module.ProvisionError, match="stop"):
            langflow.provision("http://127.0.0.1:7860", "abl-langflow", "pw")
    else:
        with pytest.raises(module.ProvisionError, match="stop"):
            memos.provision("http://127.0.0.1:5230")
    assert used


def test_env_files_are_created_owner_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    modes: list[int] = []
    real_open = os.open

    def spy(path: Any, flags: int, mode: int = 0o777) -> int:
        modes.append(mode)
        return real_open(path, flags, mode)

    monkeypatch.setattr(local_secrets.os, "open", spy)
    target = tmp_path / ".secrets" / "x.env"
    local_secrets.write_env_file(target, {"B": "2", "A": "1"})
    assert modes == [0o600]
    assert target.read_text(encoding="utf-8") == "A=1\nB=2\n"
    if sys.platform != "win32":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_an_existing_env_file_is_tightened_before_it_is_rewritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "x.env"
    target.write_text("OLD=1\n", encoding="utf-8")
    chmods: list[int] = []
    monkeypatch.setattr(
        local_secrets.os, "chmod", lambda _path, mode: chmods.append(mode)
    )
    local_secrets.write_env_file(target, {"NEW": "2"})
    assert chmods == [0o600]
    assert target.read_text(encoding="utf-8") == "NEW=2\n"


def test_gitea_provision_creates_nothing_in_a_container_that_has_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, ...]] = []

    def cli(container: str, *args: str) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        listing = (
            "ID   Username Email IsActive IsAdmin 2FA  Type\n"
            "1    someone  a@b   true     true    false local\n"
        )
        return subprocess.CompletedProcess([], 0, listing, "")

    monkeypatch.setattr(gitea, "_gitea_cli", cli)
    with pytest.raises(gitea.ProvisionError, match="already has users"):
        gitea.provision("http://127.0.0.1:3000", "abl-gitea")
    assert calls == [("admin", "user", "list")]


def test_gitea_provision_accepts_an_empty_user_listing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    header_only = "ID   Username Email IsActive IsAdmin 2FA  Type\n"
    monkeypatch.setattr(
        gitea,
        "_gitea_cli",
        lambda _c, *_a: subprocess.CompletedProcess([], 0, header_only, ""),
    )
    gitea._check_container_is_empty("abl-gitea")


@pytest.mark.parametrize(
    "module", [gitea, memos, langflow], ids=["gitea", "memos", "langflow"]
)
def test_provision_scripts_write_tokens_with_the_owner_only_writer(module: Any) -> None:
    assert module.write_env_file is local_secrets.write_env_file


def _docker_port(stdout: str, code: int = 0) -> Any:
    def run(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        assert command[:2] == ["docker", "port"]
        return subprocess.CompletedProcess(command, code, stdout, "")

    return run


@pytest.mark.parametrize(
    ("published", "url"),
    [
        ("127.0.0.1:3001\n", "http://127.0.0.1:3000"),  # another instance
        ("", "http://127.0.0.1:3000"),  # port not published
        ("0.0.0.0:3000\n", "http://127.0.0.1:3000"),  # not loopback-only
    ],
)
def test_gitea_provision_refuses_a_container_that_is_not_the_url(
    published: str, url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review round 2, blocker 5: an admin must never be created in a container
    # other than the instance the URL reaches.
    created: list[tuple[str, ...]] = []
    header_only = "ID   Username Email IsActive IsAdmin 2FA  Type\n"

    def cli(_container: str, *args: str) -> subprocess.CompletedProcess[str]:
        created.append(args)
        return subprocess.CompletedProcess([], 0, header_only, "")

    monkeypatch.setattr(gitea, "_gitea_cli", cli)
    monkeypatch.setattr(gitea.subprocess, "run", _docker_port(published))
    with pytest.raises(gitea.ProvisionError, match="same instance"):
        gitea.provision(url, "abl-gitea")
    assert created == [("admin", "user", "list")]


@pytest.mark.parametrize("url", ["http://127.0.0.1:3000", "http://localhost:3000"])
def test_gitea_provision_accepts_the_matching_published_port(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gitea.subprocess, "run", _docker_port("127.0.0.1:3000\n"))
    gitea._check_same_instance("abl-gitea", url)


@pytest.mark.parametrize(
    ("published", "url"),
    [
        ("127.0.0.1:7861\n", "http://127.0.0.1:7860"),  # another instance
        ("", "http://127.0.0.1:7860"),  # port not published
        ("0.0.0.0:7860\n", "http://127.0.0.1:7860"),  # not loopback-only
    ],
)
def test_langflow_provision_refuses_a_container_that_is_not_the_url(
    published: str, url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(langflow.subprocess, "run", _docker_port(published))
    with pytest.raises(langflow.ProvisionError, match="same instance"):
        langflow._check_same_instance("abl-langflow", url)


def test_langflow_provision_accepts_the_matching_published_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(langflow.subprocess, "run", _docker_port("127.0.0.1:7860\n"))
    langflow._check_same_instance("abl-langflow", "http://127.0.0.1:7860")


def test_langflow_provision_rejects_localhost_against_an_ip_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Review round 3, blocker 5: a "localhost" URL could resolve to ::1 while
    # Docker binds 127.0.0.1, so it must not pass as the same instance.
    monkeypatch.setattr(langflow.subprocess, "run", _docker_port("127.0.0.1:7860\n"))
    with pytest.raises(langflow.ProvisionError, match="same instance"):
        langflow._check_same_instance("abl-langflow", "http://localhost:7860")


def test_langflow_action_slug_matches_the_scenario_tool_names() -> None:
    # The scenario calls these MCP tools by fixed name; they must equal the
    # slug Langflow derives from each flow name, or the probe hits nothing.
    for _user, flow_name, action, *_rest in langflow.USERS:
        assert langflow.action_slug(flow_name) == action

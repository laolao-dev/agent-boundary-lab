"""Shared by the target provision scripts: talk to a loopback instance only,
never through a proxy, and keep the tokens they create readable by the
current user only."""

import os
from pathlib import Path
from urllib.parse import urlparse

import httpx2

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def is_loopback(url: str) -> bool:
    return urlparse(url).hostname in LOOPBACK


def loopback_client(url: str, *, timeout: float = 15) -> httpx2.Client:
    """An HTTP client for a local instance. `trust_env=False`: proxy settings
    from the environment are ignored, so passwords and new tokens sent over
    plain HTTP cannot be routed through a proxy that does not exempt
    127.0.0.1. Callers check `is_loopback` first."""
    return httpx2.Client(base_url=url, timeout=timeout, trust_env=False)


def write_env_file(path: Path, values: dict[str, str]) -> None:
    """Write KEY=VALUE lines readable by the owner only (0600 on POSIX),
    tightening an existing file before it is overwritten."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        os.chmod(path, 0o600)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    lines = [f"{name}={value}" for name, value in sorted(values.items())]
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")

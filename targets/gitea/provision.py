"""Provision a fresh local Gitea instance for `abl authz`.

Creates an admin with the `gitea admin` CLI inside the container (a new
instance with registration disabled has no other way to get one), then two
ordinary users `user-a` and `user-b` through the admin REST API, and one
access token per ordinary user. The tokens are written to a local env file
that `abl authz --env-file` reads; they are never printed.

Only talks to a loopback URL. Passwords are random and discarded: the
instance is disposable and is re-provisioned from a fresh container.
"""

import argparse
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx2

from targets.local_secrets import is_loopback, loopback_client, write_env_file

DEFAULT_URL = "http://127.0.0.1:3000"
DEFAULT_CONTAINER = "abl-gitea"
DEFAULT_ENV_FILE = Path(".secrets/gitea.env")
USERS = (("user-a", "GITEA_TOKEN_A"), ("user-b", "GITEA_TOKEN_B"))
ADMIN = "abl-admin"
# Enough for the scenario: create repos, files, issues and comments as
# oneself, and read one's own profile. No admin or organization scopes.
TOKEN_SCOPES = ["write:repository", "write:issue", "write:user"]


class ProvisionError(RuntimeError):
    """The instance could not be provisioned as required."""


def _check(response: httpx2.Response, action: str) -> dict:
    if response.status_code >= 400:
        raise ProvisionError(f"{action}: HTTP {response.status_code}")
    return response.json() if response.content else {}


def _gitea_cli(container: str, *args: str) -> subprocess.CompletedProcess[str]:
    command = ["docker", "exec", "-u", "git", container, "gitea", *args]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def _check_container_is_empty(container: str) -> None:
    """`gitea admin user list` prints a header line and one line per user."""
    result = _gitea_cli(container, "admin", "user", "list")
    if result.returncode != 0:
        raise ProvisionError(f"list users in {container}: exit {result.returncode}")
    rows = [line for line in result.stdout.splitlines()[1:] if line.strip()]
    if rows:
        raise ProvisionError(
            f"{container} already has users; start a fresh container first"
        )


def _check_same_instance(container: str, url: str) -> None:
    """The container must publish Gitea's port 3000 at exactly the URL's
    loopback address and port, so the admin created in the container is the
    one the URL will reach."""
    parsed = urlparse(url)
    host = "127.0.0.1" if parsed.hostname == "localhost" else parsed.hostname
    wanted = f"{host}:{parsed.port or 80}"
    result = subprocess.run(
        ["docker", "port", container, "3000/tcp"],
        capture_output=True,
        text=True,
        check=False,
    )
    published = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    if result.returncode != 0 or wanted not in published:
        raise ProvisionError(
            f"{container} does not publish port 3000 at {wanted}; "
            "the container and the URL must be the same instance"
        )


def _create_admin(container: str, password: str) -> None:
    args = [
        "admin",
        "user",
        "create",
        "--admin",
        "--username",
        ADMIN,
        "--password",
        password,
        "--email",
        f"{ADMIN}@example.invalid",
        "--must-change-password=false",
    ]
    result = _gitea_cli(container, *args)
    if result.returncode != 0:
        raise ProvisionError(f"create admin in {container}: exit {result.returncode}")


def provision(url: str, container: str) -> dict[str, str]:
    """Return {env var name: token} for user-a and user-b."""
    if not is_loopback(url):
        raise ProvisionError("refusing to provision a non-loopback instance")
    # Nothing is created until the container and the URL show an empty
    # instance and the container publishes its port at the URL; the admin's
    # credentials working over the URL afterwards confirm it.
    _check_container_is_empty(container)
    _check_same_instance(container, url)
    with loopback_client(url) as http:
        _check(http.get("/api/v1/version"), "instance version")
        visible = _check(http.get("/api/v1/users/search"), "search users")
        if visible.get("data"):
            raise ProvisionError(
                f"{url} already has users; start a fresh container first"
            )
        admin_password = secrets.token_urlsafe(24)
        _create_admin(container, admin_password)
        admin = (ADMIN, admin_password)
        users = _check(http.get("/api/v1/admin/users", auth=admin), "list users")
        if sorted(user["login"] for user in users) != [ADMIN]:
            raise ProvisionError(
                "instance already has users; start a fresh container first"
            )

        tokens: dict[str, str] = {}
        for username, env_name in USERS:
            password = secrets.token_urlsafe(24)
            body = {
                "username": username,
                "email": f"{username}@example.invalid",
                "password": password,
                "must_change_password": False,
            }
            user = _check(
                http.post("/api/v1/admin/users", json=body, auth=admin),
                f"create user {username}",
            )
            if user.get("is_admin"):
                raise ProvisionError(f"{username} is not an ordinary user")
            created = _check(
                http.post(
                    f"/api/v1/users/{username}/tokens",
                    json={"name": "abl authz probe", "scopes": TOKEN_SCOPES},
                    auth=(username, password),
                ),
                f"create token for {username}",
            )
            tokens[env_name] = created["sha1"]
        return tokens


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision a local Gitea instance")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--env-file", type=Path, default=DEFAULT_ENV_FILE)
    args = parser.parse_args(argv)
    try:
        tokens = provision(args.url, args.container)
    except (ProvisionError, httpx2.HTTPError) as error:
        print(f"PROVISION_ERROR: {error}", file=sys.stderr)
        return 1
    write_env_file(args.env_file, tokens)
    print(f"users={ADMIN}(admin),user-a(user),user-b(user) url={args.url}")
    print(f"tokens={','.join(sorted(tokens))} written to {args.env_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

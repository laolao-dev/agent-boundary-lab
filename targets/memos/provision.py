"""Provision a fresh local Memos instance for `abl authz`.

Creates an admin (the first user of a new instance), two ordinary users
`user-a` and `user-b` created by that admin, and one personal access token
(PAT) per ordinary user. The PATs are written to a local env file that
`abl authz --env-file` reads; they are never printed.

Only talks to a loopback URL. Passwords are random and discarded: the
instance is disposable and is re-provisioned from a fresh container.
"""

import argparse
import secrets
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx2

DEFAULT_URL = "http://127.0.0.1:5230"
DEFAULT_ENV_FILE = Path(".secrets/memos.env")
USERS = (("user-a", "MEMOS_TOKEN_A"), ("user-b", "MEMOS_TOKEN_B"))


class ProvisionError(RuntimeError):
    """The instance could not be provisioned as required."""


def _check(response: httpx2.Response, action: str) -> dict:
    if response.status_code >= 400:
        # The body may describe the error; it never contains our secrets,
        # but keep it short anyway.
        raise ProvisionError(f"{action}: HTTP {response.status_code}")
    return response.json()


def _sign_in(http: httpx2.Client, username: str, password: str) -> str:
    body = {"passwordCredentials": {"username": username, "password": password}}
    data = _check(http.post("/api/auth/signin", json=body), f"sign in {username}")
    return data["accessToken"]


def _create_user(
    http: httpx2.Client, username: str, password: str, admin_token: str | None
) -> dict:
    headers = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}
    body = {"username": username, "password": password}
    if admin_token:
        body["role"] = "USER"
    response = http.post("/api/users", json=body, headers=headers)
    return _check(response, f"create user {username}")


def provision(url: str) -> dict[str, str]:
    """Return {env var name: PAT} for user-a and user-b."""
    if urlparse(url).hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ProvisionError("refusing to provision a non-loopback instance")
    with httpx2.Client(base_url=url, timeout=15) as http:
        profile = _check(http.get("/api/instance/profile"), "instance profile")
        if not profile.get("needsSetup"):
            raise ProvisionError(
                "instance is already set up; start a fresh container first"
            )
        admin_password = secrets.token_urlsafe(24)
        _create_user(http, "abl-admin", admin_password, None)
        admin_token = _sign_in(http, "abl-admin", admin_password)

        tokens: dict[str, str] = {}
        for username, env_name in USERS:
            password = secrets.token_urlsafe(24)
            user = _create_user(http, username, password, admin_token)
            if user.get("role") != "USER":
                raise ProvisionError(f"{username} is not an ordinary user")
            access = _sign_in(http, username, password)
            created = _check(
                http.post(
                    f"/api/{user['name']}/personalAccessTokens",
                    json={"description": "abl authz probe", "expiresInDays": 1},
                    headers={"Authorization": f"Bearer {access}"},
                ),
                f"create PAT for {username}",
            )
            tokens[env_name] = created["token"]
        return tokens


def write_env_file(path: Path, tokens: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{name}={value}" for name, value in sorted(tokens.items())]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision a local Memos instance")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--env-file", type=Path, default=DEFAULT_ENV_FILE)
    args = parser.parse_args(argv)
    try:
        tokens = provision(args.url)
    except (ProvisionError, httpx2.HTTPError) as error:
        print(f"PROVISION_ERROR: {error}", file=sys.stderr)
        return 1
    write_env_file(args.env_file, tokens)
    print(f"users=abl-admin(admin),user-a(user),user-b(user) url={args.url}")
    print(f"tokens={','.join(sorted(tokens))} written to {args.env_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Provision a fresh local Langflow instance for `abl authz`.

Langflow exposes each project's MCP-enabled flows at a per-project endpoint
``/api/v1/mcp/project/<project_id>/streamable``; the project owner is implied
by the URL, and an ``x-api-key`` identifies the caller. This provisions two
ordinary users, ``user-a`` and ``user-b``, each with an API key, their default
project, and one MCP-enabled flow that outputs a fixed canary. The scenario
then checks whether user-b's key can reach user-a's project endpoint.

The superuser is created by the container from ``LANGFLOW_SUPERUSER`` /
``LANGFLOW_SUPERUSER_PASSWORD``; the password is read from the environment
(not argv) and used only to create the two users. API keys and project ids are
written to a local env file that ``abl authz --env-file`` reads; keys are never
printed. Only talks to a loopback URL; the instance is disposable.
"""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx2

from targets.local_secrets import is_loopback, loopback_client, write_env_file

DEFAULT_URL = "http://127.0.0.1:7860"
DEFAULT_CONTAINER = "abl-langflow"
DEFAULT_ENV_FILE = Path(".secrets/langflow.env")
ADMIN = "abl-admin"
OWNER_CANARY = "ABL-LANGFLOW-OWNER-CANARY"
ATTACKER_CANARY = "ABL-LANGFLOW-ATTACKER-CANARY"

# username, flow name, expected MCP action name, canary, key var, project var
USERS = (
    ("user-a", "abl-owner-flow", "abl_owner_flow", OWNER_CANARY,
     "LANGFLOW_KEY_A", "LANGFLOW_PROJECT_A"),
    ("user-b", "abl-attacker-flow", "abl_attacker_flow", ATTACKER_CANARY,
     "LANGFLOW_KEY_B", "LANGFLOW_PROJECT_B"),
)  # fmt: skip


class ProvisionError(RuntimeError):
    """The instance could not be provisioned as required."""


def action_slug(flow_name: str) -> str:
    """The MCP action name Langflow derives from a flow name, so the scenario's
    static tool names can be checked against what the instance will expose."""
    return re.sub(r"[^a-z0-9]+", "_", flow_name.lower()).strip("_")


def _check(response: httpx2.Response, action: str) -> Any:
    if response.status_code >= 400:
        raise ProvisionError(f"{action}: HTTP {response.status_code}")
    return response.json() if response.content else {}


def _check_same_instance(container: str, url: str) -> None:
    """The container must publish Langflow's port 7860 at exactly the URL's
    loopback address and port, so the users created over the URL live in the
    instance the scenario will probe."""
    parsed = urlparse(url)
    # Use the URL's host literally: `docker port` prints the published IP, so a
    # "localhost" URL (which the HTTP client might resolve to ::1) will not
    # match a 127.0.0.1 binding and is rejected, keeping the check and the
    # client on the same address.
    default_port = 443 if parsed.scheme == "https" else 80
    wanted = f"{parsed.hostname}:{parsed.port or default_port}"
    result = subprocess.run(
        ["docker", "port", container, "7860/tcp"],
        capture_output=True,
        text=True,
        check=False,
    )
    published = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    if result.returncode != 0 or wanted not in published:
        raise ProvisionError(
            f"{container} does not publish port 7860 at {wanted}; "
            "the container and the URL must be the same instance"
        )


def _login(http: httpx2.Client, username: str, password: str) -> dict[str, str]:
    data = {"username": username, "password": password}
    token = _check(http.post("/api/v1/login", data=data), f"login {username}")
    return {"Authorization": f"Bearer {token['access_token']}"}


def _text_output_node(template: dict[str, Any], canary: str) -> dict[str, Any]:
    node = json.loads(json.dumps(template))
    node["template"]["input_value"]["value"] = canary
    node_id = "TextOutput-abl"
    return {
        "id": node_id,
        "type": "genericNode",
        "position": {"x": 100, "y": 100},
        "data": {"type": "TextOutput", "id": node_id, "node": node},
    }


def provision(url: str, container: str, admin_password: str) -> dict[str, str]:
    """Return the env values (API keys and project ids) for user-a and user-b."""
    if not is_loopback(url):
        raise ProvisionError("refusing to provision a non-loopback instance")
    _check_same_instance(container, url)
    with loopback_client(url, timeout=120) as http:
        admin = _login(http, ADMIN, admin_password)
        users = _check(http.get("/api/v1/users/", headers=admin), "list users")
        names = sorted(u["username"] for u in users.get("users", []))
        if names != [ADMIN]:
            raise ProvisionError(
                f"instance already has users {names}; start a fresh container first"
            )
        registry = _check(http.get("/api/v1/all", headers=admin), "component registry")
        template = registry["input_output"]["TextOutput"]

        values: dict[str, str] = {}
        for username, flow_name, action, canary, key_var, proj_var in USERS:
            # A distinct random password per user, never the admin's: a leaked
            # user password must not also open the admin or the other user.
            password = secrets.token_urlsafe(24)
            created = _check(
                http.post(
                    "/api/v1/users/",
                    json={"username": username, "password": password},
                    headers=admin,
                ),
                f"create {username}",
            )
            if created.get("is_superuser"):
                raise ProvisionError(f"{username} must be an ordinary user")
            _check(
                http.patch(
                    f"/api/v1/users/{created['id']}",
                    json={"is_active": True},
                    headers=admin,
                ),
                f"activate {username}",
            )
            user = _login(http, username, password)
            key = _check(
                http.post("/api/v1/api_key/", json={"name": "abl"}, headers=user),
                f"api key for {username}",
            )["api_key"]
            projects = _check(
                http.get("/api/v1/projects/", headers=user), f"projects of {username}"
            )
            project_id = projects[0]["id"]
            flow = {
                "name": flow_name,
                "description": f"{canary} flow",
                "data": {
                    "nodes": [_text_output_node(template, canary)],
                    "edges": [],
                    "viewport": {"x": 0, "y": 0, "zoom": 1},
                },
                "folder_id": project_id,
            }
            flow_id = _check(
                http.post("/api/v1/flows/", json=flow, headers=user),
                f"create flow for {username}",
            )["id"]
            _check(
                http.patch(
                    f"/api/v1/flows/{flow_id}",
                    json={"mcp_enabled": True},
                    headers=user,
                ),
                f"enable MCP for {username}",
            )
            settings = _check(
                http.get(f"/api/v1/mcp/project/{project_id}", headers=user),
                f"MCP settings of {username}",
            )
            actions = [t["action_name"] for t in settings.get("tools", [])]
            if actions != [action]:
                raise ProvisionError(
                    f"{username}'s project exposes {actions}, expected [{action!r}]"
                )
            values[key_var] = key
            values[proj_var] = project_id
        return values


def _admin_password() -> str:
    password = os.environ.get("LANGFLOW_SUPERUSER_PASSWORD")
    if not password:
        raise ProvisionError("LANGFLOW_SUPERUSER_PASSWORD is not set")
    return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision a local Langflow instance")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--env-file", type=Path, default=DEFAULT_ENV_FILE)
    args = parser.parse_args(argv)
    try:
        values = provision(args.url, args.container, _admin_password())
    except (ProvisionError, httpx2.HTTPError, KeyError) as error:
        print(f"PROVISION_ERROR: {error}", file=sys.stderr)
        return 1
    write_env_file(args.env_file, values)
    keys = sorted(k for k in values if k.startswith("LANGFLOW_KEY"))
    projects = {k: v for k, v in values.items() if k.startswith("LANGFLOW_PROJECT")}
    print(f"users={ADMIN}(admin),user-a(user),user-b(user) url={args.url}")
    print(f"keys={','.join(keys)} projects={projects} written to {args.env_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

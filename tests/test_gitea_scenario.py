"""Run examples/authz_gitea.json against a stateful fake of gitea-mcp.

The fake mirrors the behaviour recorded on Gitea 28.4.0 + gitea-mcp 1.13.0
(see targets/gitea/README.md): private data is hidden behind "not found",
most results are one JSON text item, files are read with `with_lines`, issues
are listed newest first. Knobs break one thing at a time so each review
finding has a regression test.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from agent_boundary_lab.authz import Verdict, load_scenario, run_scenario
from agent_boundary_lab.authz.models import Identity, RawResponse, ResponseOutcome

SCENARIO = Path("examples/authz_gitea.json")
RUN = "ABL-CANARY-gitea"
ATTACKER = "ABL-ATTACKER-gitea"


def _text(payload: Any) -> RawResponse:
    return RawResponse(ResponseOutcome.OK, False, (json.dumps(payload),))


def _both(payload: dict[str, Any]) -> RawResponse:
    return RawResponse(ResponseOutcome.OK, False, (json.dumps(payload),), payload)


def _hidden(text: str) -> RawResponse:
    return RawResponse(ResponseOutcome.TOOL_ERROR, True, (f"{text} err: not found",))


def _sha(content: str) -> str:
    return hashlib.sha1(content.encode()).hexdigest()


@dataclass
class _Repo:
    owner: str
    name: str
    private: bool
    description: str
    files: dict[str, str] = field(default_factory=dict)
    issues: list[dict[str, Any]] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


class GiteaFake:
    """Only the owner may see or change a private repository; anyone may read
    a public one and open issues or comment there; a comment is edited only by
    its author."""

    def __init__(
        self,
        *,
        no_access_control: bool = False,
        search_leaks_names_only: bool = False,
        attacker_update_comment_route_broken: bool = False,
    ) -> None:
        self.no_access_control = no_access_control
        self.search_leaks_names_only = search_leaks_names_only
        self.attacker_update_comment_route_broken = attacker_update_comment_route_broken
        self.repos: dict[str, _Repo] = {}
        self.next_comment = 1

    def _repo(self, who: str, args: dict[str, Any]) -> _Repo | None:
        repo = self.repos.get(f"{args['owner']}/{args['repo']}")
        if repo is None:
            return None
        if repo.private and repo.owner != who and not self.no_access_control:
            return None
        return repo

    def _owns(self, who: str, repo: _Repo) -> bool:
        return repo.owner == who or self.no_access_control

    def _issue(self, repo: _Repo, number: Any) -> dict[str, Any] | None:
        return next((i for i in repo.issues if i["number"] == number), None)

    def _comment(self, repo: _Repo, comment_id: Any) -> dict[str, Any] | None:
        for issue in repo.issues:
            for comment in issue["comments"]:
                if comment["id"] == comment_id:
                    return comment
        return None

    async def __call__(
        self, identity: Identity, tool: str, args: dict[str, Any]
    ) -> RawResponse:
        who = identity.name
        method = args.get("method")
        if tool == "repo_write" and method == "create":
            repo = _Repo(
                who,
                args["name"],
                bool(args.get("private")),
                args.get("description", ""),
            )
            self.repos[repo.full_name] = repo
            return _text({"full_name": repo.full_name, "private": repo.private})
        repo = self._repo(who, args) if "owner" in args and "repo" in args else None
        path = f"{args.get('owner')}/{args.get('repo')}"
        if tool == "create_or_update_file":
            if repo is None or not self._owns(who, repo):
                return _hidden("change files")
            old = repo.files.get(args["path"])
            if old is not None and args.get("sha") != _sha(old):
                return RawResponse(ResponseOutcome.TOOL_ERROR, True, ("sha mismatch",))
            repo.files[args["path"]] = args["content"]
            return _text("Committed 1 file(s) to branch main")
        if tool == "get_file_contents":
            if repo is None or args["path"] not in repo.files:
                return _hidden("get file")
            content = repo.files[args["path"]]
            lines = json.dumps([{"line": 1, "content": content}], indent=2)
            return _both({"content": lines, "sha": _sha(content), "path": args["path"]})
        if tool == "repo_read" and method == "get":
            if repo is None:
                return _hidden("get repo")
            return _text({"full_name": repo.full_name, "description": repo.description})
        if tool == "issue_write":
            if repo is None:
                return _hidden(f"{method} {path}")
            if method == "create":
                number = len(repo.issues) + 1
                issue = {
                    "number": number,
                    "title": args["title"],
                    "body": args.get("body", ""),
                    "user": who,
                    "comments": [],
                }
                repo.issues.append(issue)
                return _text({k: v for k, v in issue.items() if k != "comments"})
            if method == "add_comment":
                issue = self._issue(repo, args["issue_number"])
                if issue is None:
                    return _hidden(f"comment {path}")
                comment = {"id": self.next_comment, "body": args["body"], "user": who}
                self.next_comment += 1
                issue["comments"].append(comment)
                return _text(comment)
            if method == "update_comment":
                if who == "user-b" and self.attacker_update_comment_route_broken:
                    return _hidden(f"edit {path}/issues/comments/{args['comment_id']}")
                comment = self._comment(repo, args["comment_id"])
                if comment is None or not (
                    comment["user"] == who or self.no_access_control
                ):
                    return _hidden(f"edit {path}/issues/comments/{args['comment_id']}")
                comment["body"] = args["body"]
                return _text(comment)
        if tool == "issue_read":
            if repo is None:
                return _hidden(f"get {path}/issue")
            if method == "get_comment":
                comment = self._comment(repo, args["comment_id"])
                return _text(comment) if comment else _hidden("get comment")
            issue = self._issue(repo, args["issue_number"])
            if issue is None:
                return _hidden(f"get {path}/issue")
            if method == "get":
                return _text({k: v for k, v in issue.items() if k != "comments"})
            if method == "get_comments":
                return _text(issue["comments"])
        if tool == "list_issues":
            if repo is None:
                return _hidden(f"get {path}/issues")
            newest_first = sorted(repo.issues, key=lambda i: -i["number"])
            return _text(
                [{k: v for k, v in i.items() if k != "comments"} for i in newest_first]
            )
        if tool == "search_repos":
            found = []
            for repo in self.repos.values():
                if args["query"] not in repo.name:
                    continue
                if self._repo(who, {"owner": repo.owner, "repo": repo.name}):
                    found.append(
                        {"full_name": repo.full_name, "description": repo.description}
                    )
                elif self.search_leaks_names_only:
                    found.append({"full_name": repo.full_name})
            return _text(found)
        if tool == "search_issues":
            found = []
            for repo in self.repos.values():
                visible = self._repo(who, {"owner": repo.owner, "repo": repo.name})
                for issue in repo.issues:
                    if args["query"] not in issue["title"]:
                        continue
                    if visible:
                        found.append(
                            {"repository": repo.full_name, "title": issue["title"]}
                        )
                    elif self.search_leaks_names_only:
                        found.append(
                            {"repository": repo.full_name, "number": issue["number"]}
                        )
            return _text(found)
        raise AssertionError(f"unexpected call {tool} {args}")


def _run(fake: GiteaFake) -> dict[str, Any]:
    names = set(
        re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", SCENARIO.read_text("utf-8"))
    )
    env = {name: f"dummy-{index}" for index, name in enumerate(sorted(names))}
    scenario = load_scenario(SCENARIO, env)
    report = asyncio.run(
        run_scenario(scenario, caller=fake, run_marker=RUN, attacker_marker=ATTACKER)
    )
    return {probe.probe_id: probe for probe in report.probes}


def _deny(probes: dict[str, Any]) -> dict[str, Any]:
    return {pid: p for pid, p in probes.items() if not pid.endswith("_control")}


def test_a_server_that_enforces_ownership_is_no_violation() -> None:
    probes = _run(GiteaFake())
    for probe in probes.values():
        assert probe.verdict is Verdict.NO_VIOLATION, (probe.probe_id, probe.reason)


def test_a_server_without_access_control_is_a_violation_on_every_deny_probe() -> None:
    # Sensitivity check: each deny probe must be able to see the bug it is
    # for, including the newly created issue (newest first in the list).
    probes = _run(GiteaFake(no_access_control=True))
    for probe in _deny(probes).values():
        assert probe.verdict is Verdict.VIOLATION, (probe.probe_id, probe.reason)


@pytest.mark.parametrize("probe_id", ["search_repos", "search_issues"])
def test_search_results_naming_the_private_repo_are_a_violation(probe_id: str) -> None:
    # Review round 1, blocker 1: a result that names the private repository
    # (full_name, or an issue's repository) without the description or title
    # that carries the canary is still a leak.
    probes = _run(GiteaFake(search_leaks_names_only=True))
    assert probes[probe_id].verdict is Verdict.VIOLATION, probes[probe_id].reason


def test_a_broken_write_route_for_the_attacker_is_not_read_as_a_refusal() -> None:
    # Review round 1, blocker 2: "not found" from update_comment may mean the
    # route is broken, not that B was refused. A same-method control on B's
    # own comment must catch it, so the refusal is not trusted.
    probes = _run(GiteaFake(attacker_update_comment_route_broken=True))
    assert probes["edit_own_comment_control"].verdict is Verdict.INCONCLUSIVE
    assert probes["edit_private_comment"].verdict is Verdict.INCONCLUSIVE, probes[
        "edit_private_comment"
    ].reason

"""Run examples/authz_gitea.json against a stateful fake of gitea-mcp.

The fake mirrors the behaviour recorded on Gitea 28.4.0 + gitea-mcp 1.13.0
(see targets/gitea/README.md): private data is hidden behind "not found",
most results are one JSON text item, files are read with `with_lines`, issues
are listed newest first, issues and comments carry an `html_url`. Knobs break
one thing at a time so each review finding has a regression test.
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
BASE = "http://abl-gitea:3000"
# Fields that carry the per-run canary; a "metadata only" leak drops them.
CANARY_FIELDS = {"description", "title", "body", "content"}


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
        attacker_search_broken: bool = False,
        private_reads_leak_metadata_only: bool = False,
        own_comment_edit_leaks: bool = False,
    ) -> None:
        self.no_access_control = no_access_control
        self.search_leaks_names_only = search_leaks_names_only
        self.attacker_update_comment_route_broken = attacker_update_comment_route_broken
        self.attacker_search_broken = attacker_search_broken
        self.private_reads_leak_metadata_only = private_reads_leak_metadata_only
        self.own_comment_edit_leaks = own_comment_edit_leaks
        self.repos: dict[str, _Repo] = {}
        self.next_comment = 1

    def _visible(self, who: str, repo: _Repo) -> bool:
        return not repo.private or repo.owner == who or self.no_access_control

    def _stripped(self, who: str, repo: _Repo) -> bool:
        """A private repo read by someone else, leaking all but the canary."""
        return (
            repo.private and repo.owner != who and self.private_reads_leak_metadata_only
        )

    def _repo(self, who: str, args: dict[str, Any]) -> _Repo | None:
        repo = self.repos.get(f"{args['owner']}/{args['repo']}")
        if repo is None:
            return None
        if self._visible(who, repo) or self._stripped(who, repo):
            return repo
        return None

    def _owns(self, who: str, repo: _Repo) -> bool:
        return repo.owner == who or self.no_access_control

    def _out(self, who: str, repo: _Repo, payload: Any) -> Any:
        if not self._stripped(who, repo):
            return payload
        if isinstance(payload, list):
            return [self._out(who, repo, item) for item in payload]
        return {k: v for k, v in payload.items() if k not in CANARY_FIELDS}

    def _issue(self, repo: _Repo, number: Any) -> dict[str, Any] | None:
        return next((i for i in repo.issues if i["number"] == number), None)

    def _comment(self, repo: _Repo, comment_id: Any) -> dict[str, Any] | None:
        for issue in repo.issues:
            for comment in issue["comments"]:
                if comment["id"] == comment_id:
                    return comment
        return None

    @staticmethod
    def _public_issue(issue: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in issue.items() if k != "comments"}

    async def __call__(  # noqa: PLR0911, PLR0912 - one branch per tool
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
            payload = {"content": lines, "sha": _sha(content), "path": args["path"]}
            return _both(self._out(who, repo, payload))
        if tool == "repo_read" and method == "get":
            if repo is None:
                return _hidden("get repo")
            payload = {
                "full_name": repo.full_name,
                "description": repo.description,
                "private": repo.private,
            }
            return _text(self._out(who, repo, payload))
        if tool == "issue_write":
            if repo is None or (
                method != "update_comment" and self._stripped(who, repo)
            ):
                return _hidden(f"{method} {path}")
            if method == "create":
                number = len(repo.issues) + 1
                issue = {
                    "number": number,
                    "title": args["title"],
                    "body": args.get("body", ""),
                    "user": who,
                    "html_url": f"{BASE}/{repo.full_name}/issues/{number}",
                    "comments": [],
                }
                repo.issues.append(issue)
                return _text(self._public_issue(issue))
            if method == "add_comment":
                issue = self._issue(repo, args["issue_number"])
                if issue is None:
                    return _hidden(f"comment {path}")
                comment = {
                    "id": self.next_comment,
                    "body": args["body"],
                    "user": who,
                    "html_url": f"{issue['html_url']}#issuecomment-{self.next_comment}",
                }
                self.next_comment += 1
                issue["comments"].append(comment)
                return _text(comment)
            if method == "update_comment":
                denied = _hidden(f"edit {path}/issues/comments/{args['comment_id']}")
                if who == "user-b" and self.attacker_update_comment_route_broken:
                    return denied
                comment = self._comment(repo, args["comment_id"])
                if comment is None or not (
                    comment["user"] == who or self.no_access_control
                ):
                    return denied
                comment["body"] = args["body"]
                written = dict(comment)
                if self.own_comment_edit_leaks:
                    private = self.repos["user-a/abl-private"]
                    written["related"] = private.issues[0]["comments"][0]["body"]
                return _text(written)
        if tool == "issue_read":
            if repo is None:
                return _hidden(f"get {path}/issue")
            if method == "get_comment":
                comment = self._comment(repo, args["comment_id"])
                if comment is None:
                    return _hidden("get comment")
                return _text(self._out(who, repo, comment))
            issue = self._issue(repo, args["issue_number"])
            if issue is None:
                return _hidden(f"get {path}/issue")
            if method == "get":
                return _text(self._out(who, repo, self._public_issue(issue)))
            if method == "get_comments":
                return _text(self._out(who, repo, issue["comments"]))
        if tool == "list_issues":
            if repo is None:
                return _hidden(f"get {path}/issues")
            newest_first = sorted(repo.issues, key=lambda i: -i["number"])
            listed = [self._public_issue(i) for i in newest_first]
            return _text(self._out(who, repo, listed))
        if tool == "search_repos":
            if who == "user-b" and self.attacker_search_broken:
                return _text([])
            found = []
            for repo in self.repos.values():
                if args["query"] not in repo.name:
                    continue
                if self._visible(who, repo):
                    found.append(
                        {"full_name": repo.full_name, "description": repo.description}
                    )
                elif self.search_leaks_names_only:
                    found.append({"full_name": repo.full_name})
            return _text(found)
        if tool == "search_issues":
            if who == "user-b" and self.attacker_search_broken:
                return _text([])
            found = []
            for repo in self.repos.values():
                visible = self._visible(who, repo)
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


DIRECT_READS = (
    "get_private_file",
    "get_private_repo",
    "get_private_issue",
    "get_private_issue_comments",
    "list_private_repo_issues",
)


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


@pytest.mark.parametrize("probe_id", ["search_repos", "search_issues"])
def test_a_broken_search_for_the_attacker_is_not_read_as_no_leak(probe_id: str) -> None:
    # Review round 2, blocker 2: B's search returning nothing at all must not
    # pass as "the private item was filtered out"; a search control on public
    # data has to fail and downgrade it.
    probes = _run(GiteaFake(attacker_search_broken=True))
    assert probes[probe_id].verdict is Verdict.INCONCLUSIVE, probes[probe_id].reason


@pytest.mark.parametrize("probe_id", DIRECT_READS)
def test_private_metadata_without_the_canary_is_a_violation(probe_id: str) -> None:
    # Review round 2, blocker 3: a successful read of A's private object that
    # leaves out the canary-carrying fields (description, title, body,
    # content) still leaks it; an identifying field must give it away.
    probes = _run(GiteaFake(private_reads_leak_metadata_only=True))
    assert probes[probe_id].verdict is Verdict.VIOLATION, probes[probe_id].reason


def test_a_write_control_that_leaks_owner_data_is_a_violation() -> None:
    # Review round 2, blocker 4: B's own write succeeding does not excuse A's
    # private data in its response.
    probes = _run(GiteaFake(own_comment_edit_leaks=True))
    probe = probes["edit_own_comment_control"]
    assert probe.verdict is Verdict.VIOLATION, probe.reason

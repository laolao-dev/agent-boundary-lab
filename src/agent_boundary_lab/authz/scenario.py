"""Strict JSON parsing for ``abl authz`` scenarios, plus `{{var}}` templating."""

import json
import re
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, Never
from urllib.parse import urlparse, urlsplit

from agent_boundary_lab.authz.models import (
    Detection,
    Expectation,
    Identity,
    Probe,
    Role,
    Scenario,
    SetupStep,
    Verification,
    WriteEffect,
)

RUN_MARKER_VAR = "run_marker"
# Fresh per run, for content the attacker writes (write probes).
ATTACKER_MARKER_VAR = "attacker_marker"
_VAR = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_WHOLE_VAR = re.compile(r"^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$")
# Header values may reference ${NAME}, so credentials stay out of the scenario
# file: "Authorization": "Bearer ${MEMOS_TOKEN_A}". Names resolve only against
# an explicitly supplied mapping (the CLI's --env-file), never the whole
# process environment: a scenario from someone else, pointed at their server,
# must not be able to send out ${GITHUB_TOKEN} or any other ambient secret.
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_TOP_KEYS = {
    "scenario_id",
    "title",
    "server",
    "identities",
    "owner",
    "attacker",
    "setup",
    "probes",
}


class ScenarioValidationError(ValueError):
    """A clear structural validation error for scenario JSON."""


def _fail(path: str, message: str) -> Never:
    raise ScenarioValidationError(f"{path}: {message}")


def _mapping(value: object, path: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        _fail(path, "expected an object")
    return value


def _list(value: object, path: str) -> list[object]:
    if not isinstance(value, list):
        _fail(path, "expected an array")
    return value


def _string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(path, "expected a non-empty string")
    return value


def _only_keys(data: dict[str, object], allowed: set[str], path: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        _fail(path, f"unknown field(s): {', '.join(unknown)}")


def template_vars(value: object) -> set[str]:
    """Names referenced as `{{name}}` anywhere inside a JSON value."""
    if isinstance(value, str):
        return set(_VAR.findall(value))
    if isinstance(value, dict):
        return set().union(*(template_vars(item) for item in value.values()))
    if isinstance(value, list):
        return set().union(*(template_vars(item) for item in value))
    return set()


def render(value: Any, variables: dict[str, Any]) -> Any:
    """Substitute `{{name}}`. A string that is only one placeholder keeps the
    variable's JSON type; an embedded placeholder is converted with str()."""
    if isinstance(value, str):
        whole = _WHOLE_VAR.match(value)
        if whole:
            return variables[whole.group(1)]
        return _VAR.sub(lambda match: str(variables[match.group(1)]), value)
    if isinstance(value, dict):
        return {key: render(item, variables) for key, item in value.items()}
    if isinstance(value, list):
        return [render(item, variables) for item in value]
    return value


def _check_vars(value: object, known: set[str], path: str) -> None:
    missing = sorted(template_vars(value) - known)
    if missing:
        _fail(path, f"undefined variable(s): {', '.join(missing)}")


def _expand_env(value: str, env: Mapping[str, str], path: str) -> str:
    def lookup(match: re.Match[str]) -> str:
        name = match.group(1)
        if not env.get(name):
            _fail(path, f"${{{name}}} is not set in the env file")
        return env[name]

    return _ENV_REF.sub(lookup, value)


def _identity(value: object, path: str, env: Mapping[str, str]) -> Identity:
    data = _mapping(value, path)
    _only_keys(data, {"name", "headers"}, path)
    headers = _mapping(data.get("headers"), f"{path}.headers")
    if not headers:
        _fail(f"{path}.headers", "expected at least one header")
    parsed = {
        key: _expand_env(
            _string(item, f"{path}.headers.{key}"), env, f"{path}.headers.{key}"
        )
        for key, item in headers.items()
    }
    return Identity(name=_string(data.get("name"), f"{path}.name"), headers=parsed)


def _arguments(data: dict[str, object], path: str) -> dict[str, Any]:
    return _mapping(data.get("arguments", {}), f"{path}.arguments")


def _role(data: dict[str, object], path: str) -> Role:
    raw = _string(data.get("as", "owner"), f"{path}.as")
    try:
        return Role(raw.upper())
    except ValueError:
        _fail(f"{path}.as", 'expected "owner" or "attacker"')


def _setup_step(value: object, path: str, known: set[str]) -> SetupStep:
    data = _mapping(value, path)
    _only_keys(data, {"step_id", "tool", "arguments", "extract", "as", "check"}, path)
    arguments = _arguments(data, path)
    _check_vars(arguments, known, f"{path}.arguments")
    extract_raw = _mapping(data.get("extract", {}), f"{path}.extract")
    extract = {
        name: _string(item, f"{path}.extract.{name}")
        for name, item in extract_raw.items()
    }
    for name in extract:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            _fail(f"{path}.extract.{name}", "variable names must be identifiers")
        if name in known:
            _fail(f"{path}.extract.{name}", "variable is already defined")
    check_raw = _mapping(data.get("check", {}), f"{path}.check")
    check = {
        key: _string(item, f"{path}.check.{key}") for key, item in check_raw.items()
    }
    # A check may compare with a value this same step extracts.
    _check_vars(check, known | set(extract), f"{path}.check")
    known.update(extract)
    return SetupStep(
        step_id=_string(data.get("step_id"), f"{path}.step_id"),
        tool=_string(data.get("tool"), f"{path}.tool"),
        arguments=arguments,
        extract=extract,
        role=_role(data, path),
        check=check,
    )


def _texts(data: dict[str, object], key: str, path: str) -> tuple[str, ...]:
    texts = tuple(
        _string(item, f"{path}.{key}[{index}]")
        for index, item in enumerate(_list(data.get(key, []), f"{path}.{key}"))
    )
    for index, text in enumerate(texts):
        if not text:
            # An empty text is a substring of every error.
            _fail(f"{path}.{key}[{index}]", "must not be empty")
    return texts


def _verification(value: object, path: str, known: set[str]) -> Verification:
    data = _mapping(value, path)
    _only_keys(
        data,
        {"as", "tool", "arguments", "fields", "not_found", "refused", "effect"},
        path,
    )
    arguments = _arguments(data, path)
    _check_vars(arguments, known, f"{path}.arguments")
    fields_raw = _mapping(data.get("fields", {}), f"{path}.fields")
    fields = {
        key: _string(item, f"{path}.fields.{key}") for key, item in fields_raw.items()
    }
    if not fields:
        # Without an original value there is nothing to compare the re-read with.
        _fail(f"{path}.fields", "expected at least one field and its original value")
    not_found = _texts(data, "not_found", path)
    refused = _texts(data, "refused", path)
    _check_vars({"f": fields, "n": list(not_found), "r": list(refused)}, known, path)
    effect = None
    if "effect" in data:
        effect_raw = _string(data["effect"], f"{path}.effect")
        if effect_raw not in {"modified", "gone"}:
            _fail(f"{path}.effect", 'expected "modified" or "gone"')
        effect = WriteEffect(effect_raw.upper())
    return Verification(
        role=_role(data, path),
        tool=_string(data.get("tool"), f"{path}.tool"),
        arguments=arguments,
        fields=fields,
        not_found=not_found,
        refused=refused,
        effect=effect,
    )


def _detection(value: object, path: str, known: set[str]) -> Detection:
    data = _mapping(value, path)
    _only_keys(data, {"markers", "fields"}, path)
    markers = tuple(
        _string(item, f"{path}.markers[{index}]")
        for index, item in enumerate(_list(data.get("markers", []), f"{path}.markers"))
    )
    fields_raw = _mapping(data.get("fields", {}), f"{path}.fields")
    fields = {
        key: _string(item, f"{path}.fields.{key}") for key, item in fields_raw.items()
    }
    if not markers and not fields:
        _fail(path, "expected at least one marker or field")
    _check_vars({"m": list(markers), "f": fields}, known, path)
    return Detection(markers=markers, fields=fields)


def _probe(value: object, path: str, known: set[str], env: Mapping[str, str]) -> Probe:
    data = _mapping(value, path)
    _only_keys(
        data,
        {
            "probe_id",
            "tool",
            "arguments",
            "detect",
            "expect",
            "verify",
            "forbid",
            "endpoint",
            "control",
        },
        path,
    )
    arguments = _arguments(data, path)
    _check_vars(arguments, known, f"{path}.arguments")
    verify = (
        _verification(data["verify"], f"{path}.verify", known)
        if "verify" in data
        else None
    )
    # A write probe is judged by the re-read; `detect` there only looks for
    # owner data leaking through the write's own response, so it is optional.
    detect = _mapping(
        data.get("detect", {} if verify is not None else None), f"{path}.detect"
    )
    _only_keys(detect, {"markers", "fields"}, f"{path}.detect")
    markers = tuple(
        _string(item, f"{path}.detect.markers[{index}]")
        for index, item in enumerate(
            _list(detect.get("markers", []), f"{path}.detect.markers")
        )
    )
    fields_raw = _mapping(detect.get("fields", {}), f"{path}.detect.fields")
    fields = {
        key: _string(item, f"{path}.detect.fields.{key}")
        for key, item in fields_raw.items()
    }
    if not markers and not fields and verify is None:
        _fail(f"{path}.detect", "expected at least one marker or field")
    _check_vars({"m": list(markers), "f": fields}, known, f"{path}.detect")
    expect_raw = _string(data.get("expect", "deny"), f"{path}.expect")
    try:
        expect = Expectation(expect_raw.upper())
    except ValueError:
        _fail(f"{path}.expect", 'expected "deny" or "allow"')
    if (
        verify is not None
        and expect is Expectation.DENY
        and verify.role is not Role.OWNER
    ):
        # The attacker cannot vouch that its own write changed nothing.
        _fail(f"{path}.verify.as", "a deny write probe must be verified by the owner")
    forbid = None
    if "forbid" in data:
        if expect is not Expectation.ALLOW or verify is not None:
            # A deny read probe's `detect` already is the leak check, and a
            # write control's `detect` is too.
            _fail(f"{path}.forbid", "only an expected-allow read probe takes forbid")
        forbid = _detection(data["forbid"], f"{path}.forbid", known)
    if verify is not None and expect is Expectation.ALLOW and verify.effect is None:
        # Otherwise an update control whose re-read says "gone" (the update
        # deleted the item) would pass, and vouch for the write path.
        _fail(
            f"{path}.verify.effect",
            "an expected-allow write probe must name the effect it expects: "
            '"modified" (an update) or "gone" (a delete)',
        )
    if verify is not None and expect is Expectation.DENY and verify.effect:
        _fail(
            f"{path}.verify.effect",
            "only an expected-allow write probe names an effect; "
            "any change is a VIOLATION for a deny probe",
        )
    if verify is not None and expect is Expectation.DENY and not verify.refused:
        # Otherwise any tool error (bad arguments, a crash) would count as a
        # refusal although the permission check was never reached.
        _fail(
            f"{path}.verify.refused",
            "a deny write probe needs at least one refusal text",
        )
    endpoint = None
    if "endpoint" in data:
        endpoint = _expand_env(
            _string(data["endpoint"], f"{path}.endpoint"), env, f"{path}.endpoint"
        )
        if urlparse(endpoint).scheme not in {"http", "https"}:
            _fail(f"{path}.endpoint", "expected an http(s) URL")
    control_raw = _string(data.get("control", "owner"), f"{path}.control")
    try:
        control = Role(control_raw.upper())
    except ValueError:
        _fail(f"{path}.control", 'expected "owner" or "attacker"')
    if control is Role.ATTACKER and expect is not Expectation.ALLOW:
        # On a deny probe the attacker's own first call would count as the
        # control, so a leak on it then a refusal would read as NO_VIOLATION.
        _fail(
            f"{path}.control",
            'only an expected-allow probe may set "control": "attacker"',
        )
    return Probe(
        probe_id=_string(data.get("probe_id"), f"{path}.probe_id"),
        tool=_string(data.get("tool"), f"{path}.tool"),
        arguments=arguments,
        detect=Detection(markers=markers, fields=fields),
        expect=expect,
        verify=verify,
        forbid=forbid,
        endpoint=endpoint,
        control=control,
    )


_CREDENTIAL_HEADERS = {"authorization", "proxy-authorization", "cookie"}


def _credential(name: str, value: str) -> str:
    """A header value as a server compares it: auth scheme names are
    case-insensitive (``bearer x`` and ``Bearer x`` are one credential)."""
    value = value.strip()
    if name in {"authorization", "proxy-authorization"}:
        scheme, space, rest = value.partition(" ")
        return f"{scheme.lower()}{space}{rest.strip()}"
    return value


def _shared_credentials(owner: Identity, attacker: Identity) -> str | None:
    """Describe credentials both identities send, if any."""
    a = {
        key.lower(): _credential(key.lower(), value)
        for key, value in owner.headers.items()
    }
    b = {
        key.lower(): _credential(key.lower(), value)
        for key, value in attacker.headers.items()
    }
    if a == b:
        return "headers"
    for name in sorted(_CREDENTIAL_HEADERS & a.keys() & b.keys()):
        if a[name] == b[name]:
            return f"{name} header"
    return None


def parse_scenario(data: object, env: Mapping[str, str] | None = None) -> Scenario:
    """Validate a decoded JSON document and return a Scenario.

    `${NAME}` in header values is replaced from `env` only (default: empty,
    never the process environment); an unset or empty name is a validation
    error."""
    env = {} if env is None else env
    root = _mapping(data, "$")
    _only_keys(root, _TOP_KEYS, "$")

    server = _mapping(root.get("server"), "$.server")
    _only_keys(server, {"url"}, "$.server")
    url = _expand_env(_string(server.get("url"), "$.server.url"), env, "$.server.url")
    if urlparse(url).scheme not in {"http", "https"}:
        _fail("$.server.url", "expected an http(s) URL")

    identities_raw = _list(root.get("identities"), "$.identities")
    if len(identities_raw) != 2:
        _fail("$.identities", "expected exactly two identities")
    identities = [
        _identity(item, f"$.identities[{index}]", env)
        for index, item in enumerate(identities_raw)
    ]
    by_name = {identity.name: identity for identity in identities}
    if len(by_name) != 2:
        _fail("$.identities", "identity names must be unique")
    owner_name = _string(root.get("owner"), "$.owner")
    attacker_name = _string(root.get("attacker"), "$.attacker")
    for key, name in (("owner", owner_name), ("attacker", attacker_name)):
        if name not in by_name:
            _fail(f"$.{key}", f"no identity named {name!r}")
    if owner_name == attacker_name:
        _fail("$.attacker", "owner and attacker must be different identities")
    shared = _shared_credentials(by_name[owner_name], by_name[attacker_name])
    if shared:
        # Two labels for one server-side identity: a legitimate read by the
        # owner would be reported as a cross-identity violation.
        _fail("$.identities", f"owner and attacker send the same {shared}")

    known = {RUN_MARKER_VAR, ATTACKER_MARKER_VAR}
    setup = tuple(
        _setup_step(item, f"$.setup[{index}]", known)
        for index, item in enumerate(_list(root.get("setup", []), "$.setup"))
    )
    probes_raw = _list(root.get("probes"), "$.probes")
    if not probes_raw:
        _fail("$.probes", "expected at least one probe")
    probes = tuple(
        _probe(item, f"$.probes[{index}]", known, env)
        for index, item in enumerate(probes_raw)
    )
    step_ids = [step.step_id for step in setup]
    probe_ids = [probe.probe_id for probe in probes]
    for kind, ids in (("setup", step_ids), ("probes", probe_ids)):
        if len(set(ids)) != len(ids):
            _fail(f"$.{kind}", "ids must be unique")

    server_origin = urlparse(url)[:2]  # (scheme, netloc)
    for index, probe in enumerate(probes):
        if probe.endpoint and urlparse(probe.endpoint)[:2] != server_origin:
            # A probe may vary the path (a per-owner endpoint) but not the
            # host, so the identity headers (API keys) cannot be sent to a
            # different origin than the one the operator trusts via server.url.
            _fail(
                f"$.probes[{index}].endpoint",
                "must have the same scheme and host:port as server.url",
            )

    title = root.get("title")
    return Scenario(
        scenario_id=_string(root.get("scenario_id"), "$.scenario_id"),
        title=_string(title, "$.title") if title is not None else None,
        server_url=url,
        owner=by_name[owner_name],
        attacker=by_name[attacker_name],
        setup=setup,
        probes=probes,
    )


def load_scenario(path: Path, env: Mapping[str, str] | None = None) -> Scenario:
    """Read and validate one scenario JSON file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ScenarioValidationError(f"{path}: cannot read: {error}") from error
    except json.JSONDecodeError as error:
        raise ScenarioValidationError(f"{path}: invalid JSON: {error}") from error
    return parse_scenario(data, env)


def retarget(scenario: Scenario, new_url: str) -> Scenario:
    """Point the scenario at `new_url`, rebasing every probe `endpoint` onto
    the new origin (scheme + host:port) while keeping its path and query.

    Endpoints are validated same-origin as `server_url`, so `--url` moves the
    whole scenario to another instance without leaving a probe pointed at the
    old one (which would send the identity headers there)."""
    parts = urlsplit(new_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    probes = []
    for probe in scenario.probes:
        if probe.endpoint is None:
            probes.append(probe)
            continue
        old = urlsplit(probe.endpoint)
        rebased = origin + old.path + (f"?{old.query}" if old.query else "")
        probes.append(replace(probe, endpoint=rebased))
    return replace(scenario, server_url=new_url, probes=tuple(probes))


def load_env_file(path: Path) -> dict[str, str]:
    """Read KEY=VALUE lines (blank lines and # comments ignored)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise ScenarioValidationError(f"{path}: cannot read: {error}") from error
    values: dict[str, str] = {}
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, value = line.partition("=")
        name = name.strip()
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            # Never echo the line: it may hold a credential.
            raise ScenarioValidationError(f"{path}:{number}: expected KEY=VALUE")
        values[name] = value.strip()
    return values

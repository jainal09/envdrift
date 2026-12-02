"""Regression tests pinning local/CI dev-stack parity and Renovate copy (#500).

Two hygiene properties the repo must keep true:

- ``tests/docker-compose.test.yml`` and the ``integration-tests.yml`` service
  containers must pin the *same* image tags, so local runs exercise the same
  backends CI does. #332 established this once; CI-only Renovate bumps then
  re-diverged the stacks again (when #500 was filed the compose file ran
  localstack 4.0 against CI's 4.14; lowkey-vault had drifted the same way
  until #522/#543 re-aligned it at 7.3.0). Every stack image line carries a
  keep-in-sync pointer at its counterpart file, and ``renovate.json`` keeps
  the compose file Renovate-visible and groups the stack images so one
  Renovate PR moves both files together.
- The Renovate PR body template must describe the merge policy the repo
  actually enforces: ``automerge-version-bump.yml`` squash-merges minor/patch
  bumps with zero human review, so the template must not claim
  "Requires review and approval" for them.

These parse the real compose/workflow/Renovate files — no mocking of the
behavior under test.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_COMPOSE_PATH = _REPO_ROOT / "tests" / "docker-compose.test.yml"
_WORKFLOWS = _REPO_ROOT / ".github" / "workflows"
_INTEGRATION_WORKFLOW_PATH = _WORKFLOWS / "integration-tests.yml"
_AUTOMERGE_WORKFLOW_PATH = _WORKFLOWS / "automerge-version-bump.yml"
_RENOVATE_PATH = _REPO_ROOT / "renovate.json"

# The backends the integration suite drives (moto/AWS, HashiCorp Vault,
# Lowkey-Vault/Azure). Both stacks must define all three.
_STACK_SERVICES = ("moto", "vault", "lowkey-vault")
_STACK_IMAGES = frozenset({"motoserver/moto", "hashicorp/vault", "nagyesta/lowkey-vault"})

_IMAGE_LINE = re.compile(r"^\s*-?\s*image:\s")


def _service_images(services: dict[str, Any]) -> dict[str, str]:
    """Map service name -> image, skipping services without an ``image`` key.

    A ``build:``-only service defines no image pin, so there is nothing for
    the hygiene checks to compare; it must not crash them either.
    """
    return {
        name: svc["image"]
        for name, svc in services.items()
        if isinstance(svc, dict) and "image" in svc
    }


def _compose_images() -> dict[str, str]:
    compose = yaml.safe_load(_COMPOSE_PATH.read_text(encoding="utf-8"))
    return _service_images(compose["services"])


def _ci_service_images() -> dict[str, str]:
    workflow = yaml.safe_load(_INTEGRATION_WORKFLOW_PATH.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    job = jobs.get("integration-tests")
    assert job is not None, (
        "integration-tests.yml no longer defines an 'integration-tests' job "
        f"(found: {sorted(jobs)}) — update _ci_service_images() in this file (#500)."
    )
    return _service_images(job["services"])


def _is_stack_image(image: str) -> bool:
    return image.rpartition(":")[0] in _STACK_IMAGES


def _carries_sync_pointer(lines: list[str], index: int, counterpart: str) -> bool:
    """True if ``lines[index]`` or the comment block directly above it names ``counterpart``."""
    block = [lines[index]]
    for candidate in reversed(lines[:index]):
        if not candidate.lstrip().startswith("#"):
            break
        block.append(candidate)
    return any(counterpart in line for line in block)


def _renovate_config() -> dict[str, Any]:
    return json.loads(_RENOVATE_PATH.read_text(encoding="utf-8"))


def test_service_images_skips_build_only_services() -> None:
    """A ``build:``-only service must be skipped, not crash the scan (#500)."""
    services = {
        "helper": {"build": "."},
        "vault": {"image": "hashicorp/vault:1.0.0"},
    }
    assert _service_images(services) == {"vault": "hashicorp/vault:1.0.0"}


def test_sync_pointer_found_in_comment_block_above_image_line() -> None:
    """The pointer counts anywhere in the comment block above the pin (#500)."""
    lines = [
        "  lowkey-vault:",
        "    # Keep in sync with integration-tests.yml.",
        "    # 7.3.0+ is required by the SDK api-version.",
        "    image: nagyesta/lowkey-vault:7.3.0",
    ]
    assert _carries_sync_pointer(lines, 3, "integration-tests.yml")
    assert not _carries_sync_pointer(lines, 3, "docker-compose.test.yml")


def test_compose_stack_pins_same_images_as_ci_service_containers() -> None:
    """Local compose images must equal the CI service-container images (#500).

    When #500 was filed the local stack ran localstack 4.0 — fourteen minors
    behind CI's 4.14 — so a locally-green integration run proved nothing
    about the backends CI exercises. #332 fixed the same drift once; CI-only
    Renovate bumps re-created it.
    """
    compose = _compose_images()
    ci = _ci_service_images()
    for service in _STACK_SERVICES:
        assert service in compose, (
            f"tests/docker-compose.test.yml lost the {service!r} service (#500)."
        )
        assert service in ci, (
            f"integration-tests.yml lost the {service!r} service container (#500)."
        )
    # Compare over the *union* of service names so a stack image added to only
    # one file is a failure, not a silent skip; services running a non-stack
    # image (e.g. a future dev-only helper) need no CI counterpart.
    mismatched: dict[str, dict[str, str | None]] = {}
    for service in sorted(set(compose) | set(ci)):
        images = (compose.get(service), ci.get(service))
        if not any(image and _is_stack_image(image) for image in images):
            continue
        if images[0] != images[1]:
            mismatched[service] = {"compose": images[0], "ci": images[1]}
    assert not mismatched, (
        "Local compose stack diverged from CI service containers (#500, "
        f"previously #332) — bump both together: {mismatched}"
    )


def test_every_image_pins_an_explicit_version_tag() -> None:
    """Every image in both files pins an explicit non-latest tag (#500).

    Deliberately broader than the ``_STACK_IMAGES`` scope the other checks
    use: tag parity is only meaningful with explicit pins, and *any* unpinned
    image — stack backend or future dev-only helper — makes the local stack
    non-reproducible. Unlike the keep-in-sync scan, every service can satisfy
    this by simply pinning a tag, so the broad scope cannot force a spurious
    failure on a service that has no counterpart file.
    """
    for source, images in (
        ("tests/docker-compose.test.yml", _compose_images()),
        ("integration-tests.yml", _ci_service_images()),
    ):
        for service, image in images.items():
            repository, _, tag = image.rpartition(":")
            assert repository and tag and tag != "latest", (
                f"{source}: service {service!r} image {image!r} must pin an "
                "explicit version tag (#500)."
            )


def test_every_stack_image_line_carries_keep_in_sync_pointer() -> None:
    """Each stack image line names its counterpart file in a comment (#500).

    Pre-fix only the CI vault entry carried a keep-in-sync comment; the other
    five image lines gave a human editor (or a reviewer of a Renovate diff)
    no hint that a second copy of the pin exists. Only lines pinning one of
    the ``_STACK_IMAGES`` need the pointer — a dev-only service running some
    other image has no counterpart to stay in sync with. The pointer may sit
    inline or anywhere in the comment block directly above the image line.
    """
    missing: list[str] = []
    for path, counterpart in (
        (_COMPOSE_PATH, "integration-tests.yml"),
        (_INTEGRATION_WORKFLOW_PATH, "docker-compose.test.yml"),
    ):
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if not _IMAGE_LINE.match(line):
                continue
            if not any(repository in line for repository in _STACK_IMAGES):
                continue
            if not _carries_sync_pointer(lines, index, counterpart):
                missing.append(f"{path.name}:{index + 1}: {line.strip()}")
    assert not missing, (
        "Every stack image line must carry a keep-in-sync comment naming the "
        f"counterpart file (#500): {missing}"
    )


def test_renovate_ignore_paths_keep_the_compose_file_visible() -> None:
    """Renovate must extract deps from tests/docker-compose.test.yml (#500).

    The repo extends ``config:recommended``, which pulls in
    ``:ignoreModulesAndTests`` and its ``ignorePaths`` entry ``**/tests/**``
    — skipping every package file under tests/ *before* dependency
    extraction. The only local copy of the stack pins lives there, so without
    a repo-level ``ignorePaths`` override Renovate would bump the CI workflow
    but never the compose file, and the parity test above would fail on every
    stack bump instead of producing one auto-mergeable grouped PR.
    """
    ignore_paths = _renovate_config().get("ignorePaths")
    assert ignore_paths is not None, (
        "renovate.json must override ignorePaths: config:recommended's "
        ":ignoreModulesAndTests preset ignores **/tests/**, hiding "
        "tests/docker-compose.test.yml from Renovate entirely (#500)."
    )
    offending = [pattern for pattern in ignore_paths if "tests/**" in pattern]
    assert not offending, (
        f"renovate.json ignorePaths {offending} would hide "
        "tests/docker-compose.test.yml from Renovate — the compose stack pins "
        "must stay Renovate-visible (#500)."
    )


def test_renovate_groups_stack_images_across_both_files() -> None:
    """Renovate must group the stack image bumps into one branch (#500).

    Pre-fix nothing tied the two copies of each pin together, so Renovate
    bumps landed in CI only and the stacks re-diverged (the regression #332
    had already fixed). A ``groupName`` rule over the three docker packages
    makes a single Renovate PR move tests/docker-compose.test.yml and
    integration-tests.yml together.
    """
    rules = _renovate_config().get("packageRules", [])
    grouping = [
        rule
        for rule in rules
        if rule.get("groupName")
        and "docker" in rule.get("matchDatasources", [])
        and _STACK_IMAGES.issubset(rule.get("matchPackageNames", []))
    ]
    assert grouping, (
        "renovate.json must contain a packageRule grouping the integration "
        f"stack images {sorted(_STACK_IMAGES)} (matchDatasources: docker, "
        "groupName) so one PR bumps the compose file and the CI workflow "
        "together (#500)."
    )


def test_renovate_pr_body_copy_matches_automerge_reality() -> None:
    """The Renovate PR body must describe the real merge policy (#500).

    automerge-version-bump.yml squash-merges every ``minor-version-bump``
    labeled PR once CI is green — branch protection requires zero approvals —
    yet pre-fix every PR body claimed "Minor/Patch updates: Requires review
    and approval". The copy must match the automation it documents.
    """
    automerge = _AUTOMERGE_WORKFLOW_PATH.read_text(encoding="utf-8")
    # The premise: the workflow really does merge minor/patch bumps unreviewed.
    assert "minor-version-bump" in automerge and "pulls.merge" in automerge, (
        "automerge-version-bump.yml no longer auto-merges minor-version-bump "
        "PRs — update this test AND the renovate.json prBodyTemplate copy "
        "together (#500)."
    )

    body = _renovate_config()["prBodyTemplate"]
    lines = [line for line in body.splitlines() if line.strip()]
    minor_lines = [line for line in lines if "Minor/Patch" in line]
    major_lines = [line for line in lines if "Major" in line]
    assert minor_lines and major_lines, (
        "renovate.json prBodyTemplate must document both the Minor/Patch and "
        "the Major update policy (#500)."
    )
    for line in minor_lines:
        assert "requires review" not in line.lower(), (
            f"prBodyTemplate claims review for minor/patch bumps ({line!r}) "
            "but automerge-version-bump.yml merges them with zero human "
            "review (#500)."
        )
        assert re.search(r"auto-?merge", line, re.IGNORECASE), (
            f"prBodyTemplate minor/patch line ({line!r}) must state that the "
            "automerge-version-bump workflow merges these once CI passes "
            "(#500)."
        )
    for line in major_lines:
        assert re.search(r"manual review", line, re.IGNORECASE), (
            f"prBodyTemplate major line ({line!r}) must keep requiring manual "
            "review — automerge-version-bump.yml refuses major bumps (#500)."
        )


# A GitHub Actions expression that reads a repository secret, in any form:
# ``${{ secrets.NAME }}``, ``${{ secrets['NAME'] }}`` or inside a function call,
# scanning to the expression's closing ``}}`` (a format string holds single braces).
_SECRET_EXPRESSION = re.compile(r"\$\{\{(?:(?!\}\}).)*?\bsecrets\b", re.DOTALL)

# A compose interpolation of the caller's environment: ``$VAR`` or ``${VAR...}``.
# ``$$`` is compose's escaped, literal dollar sign. The operator text stops at a
# nested ``$``, so every interpolation is matched on its own, nested ones
# included: ``${A:-${B:?...}}`` yields A and B.
_INTERPOLATION = re.compile(
    r"(?<!\$)\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?P<op>[^}$]*)|(?P<bare>[A-Za-z_][A-Za-z0-9_]*))"
)
# The only interpolation the stack may use: a non-empty default, ``${VAR:-value}``
# or ``${VAR-value}``, which starts the stack identically when VAR is unset.
_SAFE_DEFAULT = re.compile(r":?-.+", re.DOTALL)
# A list-form ``environment`` item; one without ``=`` passes the caller's value through.
_ENVIRONMENT_ITEM = re.compile(r"\.environment\[\d+\]$")


def _leaves(node: object, path: str) -> Iterator[tuple[str, object]]:
    """Every ``(path, scalar)`` leaf of a parsed YAML node, depth first."""
    if isinstance(node, dict):
        children = [(f"{path}.{key}", value) for key, value in node.items()]
    elif isinstance(node, list):
        children = [(f"{path}[{index}]", value) for index, value in enumerate(node)]
    else:
        yield path, node
        return
    for child_path, child in children:
        yield from _leaves(child, child_path)


def _secret_references(node: object, path: str) -> list[str]:
    """Every leaf of a parsed workflow node that reads a repository secret.

    A ``secrets:`` key counts too: ``secrets: inherit`` on a reusable-workflow
    call hands the callee every secret.
    """
    return [
        f"{where}: {str(value).strip()[:80]}"
        for where, value in _leaves(node, path)
        if where.endswith(".secrets")
        or (isinstance(value, str) and _SECRET_EXPRESSION.search(value))
    ]


def _has_safe_default(value: str, match: re.Match[str]) -> bool:
    """Whether an interpolation falls back to a non-empty default when unset.

    The default may itself be an interpolation (``${A:-${B:?...}}``); that nested
    read is matched, and judged, on its own.
    """
    op = match.group("op") or ""
    nested_default = op in (":-", "-") and value.startswith("$", match.end())
    return nested_default or bool(_SAFE_DEFAULT.fullmatch(op))


def _interpolated_names(value: str) -> list[str]:
    """Variables a compose string reads from the caller's environment with no default."""
    return [
        match.group("braced") or match.group("bare")
        for match in _INTERPOLATION.finditer(value)
        if not _has_safe_default(value, match)
    ]


def _caller_environment_reads(where: str, value: object) -> list[str]:
    """What one compose leaf takes from the caller's environment (#1149)."""
    if ".env_file" in where:
        return [f"env_file {value!r}"]
    if value is None and ".environment." in where:
        return ["passed through from the caller"]
    if not isinstance(value, str):
        return []
    passed_through = [value] if _ENVIRONMENT_ITEM.search(where) and "=" not in value else []
    return passed_through + _interpolated_names(value)


def test_integration_job_reads_no_repository_secret() -> None:
    """The required integration job must run on a fork PR, so it reads no secret (#1149).

    GitHub gives a pull request from a fork no repository secrets, not even on
    a re-run, and service containers start before any step runs. LocalStack
    needed ``LOCALSTACK_AUTH_TOKEN``, so on fork PR #1147 all four required
    ``Integration Tests`` jobs died at "Initialize containers". A run with the
    secret on a branch of this repository, on the very same commit, did not
    count for the fork PR, and nothing may bypass the check, so the PR could
    only land through a second PR. The AWS emulator is moto now, which needs no
    credentials; this keeps every later change from reintroducing a secret.
    """
    workflow = yaml.safe_load(_INTEGRATION_WORKFLOW_PATH.read_text(encoding="utf-8"))
    found = _secret_references(workflow.get("env", {}), "env") + _secret_references(
        workflow["jobs"]["integration-tests"], "jobs.integration-tests"
    )
    assert not found, (
        "integration-tests.yml: the required integration-tests job reads repository "
        f"secrets, which fork PRs never get, so their required checks cannot pass "
        f"(#1149): {found}"
    )


def test_secret_reference_matcher_actually_matches() -> None:
    """Guard the guard: a matcher that finds nothing would pass vacuously."""
    for value in (
        "${{ secrets.LOCALSTACK_AUTH_TOKEN }}",
        "${{secrets['TOKEN']}}",
        "${{ format('Bearer {0}', secrets.TOKEN) }}",
    ):
        assert _secret_references({"env": {"X": value}}, "job"), value
    assert _secret_references({"uses": "./.github/workflows/x.yml", "secrets": "inherit"}, "job")
    assert not _secret_references(
        {"env": {"X": "${{ github.sha }}", "Y": "secretsmanager"}, "steps": [{"run": "true"}]},
        "job",
    )


def test_compose_stack_needs_no_credentials() -> None:
    """``make test-integration-up`` must start for anyone, with no account or token (#1149).

    The stack may read nothing from the caller's environment. LocalStack's
    ``${LOCALSTACK_AUTH_TOKEN:?...}`` made compose refuse every command, ``down``
    and ``ps`` included, until a token was set; a plain ``${VAR}`` or ``$VAR``, an
    empty default, a value-less ``environment`` entry (passed through from the
    caller) or an ``env_file`` would make the stack depend on the caller just as
    much, only more quietly. Contributors, fork PR authors among them, need to
    run the same stack as CI without signing up anywhere. Only a non-empty
    default, which starts the stack identically when the variable is unset, is
    allowed.
    """
    compose = yaml.safe_load(_COMPOSE_PATH.read_text(encoding="utf-8"))
    reads = [
        f"{where}: {read}"
        for where, value in _leaves(compose, "compose")
        for read in _caller_environment_reads(where, value)
    ]
    assert not reads, (
        "tests/docker-compose.test.yml reads the caller's environment, so the stack "
        f"depends on how it is started: {reads}"
    )


def test_caller_environment_matcher_actually_matches() -> None:
    """Guard the guard: every way compose reads the caller's environment is caught."""
    sample = {
        "services": {
            "a": {
                "environment": [
                    "BRACED=${TOKEN_A}",
                    "BARE=$TOKEN_B",
                    "REQUIRED=${TOKEN_C:?set it}",
                    "EMPTY_DEFAULT=${TOKEN_D:-}",
                    "TOKEN_E",
                    "NESTED=${PORT:-${TOKEN_G:?set TOKEN_G}}",
                    "CHAINED=${FIRST:-${SECOND:-${TOKEN_H}}}",
                    "DEFAULTED=${PORT:-4566}",
                    "ESCAPED=$$NOT_A_VARIABLE",
                    "PLAIN=value",
                ],
                "env_file": "tests/.env",
            },
            "b": {"environment": {"TOKEN_F": None, "SET": "1"}},
        }
    }
    reads = " ".join(
        read
        for where, value in _leaves(sample, "compose")
        for read in _caller_environment_reads(where, value)
    )
    for name in (
        "TOKEN_A",
        "TOKEN_B",
        "TOKEN_C",
        "TOKEN_D",
        "TOKEN_E",
        "TOKEN_G",
        "TOKEN_H",
        "env_file",
        "passed through",
    ):
        assert name in reads, f"{name} not caught: {reads!r}"
    for name in ("PORT", "FIRST", "SECOND", "NOT_A_VARIABLE", "value", "SET"):
        assert name not in reads, f"{name} wrongly flagged: {reads!r}"


def _make_rule(target: str) -> tuple[list[str], str]:
    """The prerequisites and joined recipe of one Makefile target."""
    lines = (_REPO_ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
    header = next(index for index, line in enumerate(lines) if line.startswith(f"{target}:"))
    recipe = []
    for line in lines[header + 1 :]:
        if not line.startswith("\t"):
            break
        recipe.append(line.strip())
    return lines[header].partition(":")[2].split(), "\n".join(recipe)


def test_make_targets_clear_services_the_compose_file_no_longer_defines() -> None:
    """Starting, stopping and using the stack must cope with orphaned services (#1149).

    The AWS emulator service is ``moto`` now, so a stack started before the rename
    keeps an orphaned ``localstack`` container on port 4566. ``up`` without
    ``--remove-orphans`` cannot bind moto there, ``down`` without it leaves the
    orphan running, and ``docker compose ps`` counts orphans by default, so a
    running-service count would take the orphan for part of the stack.
    """
    _, up = _make_rule("test-integration-up")
    _, down = _make_rule("test-integration-down")
    prerequisites, run = _make_rule("test-integration")
    assert "--remove-orphans" in up, f"test-integration-up keeps orphaned services: {up!r}"
    assert "--remove-orphans" in down, f"test-integration-down keeps orphans: {down!r}"
    assert "test-integration-up" in prerequisites, (
        "make test-integration must bring the stack up through test-integration-up "
        f"(idempotent), not decide from a count of running services: {run!r}"
    )
    assert " ps " not in run, f"make test-integration counts running services again: {run!r}"


# The endpoint both stacks' moto health checks must probe: moto's own API page
# on MOTO_PORT, as seen from inside the container.
_MOTO_HEALTH_URL = "http://localhost:4566/moto-api/"


def _healthcheck_argv(test: object) -> list[str]:
    """The argv Docker runs for a compose ``healthcheck.test`` value.

    ``["CMD", *argv]`` is exec form. ``["CMD-SHELL", cmd]`` and a bare string go
    through ``/bin/sh -c``; ``shlex.split`` is that shell's word splitting for
    the plain quoting a health command uses.
    """
    match test:
        case str():
            return shlex.split(test)
        case ["CMD", *argv]:
            return [str(arg) for arg in argv]
        case ["CMD-SHELL", str(command)]:
            return shlex.split(command)
    raise AssertionError(f"unsupported compose healthcheck test: {test!r}")


def _moto_healthchecks() -> dict[str, list[str]]:
    """The moto health-check argv that each stack makes Docker run."""
    compose = yaml.safe_load(_COMPOSE_PATH.read_text(encoding="utf-8"))
    compose_test = compose["services"]["moto"].get("healthcheck", {}).get("test")
    assert compose_test, "tests/docker-compose.test.yml: moto has no healthcheck test."

    workflow = yaml.safe_load(_INTEGRATION_WORKFLOW_PATH.read_text(encoding="utf-8"))
    options = workflow["jobs"]["integration-tests"]["services"]["moto"].get("options", "")
    # The runner hands `options` to `docker create`, which stores --health-cmd
    # as CMD-SHELL: the value runs through /bin/sh -c inside the container.
    tokens = shlex.split(options)
    health_cmds = []
    for index, token in enumerate(tokens):
        if token.startswith("--health-cmd="):
            health_cmds.append(token.partition("=")[2])
        elif token == "--health-cmd" and index + 1 < len(tokens):
            health_cmds.append(tokens[index + 1])
    assert len(health_cmds) == 1, (
        f"integration-tests.yml: expected one moto --health-cmd, got {health_cmds}."
    )
    return {
        "tests/docker-compose.test.yml": _healthcheck_argv(compose_test),
        "integration-tests.yml": shlex.split(health_cmds[0]),
    }


def test_moto_healthcheck_is_a_python3_probe_of_the_moto_api() -> None:
    """Both stacks must probe moto with a ``python3 -c`` command ending in its URL.

    python3 is always in the image, since moto_server runs on it, and the
    probe ignores any proxy variables Docker injects. It is also the command the
    fail-closed tests below execute, so a probe swapped for something they cannot
    run would go unchecked. An image-dependent probe has broken CI here before:
    LocalStack 2026.10 dropped curl, and its ``curl -f`` health check never
    passed again (PR #883).
    """
    for source, argv in _moto_healthchecks().items():
        assert argv[:2] == ["python3", "-c"], (
            f"{source}: the moto health check runs {argv[:2]}; probe with "
            "`python3 -c`, the interpreter moto_server itself runs on."
        )
        assert argv[-1] == _MOTO_HEALTH_URL, (
            f"{source}: the moto health check must end with the URL it "
            f"probes, {_MOTO_HEALTH_URL} (got {argv[-1]!r})."
        )


def test_moto_healthcheck_is_identical_in_both_stacks() -> None:
    """Compose and CI must probe moto with the same command (#500 parity).

    CI only ever runs the workflow's copy; the compose copy runs only under
    ``make test-integration-up`` (``--wait``). A probe fixed in one file and
    not the other leaves the second broken with nothing to flag it.
    """
    checks = _moto_healthchecks()
    assert len({tuple(argv) for argv in checks.values()}) == 1, (
        f"The moto health checks differ between the stacks: {checks}"
    )


@contextlib.contextmanager
def _health_endpoint(status: int) -> Iterator[str]:
    """Serve ``status`` for /moto-api/ on an ephemeral localhost port."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # http.server handler API name
            body = b"<html>moto</html>"
            self.send_response(status if self.path == "/moto-api/" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/moto-api/"
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _run_moto_probes(url: str) -> dict[str, subprocess.CompletedProcess[str]]:
    """Run each stack's committed moto probe against ``url``.

    Only the interpreter (the host may have no ``python3`` on PATH) and the
    target URL are swapped. A dead HTTP proxy is configured and no_proxy is
    cleared: Docker can inject proxy variables into containers, and the probe
    must still reach the local server directly.
    """
    dead_proxy = f"http://127.0.0.1:{_unused_local_port()}"
    env = {
        key: value
        for key, value in os.environ.items()
        if key.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    }
    env["HTTP_PROXY"] = env["HTTPS_PROXY"] = dead_proxy
    results = {}
    for source, argv in _moto_healthchecks().items():
        assert argv[:2] == ["python3", "-c"] and argv[-1] == _MOTO_HEALTH_URL, (
            f"{source}: not a `python3 -c <code> {_MOTO_HEALTH_URL}` probe: {argv}"
        )
        results[source] = subprocess.run(
            [sys.executable, *argv[1:-1], url],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    return results


@pytest.mark.parametrize(("status", "healthy"), [(200, True), (503, False)])
def test_moto_probe_passes_only_on_a_2xx_health_response(status: int, healthy: bool) -> None:
    """The probe must fail closed like ``curl -f``: healthy on 2xx only.

    A probe that cannot fail (one ending in ``|| exit 0``, say) would let CI
    run the suite against a moto that never came up.
    """
    with _health_endpoint(status) as url:
        results = _run_moto_probes(url)
    for source, result in results.items():
        assert (result.returncode == 0) is healthy, (
            f"{source}: probe exited {result.returncode} for HTTP {status} "
            f"(expected {'success' if healthy else 'failure'}): {result.stderr[-500:]}"
        )


def test_moto_probe_fails_when_nothing_listens() -> None:
    """Before moto binds :4566 the probe must report unhealthy."""
    url = f"http://127.0.0.1:{_unused_local_port()}/moto-api/"
    for source, result in _run_moto_probes(url).items():
        assert result.returncode != 0, f"{source}: probe passed with nothing listening."

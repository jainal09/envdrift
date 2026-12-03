"""The integration stack must run for anyone: no secret, no token, no setup (#1149).

Split from ``test_dev_stack_hygiene.py`` (CodeScene: low cohesion). This module
owns one concern: whoever runs the integration stack, a fork PR's CI included,
needs no credentials to do it.

The motivating incident: the required ``Integration Tests`` jobs started
LocalStack with ``LOCALSTACK_AUTH_TOKEN`` from a repository secret. GitHub gives
fork-PR runs no secrets, so fork PR #1147 could never pass those required
checks: a run with the token on a branch of this repository, on the same commit,
did not count for the fork PR, nothing may bypass the check, and the PR could
only land through a second PR. These guards parse the real workflow, compose
file and Makefile, so the stack cannot quietly start depending on a secret, an
account or the caller's environment again.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_COMPOSE_PATH = _REPO_ROOT / "tests" / "docker-compose.test.yml"
_INTEGRATION_WORKFLOW_PATH = _REPO_ROOT / ".github" / "workflows" / "integration-tests.yml"
_MAKEFILE_PATH = _REPO_ROOT / "Makefile"


# The secrets context named inside an expression, in any form: ``secrets.NAME``,
# ``secrets['NAME']``, ``toJSON(secrets)``. Case is ignored, which can only fail
# closed: ``SECRETS.NAME`` either reads a secret or is an expression GitHub rejects.
_SECRETS_CONTEXT = re.compile(r"\bsecrets\b", re.IGNORECASE)
# A single-quoted string literal, which never reads a context. An escaped quote
# ('') just closes one literal and opens the next, so pairing quotes is exact.
_STRING_LITERAL = re.compile(r"'[^']*'")

# A compose interpolation of the caller's environment: ``$VAR`` or ``${VAR...}``.
# ``$$`` is compose's escaped, literal dollar sign, matched as a pair from left to
# right as compose reads it, so ``$$$VAR`` is a literal ``$`` followed by a read of
# VAR. The operator text stops at a nested ``$``, so every interpolation is
# matched on its own, nested ones included: ``${A:-${B:?...}}`` yields A and B.
_INTERPOLATION = re.compile(
    r"\$\$|\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?P<op>[^}$]*)|(?P<bare>[A-Za-z_][A-Za-z0-9_]*))"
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


def _expression_end(value: str, start: int) -> int:
    """Where the ``${{`` expression opened at ``start`` ends, as GitHub reads it.

    Only a ``}}`` outside a single-quoted string literal closes it, so a format
    string may hold an escaped brace: ``format('}}{0}', secrets.NAME)``. An
    unclosed expression runs to the end of the value.
    """
    in_string = False
    for index in range(start + 3, len(value)):
        if value[index] == "'":
            in_string = not in_string  # an escaped quote, '', toggles twice
        elif not in_string and value[index - 1 : index + 1] == "}}":
            return index + 1
    return len(value)


def _reads_secret(value: str) -> bool:
    """Whether any ``${{ ... }}`` expression in a workflow string names the secrets context."""
    start = value.find("${{")
    while start != -1:
        end = _expression_end(value, start)
        if _SECRETS_CONTEXT.search(_STRING_LITERAL.sub("''", value[start + 3 : end])):
            return True
        start = value.find("${{", end)
    return False


def _secret_references(node: object, path: str) -> list[str]:
    """Every leaf of a parsed workflow node that reads a repository secret.

    A ``secrets:`` key counts too: ``secrets: inherit`` on a reusable-workflow
    call hands the callee every secret.
    """
    return [
        f"{where}: {str(value).strip()[:80]}"
        for where, value in _leaves(node, path)
        if where.endswith(".secrets") or (isinstance(value, str) and _reads_secret(value))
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
        name
        for match in _INTERPOLATION.finditer(value)
        # an escaped ``$$`` names no variable
        if (name := match.group("braced") or match.group("bare"))
        and not _has_safe_default(value, match)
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
        # A ``}}`` inside a string literal (an escaped brace) does not close the expression.
        "${{ format('}}{0}', secrets.TOKEN) }}",
        # Any case: ``SECRETS`` either reads a secret or is an expression GitHub rejects.
        "${{ SECRETS.TOKEN }}",
    ):
        assert _secret_references({"env": {"X": value}}, "job"), value
    assert _secret_references({"uses": "./.github/workflows/x.yml", "secrets": "inherit"}, "job")
    assert not _secret_references(
        {
            "env": {
                "X": "${{ github.sha }}",
                "Y": "secretsmanager",
                # The expression closes at the last ``}}``; the word after it is plain text.
                "Z": "${{ format('}}{0}', github.sha) }} secrets",
                # A string literal never reads a context, whatever it spells.
                "Q": "${{ format('}}{0}', 'secrets') }}",
            },
            "steps": [{"run": "true"}],
        },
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
                    "ESCAPED_BRACES=$${NOT_BRACED}",
                    # ``$$`` is one escaped dollar; the ``$`` after the pair starts a read.
                    "ESCAPED_THEN_READ=$$${TOKEN_I:?set TOKEN_I}",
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
        "TOKEN_I",
        "env_file",
        "passed through",
    ):
        assert name in reads, f"{name} not caught: {reads!r}"
    for name in ("PORT", "FIRST", "SECOND", "NOT_A_VARIABLE", "NOT_BRACED", "value", "SET"):
        assert name not in reads, f"{name} wrongly flagged: {reads!r}"


def _make_rule(target: str) -> tuple[list[str], str]:
    """The prerequisites and joined recipe of one Makefile target."""
    lines = _MAKEFILE_PATH.read_text(encoding="utf-8").splitlines()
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

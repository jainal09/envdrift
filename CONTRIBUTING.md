# Contributing

Thanks for taking the time to contribute to envdrift.

## Before you start

- Search existing issues and pull requests to avoid duplicates.
- For security issues, see `SECURITY.md`.

## Development setup

```bash
# Install dependencies
uv sync --all-extras

# Run tests
uv run pytest

# Lint and format
uv run ruff check .
uv run ruff format .
```

Optional (recommended) pre-commit hooks:

```bash
pre-commit install
```

The VS Code extension has its own Node toolchain, pinned in
`envdrift-vscode/.nvmrc` (the version CI installs). Its dev dependencies declare
a Node floor, so an older runtime fails `npm ci` with `EBADENGINE`:

```bash
cd envdrift-vscode
nvm use          # or install the version in .nvmrc
npm ci
npm run lint && npm run pretest && npm run test:unit
```

## Integration tests

The integration suite drives a real container stack: moto server (AWS Secrets
Manager and STS), HashiCorp Vault and Lowkey-Vault (Azure Key Vault). None of it
needs an account, token or secret, so you can run exactly what CI runs:

```bash
make test-integration-up
uv run pytest -m integration
make test-integration-down
```

Keep it that way: `tests/unit/test_stack_needs_no_credentials.py` fails if the compose
stack requires a variable to be set, or if the CI integration job reads a
repository secret.

### If you are contributing from a fork

A pull request from a fork runs every required check, including the four
`Integration Tests` jobs, just as a branch of this repository does. GitHub gives
fork-PR runs no repository secrets, not even on a re-run, so a required check
that needed one could never pass there. That is why the AWS emulator is moto and
not LocalStack, which has been account-gated since 2026.03.0 (#1149).

If this is your first contribution here, a maintainer has to approve your
workflow runs ("Approve and run") before they start.

## Pull requests

- Keep changes focused and describe the intent in the PR description.
- Add or update tests when behavior changes.
- Update docs when user-facing behavior changes.
- Use Conventional Commits for PR titles and commit messages, for example:
  - `fix: handle missing config`
  - `feat: add new drift report format`
  - `docs: clarify release process`

## Reporting bugs

Use the bug report template and include steps to reproduce, expected behavior,
actual behavior, and relevant logs.

## Requesting features

Use the feature request template and explain the problem you're solving.

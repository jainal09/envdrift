.PHONY: install dev lint format typecheck security test test-integration test-integration-up test-integration-down build clean publish docs docs-serve lint-docs help

# Default target
help:
	@echo "envdrift - Prevent environment variable drift"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  install     Install production dependencies"
	@echo "  dev         Install development dependencies"
	@echo "  lint        Run linting with ruff"
	@echo "  format      Format code with ruff"
	@echo "  typecheck   Run type checking with pyrefly"
	@echo "  security    Run security checks with bandit"
	@echo "  test        Run tests with pytest"
	@echo "  check       Run all checks (lint, typecheck, security, test)"
	@echo "  docs        Build documentation"
	@echo "  docs-serve  Serve documentation locally"
	@echo "  lint-docs   Run markdown linting on docs"
	@echo "  test-integration      Run integration tests (requires Docker)"
	@echo "  test-integration-up   Start integration test containers"
	@echo "  test-integration-down Stop integration test containers"
	@echo "  build       Build package for distribution"
	@echo "  publish     Publish to PyPI"
	@echo "  clean       Remove build artifacts"

# Install production dependencies
install:
	uv sync

# Install development dependencies
dev:
	uv sync --all-extras

# Run linting
lint:
	uv run ruff check src tests

# Format code
format:
	uv run ruff check --fix src tests
	uv run ruff format src tests

# Run type checking with pyrefly
typecheck:
	uv run pyrefly check

# Run security checks with bandit
security:
	uv run bandit -r src -c pyproject.toml

# Run tests
test:
	uv run pytest

# Single source of truth for the integration compose invocation. The stack
# needs no account, token or env file: moto replaced LocalStack, which needed
# an auth token since 2026.03.0 (#1149).
COMPOSE_TEST = docker compose -f tests/docker-compose.test.yml

# Start integration test containers. --remove-orphans clears containers of
# services the compose file no longer defines: a stack started before moto
# replaced LocalStack keeps an orphaned `localstack` container on port 4566,
# where moto could not start.
test-integration-up:
	$(COMPOSE_TEST) up -d --wait --remove-orphans
	@echo "Services started. Run 'make test-integration' to run tests."

# Stop integration test containers
test-integration-down:
	@$(COMPOSE_TEST) down -v --remove-orphans

# Run integration tests (starts containers if needed). `up -d --wait` is
# idempotent: it starts what is not running and leaves healthy containers
# alone. It replaced a count of running services, which `docker compose ps`
# inflates with orphaned containers by default, so an orphaned `localstack`
# passed for part of the stack and the suite ran against it.
test-integration: test-integration-up
	uv run --extra test-integration pytest -m "integration" -v

# Run all checks
check: lint typecheck security test

# Build package
build: clean
	uv build

# Publish to PyPI
publish: build
	uv publish

# Publish to TestPyPI first (for testing)
publish-test: build
	uv publish --index-url https://test.pypi.org/simple/

# Build documentation
docs:
	uv run mkdocs build --strict

# Serve documentation locally
docs-serve:
	uv run mkdocs serve

# Pinned so the REQUIRED Lint check is reproducible. `npx markdownlint-cli2`
# with no version fetches whatever npm serves that minute, so an upstream
# release could fail a required gate with no PR and no warning.
# renovate: datasource=npm depName=markdownlint-cli2
MARKDOWNLINT_VERSION = 0.24.2

# Lint markdown documentation
lint-docs:
	@echo "Linting markdown files..."
	npx markdownlint-cli2@$(MARKDOWNLINT_VERSION) "**/*.md" "!**/node_modules/**" "!.venv/**" "!venv/**" "!.git/**" "!dist/**" "!build/**" "!site/**" "!.pytest_cache/**" \
	 "!.ruff_cache/**" "!.uv-cache/**" "!**/.vscode-test/**" "!**/CHANGELOG.md"

# Clean build artifacts
clean:
	rm -rf dist/
	rm -rf build/
	rm -rf site/
	rm -rf *.egg-info/
	rm -rf src/*.egg-info/
	rm -rf .pytest_cache/
	rm -rf .ruff_cache/
	rm -rf .coverage
	rm -rf htmlcov/
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true

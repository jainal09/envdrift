<p align="center">
  <img src="https://raw.githubusercontent.com/jainal09/envdrift/main/docs/assets/images/env-drift-logo.png" alt="envdrift logo" width="300">
</p>

# envdrift

[![PyPI version](https://badge.fury.io/py/envdrift.svg)](https://badge.fury.io/py/envdrift)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Docs](https://img.shields.io/badge/docs-mkdocs-blue)](https://jainal09.github.io/envdrift)
[![codecov](https://codecov.io/gh/jainal09/envdrift/graph/badge.svg)](https://codecov.io/gh/jainal09/envdrift)
[![CodSpeed](https://img.shields.io/endpoint?url=https://codspeed.io/badge.json)](https://codspeed.io/jainal09/envdrift?utm_source=badge)
[![Greptile: The War on Bugs](https://www.greptile.com/badge.svg)](https://www.greptile.com/?utm_source=oss_badge&utm_medium=readme&utm_campaign=greptile_for_open_source)
[![CodeRabbit Reviews](https://img.shields.io/coderabbit/prs/github/jainal09/envdrift?utm_source=oss&utm_medium=github&utm_campaign=jainal09%2Fenvdrift&labelColor=171717&color=FF570A&label=CodeRabbit+Reviews)](https://coderabbit.ai)

Sync environment variables across your team. No more "it works on my machine."

> **Status: stable.** envdrift v11 marks the first release the project considers
> production-ready: core features are covered by integration tests against real backends in
> CI (moto emulating AWS, HashiCorp Vault, Lowkey Vault emulating Azure) and the real encryption
> binaries, every bug fix ships a regression test, and changes pass a reliability-first
> review gate. See the
> [changelog](https://github.com/jainal09/envdrift/blob/main/CHANGELOG.md) for history.

## The Problem

- New developer joins → spends half a day hunting for the right `.env` values
- Someone updates a secret → nobody else knows until production breaks
- "Can you send me the latest API keys?" in Slack → security nightmare

**Paid SaaS solutions exist, but do you really want your production secrets on someone else's infrastructure?**

## The Solution

envdrift is an **open-source** CLI that encrypts `.env` files and syncs them using **your existing cloud vault** and git.
No hosted service, no additional servers, no third-party trust.

- **Your infrastructure** — Works with all major cloud providers: Azure Key Vault, AWS Secrets Manager, HashiCorp Vault, GCP Secret Manager
- **Zero trust required** — Secrets never leave your cloud
- **No new servers** — Just a CLI tool, no client-server architecture
- **Free forever** — MIT licensed, no per-seat pricing

```bash
# New team member onboarding - one command
envdrift pull

# That's it. Keys synced from vault, .env files decrypted, ready to code.
```

> **📘 This is the heart of envdrift.** The end-to-end walkthrough — encrypt, push your
> key to your cloud vault, and have teammates pull and decrypt in one command — lives in
> the **[Env File Sync Guide](https://jainal09.github.io/envdrift/guides/env-file-sync/)**. Start there.

## Installation

**One-liner (recommended):**

```bash
# macOS / Linux
curl -sSL https://raw.githubusercontent.com/jainal09/envdrift/main/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/jainal09/envdrift/main/install.ps1 | iex
```

**Or via pip:**

```bash
pip install "envdrift[vault]"  # All vault providers
```

## Quick Start

**1. Encrypt and push to vault (once per project):**

```bash
envdrift encrypt .env.production
envdrift vault-push . my-app-key --env production --provider azure --vault-url https://myvault.vault.azure.net/
```

**2. Team members pull instantly (no config needed):**

```bash
envdrift vault-pull . my-app-key --env production --provider azure --vault-url https://myvault.vault.azure.net/
```

`vault-pull` fetches the key, writes `.env.keys`, and decrypts `.env.production` in one step.

**3. Daily workflow (config-based, needs `[vault.sync]` in `envdrift.toml`):**

```bash
envdrift pull   # After git pull - sync keys, decrypt
envdrift lock   # Before commit - encrypt, verify keys
```

> Note: `pull`/`lock` operate on all services defined in your sync config. For a
> single secret without any TOML config, use `vault-pull`/`vault-push`.

## Beyond Sync

| Feature | Description |
|:--------|:------------|
| **Schema Validation** | Validate .env against Pydantic schemas |
| **Environment Diffing** | Compare dev vs staging vs production |
| **Vault Integration** | Azure, AWS, HashiCorp, GCP |
| **Encryption** | dotenvx and SOPS backends |
| **CI/CD Mode** | Fail builds on misconfiguration |

```bash
envdrift validate .env --schema config:Settings
envdrift diff .env.dev .env.prod
```

## Documentation

Full documentation: **[jainal09.github.io/envdrift](https://jainal09.github.io/envdrift)**

## Code Review Partners

envdrift's pull requests are reviewed by three AI review bots, all of which provide their
service to this project for free through their open-source programs. Thanks to them for
supporting open source:

- **[CodeRabbit](https://www.coderabbit.ai/oss)** — free reviews for every public repository
- **[Greptile](https://www.greptile.com/open-source)** — free reviews for OSI-licensed public repositories
- **[cubic](https://www.cubic.dev/)** — free unlimited reviews for public repositories

Only the first two appear in the badge row above; cubic publishes no README badge.

## License

MIT

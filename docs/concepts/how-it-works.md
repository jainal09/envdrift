# How It Works

This page explains the mental model behind envdrift and how its components work together.

## The Three Pillars

### 1. Schema Validation

At the core of envdrift is schema-based validation using Pydantic:

```python
from pydantic import Field
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # Required (no default = must exist in .env)
    DATABASE_URL: str = Field(json_schema_extra={"sensitive": True})

    # Optional (has default)
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
```

When you run `envdrift validate`, it:

1. Loads your Pydantic Settings class
2. Parses the `.env` file with python-dotenv's semantics, so envdrift sees
   the variables pydantic-settings would load: quoted values may span
   multiple lines (e.g. PEM certificates) and have their escape sequences
   (`\n`, `\t`, ...) decoded, malformed quoted bindings (unterminated or
   junk-trailed quotes) are dropped exactly like python-dotenv, `${VAR}` /
   `${VAR:-default}` references are expanded (values defined earlier in the
   file win over `os.environ`), unquoted values follow python-dotenv's
   inline-`#`-comment rule, and lines split on `\n` / `\r\n` / `\r` only.
   A leading UTF-8 BOM is stripped, as python-dotenv 1.2.3 and later do, so
   reports name the key the user wrote; it is still flagged with a warning
   because envdrift cannot see the app's python-dotenv version: an app on
   python-dotenv older than 1.2.3 (which pydantic-settings still accepts)
   sees a `U+FEFF`-prefixed first key, a non-UTF-8 `env_file_encoding`
   decodes the BOM bytes into other characters, and a shell sourcing the file
   does not set the key at all, so a required field backed by it comes up
   missing. Non-comment content that
   cannot be parsed is also ignored with a line-numbered warning rather than
   disappearing silently
3. Checks for missing required fields
4. Validates types (string to int/bool conversion)
5. Optionally checks for extra undefined variables
6. Reports encryption status for sensitive fields

### 2. Encryption

envdrift supports encrypting `.env` files so secrets aren't stored in plaintext:

```text
Before encryption:
DATABASE_URL=postgres://user:password@host/db

After encryption (dotenvx):
DATABASE_URL="encrypted:BDJ7N2Z..."
```

Two backends are supported:

- **dotenvx** — Simple, file-based encryption with `.env.keys`
- **SOPS** — Enterprise-grade encryption with KMS integration

dotenvx reads an unquoted value only up to its first `#`, while envdrift reads it the
python-dotenv way described above. So envdrift refuses to encrypt with dotenvx a value
whose `#` touches it (`PASSWORD=abc#def`) rather than leave the part after the `#` in
plaintext: quote such a value first. Without an `Envfile`, dotenvx leaves a `_PLAIN` key's
whole value plaintext, so envdrift does not refuse it.

See [Encryption Backends](encryption-backends.md) for a detailed comparison.

### 3. Vault Sync

For team workflows, encryption keys need to be shared. envdrift integrates with cloud vaults (see [Vault Providers](vault-providers.md)):

```text
Developer A                    Cloud Vault                    Developer B
    │                              │                              │
    │  envdrift vault-push ──────► │                              │
    │                              │ ◄────── envdrift sync        │
    │                              │                              │
    │  (has .env.keys)             │  (stores keys)     (gets .env.keys)
```

## Workflow: Development Cycle

### Solo Developer

```bash
# 1. Define schema
vim config.py

# 2. Create .env
vim .env

# 3. Validate
envdrift validate .env --schema config:Settings

# 4. Encrypt before commit
envdrift encrypt .env

# 5. Commit encrypted file
git add .env && git commit
```

### Team Workflow

```bash
# === New team member onboarding ===
git clone repo
envdrift pull  # Syncs keys from vault + decrypts

# === Daily development ===
envdrift pull          # Start of day: get keys, decrypt
vim .env               # Make changes
envdrift lock          # End of day: encrypt before commit

# === CI/CD ===
envdrift validate .env.production --schema config:Settings --ci
```

## The pull/lock Cycle

The `pull` and `lock` commands form a complete workflow:

```text
┌─────────────────────────────────────────────────────────────────┐
│                                                                 │
│    ┌──────────┐                           ┌──────────┐          │
│    │          │                           │          │          │
│    │  Vault   │ ──── envdrift sync ─────► │  Local   │          │
│    │  (keys)  │                           │ .env.keys│          │
│    │          │ ◄─ envdrift vault-push ── │          │          │
│    └──────────┘                           └──────────┘          │
│                                                 │               │
│                                                 │               │
│    ┌──────────┐                           ┌──────────┐          │
│    │          │                           │          │          │
│    │  .env    │ ◄──── envdrift pull ───── │ Encrypted│          │
│    │(decrypted│                           │   .env   │          │
│    │  local)  │ ───── envdrift lock ────► │  (repo)  │          │
│    └──────────┘                           └──────────┘          │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

| Command | Direction | Purpose |
|:--------|:----------|:--------|
| `pull` | Vault → Local | Sync keys, decrypt files for development |
| `lock` | Local → Repo | Verify keys, encrypt files for commit |
| `sync` | Vault → Local | Sync keys only (no decrypt) |
| `vault-push` | Local → Vault | Push keys to vault: a single service key (config-free), a `--direct` value, or `--all` keys from config |
| `vault-pull` | Vault → Local | Pull a single key + decrypt (config-free) |

## Encryption Detection

envdrift automatically detects which encryption backend was used:

| Backend | Detection Method |
|:--------|:-----------------|
| dotenvx | `DOTENV_PUBLIC_KEY` variable or values prefixed with `encrypted:` |
| SOPS | `ENC[AES256_GCM,...]` value format |

## Sensitive Field Detection

Fields are marked as sensitive if:

1. **Explicit annotation** — `Field(json_schema_extra={"sensitive": True})`
2. **Name pattern** — Matches sensitive-name patterns: names that are, or end after an underscore in, `KEY`, `SECRET`,
   `TOKEN`, `PASSWORD`, `PASS`, `PASSCODE`, `PASSPHRASE`, `PIN` or `DSN` (so `PASSWORD` and `DB_PASSWORD`, not
   `PASSWORDLESS`); starting with `JWT_`, `AUTH_`, `PRIVATE_`; or holding `CREDENTIAL` at the start or after an
   underscore (anchored regex, not substring). `encrypt --check`, `init` and `validate` share these patterns.
3. **Value pattern** — Looks like an API key (`sk_`, `ghp_`, etc.)

## Configuration Discovery

envdrift looks for configuration in this order:

1. Explicit `--config` flag
2. Walking up from the current directory (current, then each parent), in **each** directory `envdrift.toml` is preferred
   over a `pyproject.toml` with a `[tool.envdrift]` section; the first match found while walking up wins

## Exit Codes

Most commands follow consistent exit code conventions:

| Code | Meaning |
|:-----|:--------|
| 0 | Success |
| 1 | Validation failure, encryption error, or configuration issue |
| 2 | Missing required arguments or invalid options |

`guard` is the exception: it uses a severity-based scheme — `0` = no blocking findings, `1` = critical,
`2` = high, `3` = medium, `4` = low severity findings — plus `5` when a selected scanner ran but failed
(scan incomplete) and `6` for operational errors (bad config, invalid path or flags).

For CI/CD pipelines, use the `--ci` flag to ensure proper exit codes on validation failures.

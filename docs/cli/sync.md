# envdrift sync

Sync encryption keys from cloud vaults to local .env.keys files.
This command is specific to dotenvx keys; SOPS users should rely on SOPS/KMS key workflows.

## Synopsis

```bash
envdrift sync [OPTIONS]
```

## Description

The `sync` command fetches `DOTENV_PRIVATE_KEY_*` secrets from cloud vaults and synchronizes them to local `.env.keys` files for dotenvx decryption.

This enables secure key distribution without committing keys to source control. Keys are stored in cloud vaults (Azure Key Vault, AWS Secrets Manager,
HashiCorp Vault, or GCP Secret Manager) and synced to local development environments or CI/CD pipelines.

If `--config` is omitted, envdrift auto-discovers `envdrift.toml` or a `pyproject.toml` with `[tool.envdrift]` in the current directory tree.

Supported vault providers:

- **Azure Key Vault** - Microsoft Azure's secret management service
- **AWS Secrets Manager** - Amazon Web Services secret storage
- **HashiCorp Vault** - Open-source secrets management
- **GCP Secret Manager** - Google Cloud secret storage

Auto-discovery usually supplies provider, vault URL, and region from your config file.
Pass CLI flags when you need to override those defaults or when using legacy `pair.txt`, and use `-c` to pin a specific config file (common in CI).

Profile filtering matches `pull` and `lock`: without `--profile`, only untagged mappings are synchronized. With `--profile NAME`, untagged mappings and
the mappings tagged with that exact profile are synchronized.

When a mapping's keys file is a symlink (for example to a shared keys file outside the
service folder), `sync` writes the key to the file the link points to and keeps the
symlink intact.

### The keys file stays out of git

Each keys file `sync` writes holds a private key, so `sync` makes git ignore it, as
[`encrypt`](encrypt.md) and [`lock`](lock.md) do: it adds the file to the repository's
`.gitignore` (saying so) and then asks git whether it ignores it. It does so even when the
sync stops part way (an error on another mapping, a Ctrl-C). An entry has no effect on a
file git already tracks, nor on one that a later `!` rule re-includes (in a deeper
`.gitignore`, say), so in those cases `sync` exits 1 and names the file: for a committed
keys file it says which `git rm --cached` to run, to commit that and to rotate the keys
its history holds, and for a `!` rule it says to remove or narrow it. A `.gitignore` that
cannot be read or written is an error too. A keys file the sync did not change (its key
already matched the vault) gets no entry, and `--verify` writes nothing, so it adds none.

## Options

### `--config`, `-c`

Path to sync configuration file (TOML preferred; legacy `pair.txt` still supported). Optional when auto-discovery finds `envdrift.toml` or `pyproject.toml`
(with `[tool.envdrift]`).

```bash
# Preferred: TOML with provider + mappings (auto-discovered, so -c is optional)
envdrift sync

# Explicit path if needed
envdrift sync --config envdrift.toml

# Legacy: pair.txt (requires provider flags)
envdrift sync --config pair.txt -p azure --vault-url https://myvault.vault.azure.net/
```

### `--provider`, `-p`

Vault provider to use. Required when the config doesn’t include a provider (e.g., legacy `pair.txt`); optional otherwise. Use this to override TOML defaults.

Options: `azure`, `aws`, `hashicorp`, `gcp`

TOML configs usually include the provider; pass `--provider` to override.

### `--vault-url`

Vault URL. **Required for Azure and HashiCorp.**

Only required when using legacy configs or overriding the TOML defaults. For
HashiCorp, the standard `VAULT_ADDR` environment variable is also honored as a
fallback. Azure vault URLs must start with `https://`.

### `--region`

AWS region for Secrets Manager. Default: `us-east-1`.

Only required when using legacy configs or overriding the TOML defaults.

### `--project-id`

GCP project ID for Secret Manager. Required for the `gcp` provider unless configured in TOML.

Only required when using legacy configs or overriding the TOML defaults.

### `--verify`

Check only mode. Reports differences without modifying files, git hooks included: with
`[git_hook_check]` configured, a hook that is missing, or that envdrift's checks do not run
in (a Python hook, say), is reported as a warning, which does not change the exit code, and
`envdrift sync` without `--verify` sets it up, or says why it cannot and exits 1. A
`[git_hook_check]` setting that is wrong (an unknown `method`, or
`"precommit.yaml"` without `precommit_config`) exits 1, as it does for `envdrift sync`: it
is wrong in every checkout.

Exits with code 1 when any mapping errors (a mismatch, a missing local key, or a configured secret that is missing from the vault), so CI fails on drift
without needing `--ci`. A mapping whose folder has no env file yet is only skipped after confirming its configured secret exists in the vault — a
deleted vault secret is an error, not a skip.

Every value `.env.keys` holds under the key name is compared with the vault, because dotenvx loads them all: a second line holding another key is a
mismatch even when the first line matches the vault.

### `--force`, `-f`

Force update all mismatches without prompting.

### `--profile`

Process regular (untagged) mappings plus mappings tagged with the selected profile. Mappings tagged with other profiles are skipped.

```bash
# Sync shared mappings plus the local profile; skip other profile mappings
envdrift sync --profile local
```

Without `--profile`, only regular mappings are processed. If the selection is empty, `sync` exits with code 1 instead of reporting an empty run as a
success.

### `--check-decryption`

After syncing, verify that the keys can decrypt `.env` files.

This tests actual decryption using dotenvx to ensure keys are valid. The check
is **non-destructive**: the encrypted file is copied into a throwaway temp
directory and dotenvx decrypts the copy there, so the working-tree file is never
decrypted or rewritten (its bytes are identical before and after, whether the
check passes or fails). dotenvx decrypts with any key it is given, whatever its
name, so the copy gets a keys file holding only the key sync compared with the
vault: the first `DOTENV_PRIVATE_KEY_<ENV>` value of the mapping's keys file. A
second, locally created key in `.env.keys` cannot make the check pass. dotenvx
reads a value such as `a,b` as a key ring of two keys, so a first value that
holds two different keys fails the check instead of passing through either. The
key is staged as the hex digits dotenvx reads from the value, so the next line of
a quoted value never becomes a second key in the copy's keys file. Stray
`DOTENV_PRIVATE_KEY*` variables in your shell are ignored too, and mappings with
relative `folder_path` values (the usual monorepo layout) verify correctly from
the project root.

The check never evaluates a value. `dotenvx decrypt` of a whole file treats each
value the way `dotenvx run` loads it: it expands `$VAR` and runs `$(command)`. So
dotenvx gets only the file's public key and its ciphertexts, single-quoted under
names made up for the run, as [`decrypt`](decrypt.md) hands them over, and prints
the result instead of writing it. A `$(command)` in a value, encrypted or not, is
never run on the machine that runs `sync`, and no decrypted value is written to
disk.

The key counts as verified only when a real ciphertext was decrypted. A file
whose values hold no ciphertext, such as a plaintext file whose comment or value
merely mentions `encrypted:`, gives dotenvx nothing to decrypt, so its row says
`Decryption: skipped (no encrypted file)` and the summary counts it under
`Skipped`, never under `Passed`.

An ephemeral mapping (`ephemeral_keys = true`) has no local key, so it is tested
with the key sync fetched from the vault. dotenvx reads that key from a
`DOTENV_PRIVATE_KEY_<ENV>` variable of its own environment, so the key is never
written to disk. A file the vault key cannot decrypt fails the check, as it would
fail `envdrift pull`.

A row that says `Decryption: FAILED` says why on the next line: dotenvx's own error for
a key that does not decrypt a value, or what kept the key from being tried. That is a
file name or a temp folder dotenvx cannot open, an env file that is not UTF-8 text or
cannot be read, a dotenvx that cannot be found any more, a key value that holds more than
one key, or an error of another kind, named by its type alone (`PermissionError`, say).
A file the line names is the mapping's file, not the copy the check hands dotenvx.

If any decryption test fails, `sync` exits 1 — with or without `--ci`. The
check also refuses to run when dotenvx is not installed: skipping every test
would verify nothing, so `sync` reports the missing binary and exits 1
instead of silently succeeding. Installed means where the check runs dotenvx
from. envdrift looks first in one bin folder, where its installer puts dotenvx:
that of the virtual environment `VIRTUAL_ENV` names, else of the one envdrift
runs from (a uv tool or pipx install included), else of a `.venv` in the
current folder, else the user bin folder (`~/.local/bin`, or
`%APPDATA%\Python\Scripts` on Windows). Then it looks on `PATH`. So a dotenvx
in a virtual environment that is not activated counts, and `sync` no longer
refuses a check it can run. Looking creates no folder. A test that cannot run dotenvx once sync has
started (the binary was removed meanwhile, say) tested no key either, so its
row says `Decryption: FAILED` and the run exits 1; it is never counted as skipped.

### `--validate-schema`

Run schema validation after sync. Like `envdrift validate`, this accepts dotenv keys
such as `2FA_ENABLED`, `X-FEATURE-ENABLED`, and non-ASCII names and validates their
values against the schema's aliases instead of silently skipping them. It also follows
`[validation].strict_extra` as `envdrift validate` does: with `strict_extra = false`, a
variable the schema does not declare is not an error. The setting comes from the TOML
config sync runs with, else from the `envdrift.toml` that `validate` finds. If that
config cannot be read, sync keeps the check for undeclared variables.

A file that fails validation is an error: its row says `Schema: invalid`, the summary
counts it under `Schema Validation`, the run ends with `Sync completed with errors`,
and `--ci` (or `--verify`) exits 1, as `envdrift validate --ci` does for the same file.

`--validate-schema` needs `--schema`. Without a schema nothing could be validated, so
sync refuses to start and exits 1 instead of reporting every mapping as valid. A
mapping whose env file is not created yet (or that has several candidate files) is
skipped by sync, and nothing is validated for it either: its row says
`Schema: not validated (no env file found)`, or `(several env files found)`, and the
summary counts it under `Not validated`, never under `Valid`.

### `--schema`, `-s`

Schema path for validation. Required with `--validate-schema`, and used only with it:
`--schema` without `--validate-schema` validates nothing, so sync refuses to start and
exits 1 instead of syncing as if the schema had been checked.

### `--service-dir`, `-d`

Service directory for schema imports.

### `--ci`

CI mode. Exit with code 1 on any errors.

CI mode never prompts. Without `--force`, a local key that differs from the vault
is not updated, so it is reported as an error rather than skipped, and the run
exits 1: after a key rotation in the vault, a CI runner or cache that still holds
the old key fails instead of passing. The header reads `Mode: CI`. Add `--force`
to install the vault key instead.

```text
  x services/myapp (myapp-key, env: production) - error
    Error: Local value differs from vault and was not updated: this run cannot
prompt to confirm the update (use --force to install the vault key)
```

## Configuration File Format

### TOML Format (recommended)

In `envdrift.toml`:

```toml
[vault]
provider = "azure"  # azure | aws | hashicorp | gcp

[vault.azure]
vault_url = "https://my-keyvault.vault.azure.net/"

[vault.aws]
region = "us-east-1"

[vault.hashicorp]
url = "https://vault.example.com:8200"

[vault.gcp]
project_id = "my-gcp-project"

[vault.sync]
default_vault_name = "my-keyvault"
env_keys_filename = ".env.keys"

[[vault.sync.mappings]]
secret_name = "myapp-key"
folder_path = "services/myapp"

[[vault.sync.mappings]]
secret_name = "auth-service-key"
folder_path = "services/auth"
vault_name = "other-vault"  # Parsed but informational only — does NOT route (see note below)
environment = "staging"     # Use DOTENV_PRIVATE_KEY_STAGING

[[vault.sync.mappings]]
secret_name = "postgres-key"
folder_path = "secrets/postgresql"
environment = "production"  # Use DOTENV_PRIVATE_KEY_PRODUCTION
env_file = "postgresql.env" # Custom dotenv filename inside folder_path

[[vault.sync.mappings]]
secret_name = "myapp-local-key"
folder_path = "services/myapp"
profile = "local"           # Included only with --profile local
```

Place the file in the project root so auto-discovery finds it; pass `-c envdrift.toml` in CI to pin the exact file.

!!! warning "`folder_path` must be an existing directory"
    Each mapping's `folder_path` is validated: a folder that does not exist
    (for example a typo like `servces/api`), or that points at a regular
    file instead of a directory, is reported as a per-mapping
    **error** — the row says `Mapping folder does not exist or is not a
    directory`, the summary counts it under `Errors`, and `sync --ci`,
    `pull`, and `vault-push --all` exit non-zero. Only a *missing env file
    inside an existing folder* is a benign skip ("file not created yet").

!!! note "`vault_name` / `default_vault_name` do not switch the vault"
    `vault_name` (per-mapping) and `default_vault_name` are parsed and accepted
    but are **informational only** — the sync/push engine fetches and pushes
    every secret from the single vault you configured via `--vault-url` /
    `[vault.<provider>]` (or `--region` / `--project-id`). A per-mapping
    `vault_name` does **not** route that secret to a different vault, so
    `vault-push --all` pushes every mapping to the one configured vault. To use a
    separate vault, run a separate config. See the `vault_name` row in
    [configuration.md](../reference/configuration.md) and the note in
    [env-file-sync.md](../guides/env-file-sync.md#mappings).

### Legacy Format (pair.txt)

```text
# Secret name = folder path
myapp-dotenvx-key=services/myapp
auth-service-key=services/auth

# With a vault-name prefix (parsed but informational only — does NOT route)
myvault/api-service-key=services/api
```

**Format:** `secret-name=folder-path` or `vault-name/secret-name=folder-path`

The optional `vault-name/` prefix is parsed for backward compatibility but, like
the TOML `vault_name` field, is **informational only** — the secret is still
fetched from / pushed to the single configured vault (see the note above).

- Lines starting with `#` are comments
- Empty lines are ignored
- Whitespace is trimmed

`pair.txt` is still supported, but TOML is recommended for new setups because it captures provider defaults and mappings together.

## Examples

### Azure Key Vault

```bash
# Basic sync (provider + url in envdrift.toml)
envdrift sync -c envdrift.toml

# Override provider/url on the CLI if needed
envdrift sync -c envdrift.toml -p azure --vault-url https://myvault.vault.azure.net/

# Force update
envdrift sync -c envdrift.toml --force

# Sync regular mappings plus the local profile
envdrift sync -c envdrift.toml --profile local

# Verify mode (CI)
envdrift sync -c envdrift.toml --verify --ci
```

### AWS Secrets Manager

```bash
# Default region (from TOML)
envdrift sync -c envdrift.toml

# Override region
envdrift sync -c envdrift.toml --region us-west-2

# CI mode with decryption check
envdrift sync -c envdrift.toml --check-decryption --ci
```

### HashiCorp Vault

```bash
# Basic sync
envdrift sync -c envdrift.toml

# Production
envdrift sync -c envdrift.toml --verify
```

### CI/CD Integration

These snippets pin `-c envdrift.toml` so CI runs use the intended config even if the working directory differs.
If your pipeline runs at the repo root and auto-discovery is reliable, you can omit `-c`.

#### GitHub Actions

```yaml
jobs:
  sync-keys:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Azure Login
        uses: azure/login@v1
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}

      - name: Sync encryption keys
        run: |
          pip install envdrift[azure]
          envdrift sync -c envdrift.toml --check-decryption --ci
```

#### AWS with OIDC

```yaml
jobs:
  sync-keys:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@v4

      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789:role/github-actions
          aws-region: us-east-1

      - name: Sync encryption keys
        run: |
          pip install envdrift[aws]
          envdrift sync -c envdrift.toml --check-decryption --ci
```

## Modes

### Interactive Mode (default)

Prompts for confirmation when values mismatch.

```text
Value mismatch for myapp-key:
  Local:  <redacted len=64 sha=1a2b3c4d>
  Vault:  <redacted len=64 sha=5e6f7a8b>
Update local file with vault value? (y/N):
```

Answering `n` keeps the local key and reports the service as skipped. The local key
still differs from the vault's, so the summary ends with
`1 update(s) declined: the local key was kept` instead of
`All services synced successfully`. When another service failed, that line follows
`Sync completed with errors`, so the decline is reported either way.

### Verify Mode (`--verify`)

Reports differences without modifying files. Any error — a local/vault mismatch, a missing local key, or a configured secret that is missing from the
vault — makes the command exit 1, with or without `--ci`.

```text
  x services/myapp (myapp-key, env: production) - error
    Error: Local value differs from vault
    Local:  <redacted len=64 sha=1a2b3c4d>
    Vault:  <redacted len=64 sha=5e6f7a8b>
```

Every error row carries its reason. A missing local key is reported with a
message that distinguishes a missing `.env.keys` file from a file that exists
but lacks the expected key:

```text
  x services/myapp (myapp-key, env: production) - error
    Error: DOTENV_PRIVATE_KEY_PRODUCTION missing from services/myapp/.env.keys
```

A mapping whose folder has no env file yet is skipped only after the
configured secret is confirmed to exist in the vault; if the secret is
missing, verify reports an error instead of a skip:

```text
  x services/myapp (myapp-key, env: production) - error
    Error: Secret 'myapp-key' not found in Vault
```

### Force Mode (`--force`)

Updates all mismatches without prompting. Creates backups before updating. A backup holds the same private keys as `.env.keys`, so envdrift makes
sure git ignores it (it adds `<folder>/<keys file>.backup.*`, for example `services/myapp/.env.keys.backup.*`, to `.gitignore` when no existing rule
covers it) before writing it. If a `.gitignore` rule such as `!*.backup.*` would still let git track it, no backup is written and the key is not
updated. A key whose quoted value spans several lines is replaced with all of its lines. A key written as `DOTENV_PRIVATE_KEY_<ENV>:` with the key
on the next line cannot be rewritten in place, and neither can one whose rewrite would change how dotenvx reads another line: that service is
reported as an error with its keys file unchanged. So is a vault key that dotenvx would read back as another value, such as one holding `#` (no
backup is made for it), and a key that another process changed after sync read it (the error names the backup, which is kept).

```text
  ~ services/myapp (myapp-key, env: production) - updated
    Backup: services/myapp/.env.keys.backup.20240115_143022_123456
```

## Output

### Per-Service Status

Each row names the mapping's secret and effective environment alongside the
folder, so two mappings sharing a `folder_path` (for example per-environment
secrets for one service) stay distinguishable:

```text
  + services/myapp (myapp-key, env: production) - created
  ~ services/auth (auth-key, env: production) - updated
  = services/api (api-key, env: production) - skipped
    Values match - no update needed
  = services/web (web-key, env: production) - skipped
    No .env.production file found - skipping
  * services/ci (ci-key, env: production) - ephemeral (key not stored locally)
  x services/broken (broken-key, env: production) - error
```

Icons:

- `+` - Created new .env.keys file
- `~` - Updated existing file
- `=` - Skipped (values match, or env file not created yet)
- `*` - Ephemeral (key fetched from vault, deliberately not stored locally)
- `x` - Error occurred (vault error, or the mapping's `folder_path` does not exist)

A skipped row says why on the line below it, so a mapping whose key needed nothing
(`Values match - no update needed`) is told apart from one that sync could not check:
`No .env.production file found - skipping`, or `Multiple env files found - skipping`
when the folder holds several candidates. `pull` and `lock --sync-keys` print their
rows the same way.

### Decryption Test Results

```text
  + services/myapp (myapp-key, env: production) - created
    Decryption: PASSED
```

### Summary Panel

```text
╭──────────── Sync Summary ────────────╮
│ Services processed: 3                │
│ Created: 1                           │
│ Updated: 1                           │
│ Skipped: 1                           │
│ Errors: 0                            │
│                                      │
│ Decryption Tests:                    │
│   Passed: 2                          │
│   Failed: 0                          │
╰──────────────────────────────────────╯
All services synced successfully
```

When ephemeral mode is in use, the summary adds an `Ephemeral:` line counting
the services whose keys were fetched but deliberately not stored locally:

```text
│ Skipped: 0                           │
│ Ephemeral: 1 (not stored locally)    │
│ Errors: 0                            │
```

With `--validate-schema`, the summary adds the schema results. An invalid file
makes the run end with `Sync completed with errors`. A `Not validated:` line counts
the mappings that had no env file to validate, and appears only when there are any:

```text
│ Schema Validation:                   │
│   Valid: 1                           │
│   Invalid: 1                         │
│   Not validated: 1                   │
╰──────────────────────────────────────╯
Sync completed with errors
```

## Exit Codes

| Code | Meaning                                                                  |
| :--- | :------------------------------------------------------------------------ |
| 0    | Success (all synced, no errors)                                            |
| 1    | Error (vault error, sync failure, decryption failure)                      |
| 1    | `--ci`: any per-mapping error, including a `folder_path` that does not exist |
| 1    | `--ci` without `--force`: a local key differs from the vault (not updated) |
| 1    | `--ci --validate-schema`: an env file failed schema validation              |
| 1    | `--validate-schema` without `--schema` (nothing would be validated)         |
| 1    | `--schema` without `--validate-schema` (the schema would not be used)       |
| 1    | `--check-decryption`: any decryption test failed (even without `--ci`)     |
| 1    | `--check-decryption`: dotenvx is not installed (nothing can be verified)    |
| 1    | git would stage a keys file sync wrote (it tracks it, or a `!` rule re-includes it) |

## Authentication

### Azure Key Vault

Uses Azure Identity's `DefaultAzureCredential`, which tries in order:

1. Environment variables (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`)
2. Managed Identity (in Azure)
3. Azure CLI (`az login`)
4. VS Code Azure extension
5. Interactive browser

### AWS Secrets Manager

Uses boto3's credential chain:

1. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`)
2. Shared credential file (`~/.aws/credentials`)
3. IAM role (EC2, ECS, Lambda)

### HashiCorp Vault

For `sync`, the only supported authentication method is the `VAULT_TOKEN` environment variable.
(The vault client also accepts a `token` parameter, but that is internal/programmatic only and is not exposed as a CLI flag.)

## Security Notes

- `.env.keys` files are created with `600` permissions (owner read/write only)
- Backups are created before updates
- Never commit `.env.keys` to version control
- `sync` adds each keys file it writes to `.gitignore`, and exits 1 when git would still
  stage it (see [The keys file stays out of git](#the-keys-file-stays-out-of-git))

## See Also

- [encrypt](encrypt.md) - Check/perform encryption
- [decrypt](decrypt.md) - Decrypt .env files
- [Env File Sync Guide](../guides/env-file-sync.md) - Detailed setup guide

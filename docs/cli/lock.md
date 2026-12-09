# envdrift lock

Verify keys and encrypt all env files (opposite of pull - prepares for commit).

## Synopsis

```bash
envdrift lock [OPTIONS]
```

## Description

The `lock` command is the opposite of `pull`. While `pull` syncs keys and decrypts files for
development, `lock` verifies keys and encrypts files before committing.

The **key-sync/verify** part of this workflow is dotenvx-only. The encrypt step
itself uses your configured backend, so `lock` *can* drive SOPS encryption when a
`[vault.sync]` section is present — but the recommended SOPS path is plain
`envdrift encrypt`. See the [SOPS Backend Guide](../guides/sops.md#using-pull-and-lock-with-sops).

This command ensures your environment files are properly encrypted before committing. It can:

1. **Verify key consistency** - Check that local `.env.keys` match vault secrets (prevents key drift)
2. **Sync keys from vault** - Optionally fetch keys from vault to ensure consistency
3. **Encrypt env files** - Encrypt all decrypted `.env.<environment>` files using the configured backend (dotenvx or SOPS)

This is the recommended command before committing changes to ensure:

- Local encryption keys are in sync with the team's vault keys
- All .env files are properly encrypted
- No plaintext secrets are accidentally committed

Configuration is auto-discovered from:

- `pyproject.toml` with `[tool.envdrift.vault.sync]` section
- `envdrift.toml` with `[vault.sync]` section
- Explicit `--config` file

## Options

### `--config`, `-c`

Path to sync configuration file (TOML preferred; legacy `pair.txt` still supported).

```bash
# Auto-discover (recommended)
envdrift lock

# Explicit config
envdrift lock -c envdrift.toml
```

### `--provider`, `-p`

Vault provider to use. Options: `azure`, `aws`, `hashicorp`, `gcp`.

Usually read from TOML config; use this to override.

### `--vault-url`

Vault URL. Required for Azure and HashiCorp providers.

Usually read from TOML config; use this to override.

### `--region`

AWS region for Secrets Manager. Default: `us-east-1`.

### `--project-id`

GCP project ID for Secret Manager. Required for the `gcp` provider unless configured in TOML.

### `--force`, `-f`

Force encryption without prompting.

Without `--force`, `lock` asks before it encrypts each file. A file you decline stays in
plaintext, so `lock` does not say the files are encrypted and ready to commit: it names
each declined file and exits 1.

```bash
envdrift lock --force
```

### `--profile`

Process all regular (non-profile) mappings plus the mapping tagged with this profile.

```bash
# Lock regular mappings plus the 'local' profile
envdrift lock --profile local
```

### `--verify-vault`

Verify that local `.env.keys` match vault secrets before encrypting.

This helps detect key drift where a developer may have re-encrypted with a new key that doesn't match the team's shared vault key.

Verification is strict: a mapping that **cannot** be verified — missing
`.env.keys`, a missing key entry, a missing or empty vault secret, or a vault
access error — fails the same way a key mismatch does. Every value `.env.keys`
holds under the key name is compared with the vault key, because dotenvx loads
them all: a first line that matches the vault does not hide a second key. When any mapping fails
verification, `lock` exits 1 **before** encrypting anything (even with
`--force`, which only skips prompts). This prevents the encryption step from
silently minting a fresh local-only key that the rest of the team cannot
decrypt with the vault key. Repair with `envdrift lock --sync-keys` (fetch
keys from vault) or `envdrift vault-push` (publish local keys), or rerun
without `--verify-vault` to encrypt without verification.

```bash
envdrift lock --verify-vault
```

### `--sync-keys`

Sync keys from vault before encrypting. This implies `--verify-vault`.

Use this to ensure your local keys are up-to-date with vault before encrypting.

The same hard-failure contract applies: when any mapping's key fails to sync
(missing vault secret, vault error), `lock` exits 1 **before** encrypting
anything — even with `--force`. Encrypting past a failed sync would mint a
fresh local-only key for the very mapping whose vault key is unavailable.
The verification phase checks that every configured vault secret exists and
contains usable key material even when its mapping has no local env file yet;
an unavailable or unusable secret is an error, not a successful skip.

Without `--force`, `lock` asks before it replaces a local key that differs from the
vault's. Declining keeps a key the vault does not hold, so `lock` names the mapping and
exits 1 **before** encrypting anything, as `--verify-vault` does for the same mismatch.

With `ephemeral_keys = true`, the key fetched from the vault is never written to disk.
`lock` writes its public key into the file's header and dotenvx encrypts with it, so the
vault key decrypts the file and no keys file is created. A vault value that is not a
dotenvx key is an error for that file, and nothing is encrypted with it. Run
`lock --sync-keys` for an ephemeral mapping: plain `lock` does not fetch the vault key.
A keys file left in the folder from before does not hold the mapping's key, so `lock`
leaves the key names in it as they are, and an old key there does not stop the encryption.
dotenvx still reads and rewrites that file, so one that is not valid UTF-8 is an error and
nothing is changed.

```bash
envdrift lock --sync-keys
```

### `--check`

Check encryption status only (dry run). Reports what would be encrypted without making changes.

A file counts as encrypted only when **no plaintext value remains** — the same predicate
`envdrift push` uses, applied to every backend (dotenvx and SOPS alike). A mixed file
holding even one freshly added plaintext secret fails the check, no matter how many other
values are already ciphertext. The plaintext `DOTENV_PUBLIC_KEY_*` header line and SOPS's
`sops_*` metadata trailer are ignored, so fully-encrypted files pass regardless of how few
variables they hold.

`lock --check` is deliberately **stricter** than `envdrift encrypt --check`: the latter
flags only values that look like secrets (sensitive names, suspicious values, or
schema-marked fields), while `lock --check` fails on *any* plaintext value left in a file
that is supposed to be fully encrypted.

Exits 1 when any file still needs encryption (including, with `--all`,
partial-encryption `.secret` files); exits 0 only when everything is encrypted.

With `--sync-keys`, `--check` verifies local keys against the vault in read-only mode
(like `sync --verify`): missing or differing local keys are reported as errors without
prompting, creating backups, or writing any keys file, while ephemeral mappings still
fetch their vault key in memory to check the encrypted files.

It sets up no git hooks either. With `[git_hook_check]` configured, a hook that is
missing (from `.git/hooks`, or `.pre-commit-config.yaml`), or that envdrift's checks do
not run in (a Python hook, say), is reported as a warning, and the exit code stays the
verdict on the files: `envdrift lock` without `--check` sets the hook up, or says why it
cannot and exits 1. A `[git_hook_check]` setting that is wrong (an unknown
`method`, or `"precommit.yaml"` without `precommit_config`) exits 1, as it does for
`envdrift lock`: it is wrong in every checkout.

```bash
envdrift lock --check
```

### `--all`

Include partial encryption files in the locking process. When set:

1. **No longer skips combined files** - Partial encryption combined files (e.g., `.env.production`) get encrypted like regular files
2. **Encrypts `.secret` files** - Ensures partial encryption secret files are also locked, and lifts the
   `skip-worktree` mark `pull-partial` set, as `push` does. Run from a `pre-commit` hook of `git commit <path>` or
   `git commit -a`, the index git keeps may keep that mark: lock then names the file and exits 1
   (see [push](push.md#safety-guarantees))
3. **Deletes combined files** - Removes the merged combined files after locking

This is useful when you want to lock everything and clean up generated files before committing.

> **Secrets-only environments are skipped — but still checked.** Combine-mode handling
> does not apply to environments configured with `secrets_only = true` — they have no
> combined file and are encrypted in place with `envdrift push`. `lock --all` reports
> them as skipped and leaves them untouched. If a skipped environment still holds
> plaintext secrets, the final summary says so and `lock --all` exits 1 instead of
> printing the green "ready to commit" banner — run `envdrift push` to encrypt them.

```bash
# Lock everything including partial encryption files
envdrift lock --all

# Force mode with partial encryption
envdrift lock -f --all

# Check what would happen
envdrift lock --check --all
```

## Keys and the keys file

`lock` encrypts with the key the folder already holds. For each mapping it hands dotenvx
the keys file named by `[vault.sync] env_keys_filename` (default `.env.keys`) and the
mapping's `environment`, so the key held as `DOTENV_PRIVATE_KEY_<ENVIRONMENT>` is written
into the file's header before dotenvx runs. The same rules as
[`encrypt`](encrypt.md#safety-guarantees) apply: two different keys under that name, a value
that is not a dotenvx key, a file already encrypted under another public key, or a file with
encrypted values but no public key is refused with both files left as they were, and if dotenvx still creates or replaces a key, or leaves
the file without the held key's public key, both files are put back and the file counts as an
error. An already encrypted file is checked the same way: a held value that is not a dotenvx
key, or that is not the key of the file's public key, is an error, not "already encrypted", and
so is a held key for a file whose encrypted values have no public key to check it against.

A custom filename (`env_file = ".env.prod"` for `environment = "production"`) has its key
renamed to the canonical `DOTENV_PRIVATE_KEY_<ENVIRONMENT>`. A different key that is already
under the canonical name is never overwritten: the file is reported as an error naming both
keys, and neither file is changed.

So does a plain `.env`. dotenvx names its key a bare `DOTENV_PRIVATE_KEY`, which
`vault-push --all` and `lock --verify-vault` never found, so the mapping could not be pushed
or verified. `lock` renames that key to `DOTENV_PRIVATE_KEY_<ENVIRONMENT>`, and the file's
`DOTENV_PUBLIC_KEY` header to `DOTENV_PUBLIC_KEY_<ENVIRONMENT>`, the names `sync` and
`pull` already use for it. A folder locked before keeps its bare key until the next `lock`
renames it; `lock --check` changes nothing and reports that it would. Until then
`lock --verify-vault` fails for that folder, because it checks the key under its canonical
name before the encryption step renames anything: run a plain `lock` (or `pull`) once first.

`lock` renames that metadata (the file's `DOTENV_PUBLIC_KEY_*` line, its `# <file>` line and
the key's name in the keys file) before it decides what to do with the file. The rename stays
when `lock` encrypts the file, re-labels its key or finds it already encrypted. When it refuses
the file, undoes a re-label, fails the encryption or you decline the prompt, it puts both files
back byte for byte, so "nothing was changed" holds. A file that something else changed in the
meantime, such as a keys file another mapping shares, is left as it is.

An already-encrypted file must be encrypted with the key held for it. When the key name
holds two different keys, or the file's public key is not the held key's, the file is an
error (also with `--check`), not "already encrypted". After `--sync-keys` replaces a local
key with the vault's, a file still encrypted under the replaced key is such an error: the
replaced key is kept in `<env_keys_filename>.backup.<timestamp>` next to the keys file
(`.env.keys.backup.<timestamp>` by default), so decrypt the file with it and lock again.
For an ephemeral mapping, the held key is the vault key `--sync-keys` fetched:
a file whose public key is not the vault key's, or that holds encrypted values but no
public key, is an error, and no local keys file is consulted or re-labeled.
A public key that matches the held key is not enough, since each value keeps the key it was
encrypted with (one copied in from another environment's file, say). Whether the key lives
in the keys file or was fetched for an ephemeral mapping, dotenvx decrypts every encrypted
value with that held key alone, and discards it: the key is passed in its environment and
never written to disk, and the file is checked as a copy in a temporary directory, so no
other key in a keys file beside it is read. A value it cannot decrypt makes the file an
error naming the held key and the value, also with `--check`, and a partially encrypted
file is checked before `lock` re-encrypts it. When dotenvx cannot run that check, the file
is an error too: `lock` never reports a file it could not check as encrypted with the held
key.

When a file was encrypted under another name (for example `.env.local` renamed to
`.env.localenv`), `lock` finds the key by the file's public key and saves the same key under
the expected name, renaming the header to match. Nothing is re-encrypted and the old key line
is kept. `--check` reports it as `would re-key`. A keys file or env file that is a symlink
stays a link, and the file it points to gets the new name, as dotenvx writes through a link:
the link used to become a regular file holding a copy of the key, while the shared keys file
it pointed to kept the old name.

### The keys file stays out of git

dotenvx writes a new private key to the keys file when the folder holds none. After it is
done with the files, `lock` makes git ignore each keys file it wrote or used, as
[`encrypt`](encrypt.md) does. With `--all` that includes the `.env.keys` next to each
partial-encryption `.secret` file, where dotenvx writes the key it encrypts that file
with. It also includes each keys file `--sync-keys` writes the vault key to, even when
`lock` then stops before encrypting (a declined update, a key that failed to sync, a
Ctrl-C during the sync) or skips that mapping's file. For each keys file, `lock` adds it to the repository's
`.gitignore` (saying so) and then asks git whether it ignores it. An entry has no effect on
a file git already tracks, nor on one that a later `!` rule re-includes, so in those cases
`lock` exits 1 and names the file, never saying the files are ready to commit. For a
committed keys file it says to run `git -C <folder> --literal-pathspecs rm --cached -- <name>`,
commit that, and rotate the keys its history holds: git runs in the keys file's folder, where
it finds the repository that tracks the file (a submodule's, say), and reads the name
literally, so a `*`, `?` or `[` in it names no other file. For a `!` rule, it says to remove or
narrow it. A `.gitignore` that cannot be read or written is an error too. `--check` changes
nothing — even with `--sync-keys` — so it writes no keys file and adds no `.gitignore`
entry. A keys file that is a symlink is two paths to git, the
link and the file it points to, and each is gitignored and checked where git would stage
it, as `encrypt` does: a committed link is an error as well.

## Smart Encryption

When `smart_encryption` is enabled in your configuration, the `lock` command will skip
re-encryption if the file content hasn't changed. This reduces unnecessary git noise
caused by non-deterministic encryption algorithms used by dotenvx and SOPS.

### The Problem

Both dotenvx (ECIES) and SOPS use encryption that produces different ciphertext each time,
even for identical plaintext. This means:

- Decrypting and re-encrypting an unchanged file creates a "modified" file in git
- Git history becomes cluttered with meaningless changes
- Code reviews show confusing diffs

### The Solution

With smart encryption enabled:

1. Before re-encrypting, the command compares current content with the decrypted git version
2. If content is unchanged, it restores the original encrypted file from git
3. No new ciphertext is generated, so git shows no changes

### Configuration

Enable in your `envdrift.toml`:

```toml
[encryption]
backend = "dotenvx"
smart_encryption = true
```

### Example Output

```text
Step 1: Encrypting environment files...

  = .env.production - skipped (content unchanged, restored encrypted version from git)
  + .env.staging - encrypted
```

## Examples

### Basic Lock

```bash
# Encrypt all env files
envdrift lock
```

### Verify Keys Then Lock

```bash
# Check keys match vault, then encrypt
envdrift lock --verify-vault
```

### Sync Keys Then Lock

```bash
# Fetch keys from vault, then encrypt
envdrift lock --sync-keys
```

### Check-Only Mode (Dry Run)

```bash
# See what would be encrypted
envdrift lock --check
```

### Lock With Profile

```bash
# Lock a specific profile
envdrift lock --profile local
```

### Lock Including Partial Encryption Files

```bash
# Lock everything, including partial encryption files
envdrift lock -f --all
```

### Force Lock Without Prompts

```bash
# CI-friendly: encrypt all without prompting
envdrift lock --force
```

### Override Provider Settings

```bash
envdrift lock -p azure --vault-url https://myvault.vault.azure.net/
```

## Output

### Without Vault Verification

```text
Lock - Verifying keys and encrypting env files
Provider: azure | Mode: Interactive | Services: 3

Step 1: Encrypting environment files...

  + services/myapp/.env.production - encrypted
  = services/auth/.env.production - skipped (already encrypted)

╭──────────── Lock Summary ────────────╮
│ Encrypted: 1                         │
│ Already encrypted: 1                 │
│ Skipped: 0                           │
│ Errors: 0                            │
╰──────────────────────────────────────╯

Lock complete! Your environment files are encrypted and ready to commit.
```

### With Vault Verification

```text
Lock - Verifying keys and encrypting env files
Provider: azure | Mode: Interactive | Services: 2

Step 1: Verifying keys with vault...

  ✓ services/myapp - keys match vault
  ✗ services/auth - KEY MISMATCH: local key differs from vault!

[ERROR] Found 1 failed key verification(s). Nothing was encrypted.
Run 'envdrift lock --sync-keys' to sync keys from vault, or rerun without
--verify-vault to skip verification.
```

An unverifiable mapping fails the same way (exit 1, nothing encrypted):

```text
Step 1: Verifying keys with vault...

  ✗ services/auth - cannot verify: .env.keys not found

[ERROR] Found 1 failed key verification(s). Nothing was encrypted.
Run 'envdrift lock --sync-keys' to sync keys from vault, or rerun without
--verify-vault to skip verification.
```

A vault secret that cannot be parsed as key material at all (a JSON document without a usable
key field, a multi-line blob with no key line, a binary payload) is reported as
`KEY UNUSABLE` with the shape problem, and the summary counts it as an *unusable vault key*
rather than a failed key verification — fix the secret in the vault; `--sync-keys` cannot install it.

### With Key Sync

```text
Lock - Verifying keys and encrypting env files (profile: local)
Provider: azure | Mode: FORCE | Services: 1

Step 1: Verifying keys with vault...

Processing: . (local-key, env: local)
  + . (local-key, env: local) - created

╭──────────── Sync Summary ────────────╮
│ Services processed: 1                │
│ Created: 1                           │
│ Updated: 0                           │
│ Skipped: 0                           │
│ Errors: 0                            │
╰──────────────────────────────────────╯

Step 2: Encrypting environment files...

  + ./.env.local - encrypted

╭──────────── Lock Summary ────────────╮
│ Encrypted: 1                         │
│ Already encrypted: 0                 │
│ Skipped: 0                           │
│ Errors: 0                            │
╰──────────────────────────────────────╯

Lock complete! Your environment files are encrypted and ready to commit.
```

### With --all (Partial Encryption)

```text
Lock - Verifying keys and encrypting env files
Provider: azure | Mode: FORCE | Services: 3 | Including partial encryption

Step 1: Encrypting environment files...

  + services/api/.env.production - encrypted
  = services/auth/.env.production - skipped (already encrypted)
  + synapse/.env.production - encrypted

Step 2: Processing partial encryption files...

  = synapse/.env.production.secret - skipped (already encrypted)
  - synapse/.env.production - deleted (combined file)

╭──────────── Lock Summary ────────────╮
│ Encrypted: 2                         │
│ Already encrypted: 2                 │
│ Skipped: 0                           │
│ Errors: 0                            │
│ Partial secrets encrypted: 0         │
│ Combined files deleted: 1            │
╰──────────────────────────────────────╯

Lock complete! Your environment files are encrypted and ready to commit.
```

## Warnings and Errors

The `lock` command catches many edge cases and provides helpful warnings and errors:

### Warnings

| Warning                                    | Meaning                                                              |
|:-------------------------------------------|:---------------------------------------------------------------------|
| `no .env.keys file found, new key will be generated` | No keys file (the configured `env_keys_filename`, named in the message) |
| `holds no key for this file`               | The keys file holds other keys, but none whose public key is the file's |
| `{KEY} missing from .env.keys`             | The expected private key for this environment isn't in the keys file  |
| `vault secret is empty`                    | The vault secret exists but has no value                             |
| `vault secret not found`                   | The secret doesn't exist in the vault                                |
| `multiple .env files found`                | Multiple `.env.*` files exist; specify the environment explicitly      |
| `file not found`                           | The expected `.env.<environment>` file doesn't exist                   |
| `partially encrypted (plaintext values remain)` | The file mixes ciphertext with plaintext values; will re-encrypt |
| `partial encryption combined file, use --all to include` | File is a generated combined file; use `--all` to include |

### Errors

| Error               | Meaning                                                |
|:--------------------|:-------------------------------------------------------|
| `KEY MISMATCH`      | Local key differs from vault key - potential key drift |
| `KEY UNUSABLE`      | The vault secret's key material is malformed or unusable - fix the vault secret shape |
| `vault error`       | Failed to access or authenticate with the vault        |
| `encryption failed` | The configured backend (dotenvx or SOPS) failed to encrypt the file |
| `Key sync failed`   | Could not sync keys from vault                         |
| `holds N different keys under ...` | The key name holds more than one key; keep the vault key, delete the other |
| `is not a valid dotenvx key` | The held value is not a key dotenvx can use: nothing was encrypted, and an already encrypted file counts as an error |
| `encrypted with another public key` | The file is not encrypted with the key held for it |
| `holds encrypted values but no DOTENV_PUBLIC_KEY` | Nothing shows which key the values need; restore the file's public-key line |
| `cannot decrypt every value in it` | An ephemeral mapping's vault key does not decrypt a value of the file; replace it with its plaintext |
| `could not check that ... decrypts every value in it` | dotenvx could not run the ephemeral mapping's decryption check, so the file is not reported as encrypted |
| `holds two different keys for <file>` | A custom filename's key and the canonical key differ; neither is overwritten |
| `cannot re-label its key` | The renamed file's key could not be saved under the expected name; nothing changed |

## Exit Codes

| Code | Meaning                                                                                  |
|:-----|:------------------------------------------------------------------------------------------|
| 0    | Success (all files encrypted or verified)                                                  |
| 1    | Error (key mismatch, encryption failure, or vault error)                                   |
| 1    | A mapping's `folder_path` does not exist (broken sync config, reported per row)            |
| 1    | A mapped env file or `.env.keys` cannot be read (e.g. not valid UTF-8) — per-file error    |
| 1    | `--verify-vault`: a mapping failed or could not be verified (nothing is encrypted)         |
| 1    | `--sync-keys`: the update of a key that differs from the vault was declined (nothing is encrypted) |
| 1    | `--check`: one or more files still need encryption                                         |
| 1    | A key name holds two keys, or a file is encrypted with another key than the one held      |
| 1    | A key change was refused (two keys for one file, or dotenvx did not reuse the held key)   |
| 1    | `--all`: a skipped secrets-only environment still holds plaintext (run `envdrift push`)    |
| 1    | A file was left in plaintext because encrypting it was declined at the prompt             |
| 1    | git would stage a keys file `lock` wrote or used (it tracks it, or a `!` rule re-includes it) |

## Configuration File Format

Same as `envdrift pull` and `envdrift sync`. See [sync documentation](sync.md#configuration-file-format) for details.

Example `envdrift.toml`:

```toml
[vault]
provider = "azure"

[vault.azure]
vault_url = "https://my-keyvault.vault.azure.net/"

[vault.sync]
default_vault_name = "my-keyvault"

# Regular mapping (always processed)
[[vault.sync.mappings]]
secret_name = "myapp-key"
folder_path = "services/myapp"
environment = "production"

[[vault.sync.mappings]]
secret_name = "postgres-key"
folder_path = "secrets/postgresql"
environment = "production"  # Key stays DOTENV_PRIVATE_KEY_PRODUCTION
env_file = "postgresql.env" # Encrypt secrets/postgresql/postgresql.env

# Profile mappings (processed only with --profile)
[[vault.sync.mappings]]
secret_name = "local-key"
folder_path = "."
profile = "local"
activate_to = ".env"
```

## Workflow: pull and lock

The `pull` and `lock` commands form a complete development workflow:

```bash
# Starting development (decrypt files)
envdrift pull

# ... make changes to .env files ...

# Before committing (encrypt files)
envdrift lock --verify-vault

# If keys are out of sync
envdrift lock --sync-keys
```

### CI/CD Pre-commit Hook

```yaml
# pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: envdrift-lock
        name: Ensure env files are encrypted
        entry: envdrift lock --check --force
        language: system
        files: ^\.env\.(production|staging|development)$
        pass_filenames: false
```

## Prerequisites

- Cloud vault credentials configured (Azure CLI, AWS credentials, etc.)
- The configured encryption backend installed (`dotenvx` or SOPS)

## See Also

- [pull](pull.md) - Pull keys and decrypt files (opposite of lock)
- [sync](sync.md) - Sync keys only (without encryption/decryption)
- [encrypt](encrypt.md) - Encrypt a single .env file
- [decrypt](decrypt.md) - Decrypt a single .env file
- [vault-push](vault-push.md) - Push keys to vault
- [vault-pull](vault-pull.md) - Config-free single-secret pull + decrypt

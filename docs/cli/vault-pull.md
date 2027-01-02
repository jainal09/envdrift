# envdrift vault-pull

Pull a single encryption key from a cloud vault into a local `.env.keys` file.
This command is specific to dotenvx keys; SOPS users should use their SOPS key management workflows.

## Synopsis

```bash
envdrift vault-pull [OPTIONS] {folder} {secret_name}
```

## Description

The `vault-pull` command is the **config-free, single-secret inverse** of
[`vault-push`](vault-push.md). It fetches one secret from a cloud vault, writes
the `DOTENV_PRIVATE_KEY_<ENV>` key into `<folder>/.env.keys`, and — by default —
decrypts the matching `.env.<env>` file so a single command onboards a developer
with **no TOML configuration required**.

This complements [`envdrift pull`](pull.md), which requires a `[vault.sync]`
configuration and operates on multiple services. Use `vault-pull` when you just
need one secret and don't want to maintain a sync config.

Supported vault providers:

- **Azure Key Vault** - Microsoft Azure's secret management service
- **AWS Secrets Manager** - Amazon Web Services secret storage
- **HashiCorp Vault** - Open-source secrets management
- **GCP Secret Manager** - Google Cloud secret storage

## Modes

### Pull key and decrypt (default)

Fetches the secret, writes the key to `.env.keys`, and decrypts `.env.<env>`.

```bash
envdrift vault-pull ./services/myapp my-secret-name --env production \
  -p azure --vault-url https://myvault.vault.azure.net/
```

This fetches `my-secret-name`, writes `DOTENV_PRIVATE_KEY_PRODUCTION` to
`./services/myapp/.env.keys`, and decrypts `./services/myapp/.env.production`.

If the `.env.<env>` file has no encrypted values, `vault-pull` still writes the
key, leaves the file unchanged, prints a `Nothing to decrypt` warning, and exits 0.

For a custom dotenv filename, pass `--env-file` while keeping `--env` as the key
suffix:

```bash
envdrift vault-pull ./secrets/postgresql postgres-key --env production \
  --env-file postgresql.env -p azure --vault-url https://myvault.vault.azure.net/
```

### Pull key only (skip decryption)

Use `--no-decrypt` to only write the key without touching the `.env.<env>` file.

```bash
envdrift vault-pull ./services/myapp my-secret-name --env production --no-decrypt \
  -p azure --vault-url https://myvault.vault.azure.net/
```

### A different local key is never replaced silently

When `.env.keys` already holds a `DOTENV_PRIVATE_KEY_<ENV>` that differs from the vault's
key, `vault-pull` refuses, changes nothing and exits 1 (with or without `--no-decrypt`).
The local key may be the only copy of the key a local file is encrypted with. Every value
the file holds under that name is compared, because dotenvx loads them all: a first line
that matches the vault does not hide a second, different one.

Push the local key first with [`vault-push`](vault-push.md), or re-run with `--force` to
replace it. `--force` first backs up `.env.keys` as `.env.keys.backup.<timestamp>` and makes
sure git ignores the backup (it adds `<folder>/.env.keys.backup.*` to `.gitignore` when no
existing rule covers it), then writes the vault's key. If the backup cannot be made, or a
`.gitignore` rule would still let git track it, `.env.keys` is left unchanged (the `.gitignore`
entry may already have been added). A key that already matches the vault is left as it is.
A key whose quoted value spans several lines is replaced with all of its lines. A key written
as `DOTENV_PRIVATE_KEY_<ENV>:` with the key on the next line, which dotenvx also reads, cannot
be rewritten in place: the command fails and `.env.keys` is left unchanged. Write it as
`DOTENV_PRIVATE_KEY_<ENV>=<key>` and re-run. The command also fails, with `.env.keys`
unchanged, rather than change how dotenvx reads any other line of the file, or write a vault key
that dotenvx would read back as another value, such as one holding `#`; such a key is refused
before any backup is made. If another process changes the key after `vault-pull` read it,
nothing is written either: run the command again. With `--force`, the error names the backup it
made, which is kept.

### The keys file stays out of git

`.env.keys` holds a private key, so `vault-pull` makes git ignore the file when it writes the
key to it, as [`sync`](sync.md#the-keys-file-stays-out-of-git) does: it adds the file to the
repository's `.gitignore` (saying so) and then asks git whether it ignores it. When git would
still stage it (git tracks it, or a `!` rule re-includes it) or `.gitignore` cannot be read or
written, `vault-pull` names the file and the fix, and exits 1 before it decrypts anything. A
keys file it did not change (the key was already there, or the write was refused) gets no entry.
With `--env-file`, giving the key its canonical name in the keys file is a change too, and is
checked the same way before anything is decrypted.

Where git cannot answer (the folder has a `.git` and no `git` is on `PATH`, or git refuses the
checkout for its "dubious ownership"), `vault-pull` exits 1 the same way, with
`git could not say whether it ignores <keys file> (<why>)`. Make git usable there (install it,
or, for an ownership refusal, which `git status` reports, run
`git config --global --add safe.directory <path>`), then check that it ignores the keys file:
`git check-ignore <keys file>` prints the file when it does. When it does not, an entry in
`.gitignore` makes it so, unless git tracks the file or a `!` rule re-includes it: then untrack
the file (`git rm --cached <keys file>`) or remove or narrow that rule, and run the check again.

## Options

### `{folder}`

Path to the folder where the fetched `.env.keys` file is written (and which contains
the `.env.<env>` file to decrypt).

### `{secret_name}`

Name of the secret to fetch from the vault.

### `--env`, `-e`

**Required.** Environment suffix that names the key written to `.env.keys`
(e.g., `--env soak` writes `DOTENV_PRIVATE_KEY_SOAK`). It also selects which
`.env.<env>` file is decrypted unless `--no-decrypt` is used.

The secret value may be stored as either `DOTENV_PRIVATE_KEY_<ENV>=<value>`
(the format written by `vault-push`) or a bare value — both are handled. When
the stored value carries a `DOTENV_PRIVATE_KEY_<SUFFIX>=` prefix, the `<SUFFIX>`
must match `--env`; a mismatch (e.g. a `DOTENV_PRIVATE_KEY_STAGING=` value pulled
with `--env production`) is rejected rather than silently relabeled, so a key
for one environment is never installed as another.

The fetched value is normalized through the same parser used by `envdrift sync`
and `lock --verify-vault` before anything is written, so these storage shapes
all yield the bare key:

- surrounding whitespace and one layer of quotes are stripped (including a
  whole-line-quoted `"DOTENV_PRIVATE_KEY_<ENV>=<key>"` value)
- a JSON key/value document (the AWS console's native storage shape, or a
  HashiCorp KV entry) holding a `DOTENV_PRIVATE_KEY_<ENV>` field has that field
  extracted
- a multi-line `.env.keys` file blob (e.g. pushed with
  `az keyvault secret set --file .env.keys`) has the matching key line extracted

Anything that cannot be reduced to a single key token fails with an error naming
the secret's layout instead of writing a corrupted `.env.keys`: JSON documents
without a usable key field, multi-line documents without a key line, binary
payloads (AWS `SecretBinary` / non-UTF-8 GCP payloads), and values that still
contain whitespace or look like structured documents after normalization.

### `--no-decrypt`

Only write the key to `.env.keys`; do not decrypt the `.env.<env>` file.

### `--force`, `-f`

Replace a different `DOTENV_PRIVATE_KEY_<ENV>` already in `.env.keys`. A gitignored backup
(`.env.keys.backup.<timestamp>`) is made first. Without `--force`, a different local key is
refused and nothing is changed.

### `--env-file`

Custom dotenv filename to decrypt, relative to `{folder}`. This is useful for files
like `postgresql.env` or `dotnet-service-template.env.sqa`. The key name still
comes from `--env`.

### `--config`, `-c`

Path to an `envdrift.toml` config file used to read default provider settings.

### `--provider`, `-p`

Vault provider to use. Required unless configured in `envdrift.toml`.

Options: `azure`, `aws`, `hashicorp`, `gcp`

### `--vault-url`

Vault URL. **Required for Azure and HashiCorp** unless configured in `envdrift.toml`
(for HashiCorp, the standard `VAULT_ADDR` environment variable is also honored as a
fallback). Azure vault URLs must start with `https://`.

### `--region`

AWS region for Secrets Manager. Default: `us-east-1`.

### `--project-id`

GCP project ID for Secret Manager. Required for the `gcp` provider unless configured in `envdrift.toml`.

## Configuration

Provider settings can be read from `envdrift.toml`:

```toml
[vault]
provider = "azure"

[vault.azure]
vault_url = "https://my-keyvault.vault.azure.net/"

[vault.aws]
region = "us-east-1"

[vault.hashicorp]
url = "https://vault.example.com:8200"

[vault.gcp]
project_id = "my-gcp-project"
```

When configured, you can omit the `--provider`, `--vault-url`, and `--project-id` flags.

## Examples

### Azure Key Vault

```bash
# Pull and decrypt
envdrift vault-pull ./services/myapp myapp-key --env production \
  -p azure --vault-url https://myvault.vault.azure.net/

# Using config from envdrift.toml
envdrift vault-pull ./services/myapp myapp-key --env production
```

### AWS Secrets Manager

```bash
envdrift vault-pull ./services/myapp myapp-key --env staging \
  -p aws --region us-west-2
```

### HashiCorp Vault

```bash
envdrift vault-pull ./services/myapp myapp-key --env dev \
  -p hashicorp --vault-url https://vault.example.com:8200
```

### GCP Secret Manager

```bash
envdrift vault-pull ./services/myapp myapp-key --env production \
  -p gcp --project-id my-gcp-project
```

## Output

On success:

```text
Pulled 'myapp-key' -> DOTENV_PRIVATE_KEY_PRODUCTION written to services/myapp/.env.keys
Decrypted services/myapp/.env.production
```

When `.env.keys` already holds the vault's key, nothing is written:

```text
Pulled 'myapp-key' -> DOTENV_PRIVATE_KEY_PRODUCTION already in services/myapp/.env.keys
```

When it holds a different key (no `--force`):

```text
[ERROR] services/myapp/.env.keys already holds a different DOTENV_PRIVATE_KEY_PRODUCTION. vault-pull would
replace it with the vault's key, and anything encrypted with the local key could not be decrypted any more.
Nothing was changed.
```

On error, the command prints a single clean `[ERROR]` line and exits 1 — never
a raw traceback. AWS not-found errors name the region that was searched (the
client defaults to `us-east-1` when `--region` is omitted):

```text
[ERROR] Secret 'myapp-key' not found in azure vault
[ERROR] Secret 'myapp-key' not found in aws vault (region us-east-1)
[ERROR] Folder not found: ./services/typo
[ERROR] Cannot write services/myapp/.env.keys: [Errno 13] Permission denied: ...
```

`{folder}` must be an existing directory; it is validated before the secret is
fetched.

## Exit Codes

| Code | Meaning                                              |
| :--- | :--------------------------------------------------- |
| 0    | Success (key written or already there, file decrypted if applicable) |
| 1    | Error (auth failure, secret not found, decrypt error) |
| 1    | `.env.keys` holds a different key and `--force` was not given (nothing changed) |
| 1    | `--force`: the backup could not be made (nothing changed) |

## Authentication

`vault-pull` uses the same credential chains as `vault-push`:

- **Azure Key Vault**: `DefaultAzureCredential` (env vars, Managed Identity, `az login`)
- **AWS Secrets Manager**: boto3 credential chain (env vars, `~/.aws/credentials`, IAM role)
- **HashiCorp Vault**: `VAULT_TOKEN` environment variable
- **GCP Secret Manager**: Application Default Credentials

## `vault-pull` vs `decrypt --verify-vault`

Both commands fetch a key from your vault, but they do very different things — don't confuse them:

| | `vault-pull` | `decrypt --verify-vault` |
| :--- | :--- | :--- |
| **Purpose** | Onboarding — get the key and use it | CI health-check — does the shared key still work? |
| **Writes `.env.keys`?** | **Yes** (a different key only with `--force`, after a backup) | No |
| **Decrypts the real file?** | **Yes** (unless `--no-decrypt`) | No — tests in a throwaway temp dir, then discards |
| **Persists anything?** | Yes | No (prints *"Original file was not decrypted"*) |

Use `vault-pull` to actually fetch a key onto a machine and decrypt. Use
[`decrypt --verify-vault`](decrypt.md) only to verify, in CI, that the vault's
shared key can still decrypt an encrypted file — it never writes the key or
touches the file.

## See Also

- [vault-push](vault-push.md) - Push a single key to a vault (opposite of vault-pull)
- [pull](pull.md) - Config-based, multi-service pull + decrypt
- [decrypt](decrypt.md) - Decrypt an env file using a local key (and `--verify-vault` CI check)
- [Env File Sync Guide](../guides/env-file-sync.md) - Detailed vault setup guide

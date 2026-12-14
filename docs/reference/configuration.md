# Configuration Reference

envdrift can be configured using a TOML configuration file. This page documents all available options.

## Configuration Files

envdrift resolves configuration as follows:

1. An explicit `--config` flag on CLI commands always wins.
2. Otherwise, envdrift walks upward from the current directory to the
   filesystem root. In each directory it checks `envdrift.toml` first, then a
   `pyproject.toml` containing a `[tool.envdrift]` section, before moving to the
   parent directory.

The nearest directory wins overall, and within a single directory `envdrift.toml`
takes precedence over `pyproject.toml`. As a result, a nearer directory's
`pyproject.toml` outranks a farther parent's `envdrift.toml`.

Auto-discovery only considers regular files: a directory (or socket/fifo) that
happens to be named `envdrift.toml` is skipped and the search continues upward.

## Loading Errors and Unknown Keys

A config file that exists but cannot be loaded is a hard error: commands that
consume it (`encrypt`, `decrypt`, `sync`, `pull`, `lock`, `vault-push`,
`vault-pull`, `guard`, `validate`, …) print a one-line message and exit
non-zero instead of silently continuing with default settings. This covers:

- **TOML syntax errors** — `TOML syntax error in <path>: …`. In particular,
  `encrypt`/`decrypt` never fall back to the default dotenvx backend when the
  file configuring a different backend fails to parse.
- **Unreadable files** — `Cannot read config file <path>: …` (for example a
  permissions problem).
- **Wrong-typed or invalid sections** — `Invalid config in <path>: …` (for
  example `vault = "a string"`, a `[[vault.sync.mappings]]` entry missing
  `secret_name`/`folder_path`, or a non-string mapping value such as
  `folder_path = 456` or `env_file = 456`).
- **A boolean setting that is not a TOML boolean** — every option of type `bool`
  accepts only `true` or `false`, without quotes. A quoted `"false"` is a string,
  and it used to be read as on: `ephemeral_keys = "false"` turned ephemeral mode
  on. It is now refused, naming the setting:
  `[vault.sync] ephemeral_keys must be a boolean (true or false), got 'false'`.
  `[partial_encryption]` and `[guardian]` are checked by the commands that use
  them (`push`, `pull-partial`, `pull`, `lock`, `guard`, `agent register`), so a
  mistake there never stops a command that does not read them.

Keys that envdrift does not consume produce a warning on **stderr** (stdout
stays clean for `--json`/`--sarif`/`--format json` consumers), with a
suggestion when a known key is close:

```text
Warning: ./envdrift.toml: unknown config key 'fail_on_severty' in [guard] (did you mean 'fail_on_severity'?)
```

This catches typos that would otherwise silently revert an option — including
security posture knobs like `[guard] fail_on_severity` or `[vault.sync]
ephemeral_keys` — to its default. Tables whose keys are user-defined by design
(`[vault.mappings]`, `[guard.ignore_rules]`, `[precommit.schemas]`) are exempt.

In `pyproject.toml`, findings name the section as you wrote it — a typo'd
`[tool.envdrift.gaurd]` warns with
`unknown config key 'gaurd' in [tool.envdrift] (did you mean 'guard'?)`.

## File Formats

### envdrift.toml

```toml
[validation]
check_encryption = true

[vault]
provider = "azure"
# ... vault settings ...

[encryption]
backend = "dotenvx"
# ... encryption settings ...

[guard]
scanners = ["native", "gitleaks"]
# ... guard settings ...
```

### pyproject.toml

```toml
[tool.envdrift.validation]
check_encryption = true

[tool.envdrift.vault]
provider = "azure"
# ... vault settings ...

[tool.envdrift.encryption]
backend = "dotenvx"
# ... encryption settings ...

[tool.envdrift.guard]
scanners = ["native", "gitleaks"]
# ... guard settings ...
```

## Sections

### [validation] — Validation Settings

Settings under the `[validation]` section, consumed by `envdrift validate`.

> **Note:** `check_encryption` seeds the default for the
> `--check-encryption/--no-check-encryption` flag — passing the flag explicitly
> overrides the config value. `strict_extra` controls whether `validate` checks
> for variables absent from the schema at all.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `check_encryption` | `bool` | `true` | Default for the encryption check; the `--check-encryption/--no-check-encryption` CLI flag overrides it when passed |
| `strict_extra` | `bool` | `true` | When `true`, variables not in the schema are checked (and rejected if the schema sets `extra="forbid"`); `false` skips the extra-variable check entirely |

```toml
[validation]
check_encryption = true
strict_extra = true
```

### [guard] — Secret Scanning Settings

Configuration for the `envdrift guard` command.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `scanners` | `list[string]` | `["native", "gitleaks"]` | Scanners to enable (`native`, `gitleaks`, `trufflehog`, `detect-secrets`, `kingfisher`, `git-secrets`, `talisman`, `trivy`, `infisical`) |
| `auto_install` | `bool` | `true` | Auto-install missing external scanners |
| `include_history` | `bool` | `false` | Scan git history for secrets |
| `check_entropy` | `bool` | `false` | Enable entropy detection in the native scanner |
| `entropy_threshold` | `float` | `4.5` | Minimum entropy to flag a value as suspicious |
| `fail_on_severity` | `string` | `"high"` | Severity threshold used by `envdrift guard --ci` |
| `skip_clear_files` | `bool` | `false` | Skip `.clear` files from scanning entirely |
| `skip_encrypted_files` | `bool` | `true` | Skip findings from files with dotenvx/SOPS encryption markers |
| `skip_duplicate` | `bool` | `false` | Show only unique findings by secret value |
| `skip_gitignored` | `bool` | `false` | Skip findings from files that are in `.gitignore` |
| `ignore_paths` | `list[string]` | `[]` | Glob patterns of paths whose findings guard ignores, for every scanner |
| `ignore_rules` | `dict[string, list[string]]` | `{}` | Per-rule path patterns to ignore (rule ID → glob patterns) |
| `verify_secrets` | `bool` | `false` | Reserved for future verified secret checks |

```toml
[guard]
scanners = ["native", "gitleaks", "trufflehog", "detect-secrets"]
auto_install = true
include_history = false
check_entropy = true
entropy_threshold = 4.5
fail_on_severity = "high"
skip_clear_files = false
skip_encrypted_files = true
skip_duplicate = false
skip_gitignored = false
ignore_paths = ["tests/**", "*.test.py"]
verify_secrets = false

[guard.ignore_rules]
"high-entropy-string" = ["**/*.clear"]
```

Notes:

- `ignore_paths` and `ignore_rules` apply to every scanner. For a file inside the directory guard runs in, a
  relative pattern matches paths below that directory, never the directories above it; see
  [TOML Configuration](../cli/guard.md#toml-configuration) for the exact rule. A pattern without a path separator
  (`node_modules`, `*.env`) is matched against each part of the path below the directory guard runs in (below the scan
  path for a file outside it), so it also hides the files below a directory of that name.
- `skip_encrypted_files` defaults to `true`, so findings from files carrying
  dotenvx/SOPS encryption markers are filtered out unless you set it to `false`.
- `scanners` can be set under `[tool.envdrift.guard]` in `pyproject.toml`.

### [encryption] — Encryption Settings

Configuration for encryption backends.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `backend` | `string` | `"dotenvx"` | Encryption backend: `dotenvx` or `sops` |
| `smart_encryption` | `bool` | `false` | Skip re-encryption when file content is unchanged (reduces git noise) |

```toml
[encryption]
backend = "dotenvx"
smart_encryption = false
```

#### [encryption.dotenvx] — dotenvx Settings

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `auto_install` | `bool` | `false` | Automatically install dotenvx if not found |

```toml
[encryption.dotenvx]
auto_install = true
```

#### [encryption.sops] — SOPS Settings

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `auto_install` | `bool` | `false` | Automatically install SOPS if not found |
| `config_file` | `string` | `null` | Path to `.sops.yaml` configuration file |
| `age_key_file` | `string` | `null` | Path to age private key file |
| `age_recipients` | `string` | `null` | Age public key(s) for encryption |
| `kms_arn` | `string` | `null` | AWS KMS key ARN |
| `gcp_kms` | `string` | `null` | GCP KMS resource ID |
| `azure_kv` | `string` | `null` | Azure Key Vault key URL |

```toml
[encryption.sops]
auto_install = false
config_file = ".sops.yaml"
age_key_file = "~/.config/sops/age/keys.txt"
age_recipients = "age1abc..."
# Or use cloud KMS:
# kms_arn = "arn:aws:kms:us-east-1:123456789:key/abc-123"
# gcp_kms = "projects/my-project/locations/global/keyRings/my-ring/cryptoKeys/my-key"
# azure_kv = "https://my-vault.vault.azure.net/keys/my-key/abc123"
```

### [vault] — Vault Provider Settings

Configuration for cloud vault integration.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `provider` | `string` | inferred | Vault provider: `azure`, `aws`, `hashicorp`, `gcp`. When omitted, it is inferred from the single `[vault.<provider>]` section present (`azure` if none; multiple sections without an explicit provider is an error). |

```toml
[vault]
provider = "azure"
```

#### [vault.azure] — Azure Key Vault Settings

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `vault_url` | `string` | `null` | Azure Key Vault URL (e.g., `https://my-vault.vault.azure.net/`). Must start with `https://`. |

```toml
[vault.azure]
vault_url = "https://my-keyvault.vault.azure.net/"
```

#### [vault.aws] — AWS Secrets Manager Settings

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `region` | `string` | `"us-east-1"` | AWS region |

```toml
[vault.aws]
region = "us-east-1"
```

#### [vault.hashicorp] — HashiCorp Vault Settings

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `url` | `string` | `null` | HashiCorp Vault URL. When unset (and no `--vault-url` is passed), the standard `VAULT_ADDR` environment variable is used. |

```toml
[vault.hashicorp]
url = "https://vault.example.com:8200"
# Token is read from VAULT_TOKEN environment variable
```

#### [vault.gcp] — GCP Secret Manager Settings

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `project_id` | `string` | `null` | GCP project ID |

```toml
[vault.gcp]
project_id = "my-gcp-project"
```

### [vault.sync] — Vault Sync Settings

Configuration for the `envdrift sync`, `envdrift pull`, and `envdrift lock` commands.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `default_vault_name` | `string` | `null` | Default vault name for mappings |
| `env_keys_filename` | `string` | `".env.keys"` | Name of the keys file; every dotenvx call of `sync`, `pull`, `lock` and `vault-push --all` uses it |
| `max_workers` | `int \| None` | `null` | Parallel workers for pull/lock file operations |
| `ephemeral_keys` | `bool` | `false` | Never store `.env.keys` locally; fetch from vault on-demand |

```toml
[vault.sync]
default_vault_name = "my-keyvault"
env_keys_filename = ".env.keys"
max_workers = 4
ephemeral_keys = false  # Set true to never store keys locally
```

#### [[vault.sync.mappings]] — Sync Mappings

Each mapping defines how a vault secret maps to a local service directory.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `secret_name` | `string` | **required** | Name of the secret in the vault |
| `folder_path` | `string` | **required** | Local folder containing `.env.keys` |
| `vault_name` | `string` | `null` | Parsed but informational only — every mapping is fetched from the single vault you configured via `--vault-url` / `[vault.<provider>]`. See the note in [env-file-sync.md](../guides/env-file-sync.md#mappings). |
| `environment` | `string` | `null` (resolves to profile name, else `"production"`) | **Identity** — which `.env.<environment>` file this mapping targets and which `DOTENV_PRIVATE_KEY_<ENVIRONMENT>` key it reads/writes. Always runs (unless filtered out by `profile`). |
| `env_file` | `string` | `null` | Optional override for the dotenv filename, relative to `folder_path`. Usually unnecessary — common conventions are auto-detected: `.env.<environment>`, `<prefix>.env.<environment>`, infix `<prefix>-<environment>.env`, and a plain `<prefix>.env` for the default environment (e.g. `postgresql.env`). Set `env_file` only for an arbitrary name matching none of those. When set, this exact file is used and `environment` still controls the `DOTENV_PRIVATE_KEY_<ENVIRONMENT>` key name. |
| `profile` | `string` | `null` | **Selector** — tags this mapping as profile-only. Untagged mappings always run. Profile-tagged mappings only run when you pass a matching `--profile <name>` on the CLI. |
| `activate_to` | `string` | `null` | After decrypt, copy the decrypted file to this path. Typical use: `activate_to = ".env"` on a profile mapping so apps that read a plain `.env` get the right one for the active profile. |
| `ephemeral_keys` | `bool` | `null` | Per-mapping override for ephemeral mode (no `.env.keys` written to disk). |

##### `environment` vs `profile` — when to use which

These two fields solve different problems and are often used together:

- `environment` answers **"which file?"** — it pins the mapping to
  `.env.<environment>` and `DOTENV_PRIVATE_KEY_<ENVIRONMENT>`. Use it whenever
  the mapping should always be processed (typical for monorepos where every
  service has its own env).
- `profile` answers **"should this run now?"** — it's a CLI-driven filter.
  Untagged mappings always run; a mapping with `profile = "X"` only runs when
  you pass `--profile X`. Use it when one project has multiple mutually
  exclusive env configs (e.g. local vs prod-debug on the same laptop) and you
  want to switch between them with a flag.

Resolution rule for the effective environment (the `.env.<X>` file name and
`DOTENV_PRIVATE_KEY_<X>` key): **explicit `environment` > `profile` >
`"production"`**. So a mapping with only `profile = "local"` and no
`environment` resolves to `.env.local` / `DOTENV_PRIVATE_KEY_LOCAL`; set
`environment` explicitly to decouple the CLI selector name from the file name.

See [Profiles in the Env File Sync guide](../guides/env-file-sync.md#profiles)
for full worked examples.

```toml
# Basic mapping — always runs, targets .env.production
[[vault.sync.mappings]]
secret_name = "myapp-dotenvx-key"
folder_path = "."
environment = "production"

# Always-runs mapping for a different service + environment
[[vault.sync.mappings]]
secret_name = "service2-key"
folder_path = "services/service2"
environment = "staging"

# Mapping with a custom dotenv filename (auto-detected — env_file not needed)
[[vault.sync.mappings]]
secret_name = "postgres-key"
folder_path = "secrets/postgresql"
environment = "production"  # key stays DOTENV_PRIVATE_KEY_PRODUCTION
# secrets/postgresql/postgresql.env is auto-detected; set env_file only for a
# non-conventional name that none of the detection rules match

# Profile mapping — only runs with `envdrift pull --profile local`.
# `environment` defaults to the profile name, so this targets .env.local
# and uses DOTENV_PRIVATE_KEY_LOCAL.
[[vault.sync.mappings]]
secret_name = "local-dev-key"
folder_path = "."
profile = "local"
activate_to = ".env"  # Copy .env.local to .env after decrypt

# Profile + explicit environment — only runs with `--profile qa-laptop`,
# but the file is .env.staging (decoupled from the CLI selector name).
[[vault.sync.mappings]]
secret_name = "qa-key"
folder_path = "."
profile = "qa-laptop"
environment = "staging"
activate_to = ".env"

# Ephemeral mapping (never stores keys locally for this service)
[[vault.sync.mappings]]
secret_name = "ci-service-key"
folder_path = "services/ci"
ephemeral_keys = true  # Always fetch from vault
```

### [git_hook_check] — Git Hook Enforcement

Configuration for automatic git hook setup checks. When enabled, envdrift
commands install or verify either direct git hooks or a `.pre-commit-config.yaml`
entry. `encrypt` (with or without `--check`), `decrypt`, `lock`, `pull` and `sync` set
the hooks up, and exit 1 when they cannot. `lock --check` and `sync --verify`, which
change nothing, write no hook and no config: they report a hook that is missing, or that
envdrift's checks do not run in, as a warning, which does not change their exit code.
A setting that is wrong (an unknown `method`, or `"precommit.yaml"` without
`precommit_config`) is wrong in every checkout, so every command exits 1 on it, those
two included.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `method` | `string` | `null` | Hook setup method. Use `"direct git hook"` or `"precommit.yaml"` |
| `precommit_config` | `string` | `null` | Pre-commit config path, required when `method = "precommit.yaml"` |

```toml
[git_hook_check]
method = "direct git hook"

# Or:
# method = "precommit.yaml"
# precommit_config = ".pre-commit-config.yaml"
```

The installed pre-commit enforcement runs `envdrift guard --staged --native-only --ci`,
so custom `[vault.sync].mappings.env_file` names are checked before commit.

The direct `pre-push` hook runs `envdrift lock --check` on the working tree, then checks
every commit the push sends. It refuses the push, and names the commit and the file, when
a commit adds or changes:

- a `.env.keys` file;
- an env file the pre-commit guard wants encrypted whose content in that commit is
  plaintext;
- such a file with a plaintext value next to encrypted ones, by the test `lock --check`
  applies to the working tree ("partially encrypted, plaintext values remain"). A `_PLAIN`
  key that dotenvx leaves as it is, and the clear lines of a partial-encryption
  `combined_file`, are not counted.

A later commit that encrypts the file again does not take the plaintext out of the
history, so such a commit has to be rewritten (`git commit --amend`, `git rebase -i`)
before it can be pushed. The same files are let through as before commit: `.env.example`,
`.env.sample` and `.env.template`, `.clear` files and, with `[partial_encryption]`
enabled, a configured `clear_file`, the paths in `[guard] ignore_paths`, and the ones
`[guard.ignore_rules]` lists for `unencrypted-env-file` (`unencrypted-secret-file` for
a `.secret` file).

The commits checked are the ones the remote being pushed to does not have yet: those
that are neither on the ref the push replaces nor on a remote-tracking ref of that remote
(`refs/remotes/<remote>/*`). So a commit merged from another branch of the same remote
is not checked again, and one that only `origin` has is checked when it is pushed to a
second remote. A push to a URL, or to a remote never fetched from, has no remote-tracking
ref: every commit of the pushed branch is checked. So is every commit pushed to a remote
whose `pushurl` is not one of its fetch URLs: its remote-tracking refs are of the repository
it fetches from, not the one the push goes to. A push envdrift cannot work out the
commits of is refused. The rest of the hook still gets git's ref lines on its standard
input.

The hook gives `envdrift pre-push-check` the name of the remote. A `pre-push` hook an
earlier envdrift installed does not, and is out of date: `envdrift lock --check` warns
about it on each push, and the next `envdrift lock`, `encrypt`, `decrypt`, `pull` or
`sync` replaces envdrift's block in it.

With `method = "direct git hook"`, envdrift puts its checks in the `pre-commit` and
`pre-push` hooks of the repository (`.git/hooks`, or the `core.hooksPath` folder). In
an existing hook they go right after the `#!` line, before the hook's own commands, so
they run even when the hook ends in an `exec`, as the pre-commit framework's hook does.
A block of envdrift checks further down the hook, where an older envdrift appended it,
is moved up. The lines from `# >>> envdrift hook: pre-commit` to
`# <<< envdrift hook: pre-commit` (and the `pre-push` pair) are envdrift's: when they
are not the ones this envdrift writes (cut short, edited, or an older envdrift's, which
has no guard step), envdrift replaces them, so keep your own commands outside them. A
hook counts as installed only when the checks envdrift writes, all of them, come before
every command in it: one that only mentions envdrift does not, nor one that has
envdrift's begin and end lines around other lines. When the existing hook is not a shell
script (a Python hook, say: `#!/usr/bin/env python3`, or `#!/usr/bin/env -S python3`), or
its `#!` line gives the shell `-n` (or `-o noexec`), `-s` or `-c`, with which the shell runs
none of the hook's commands (as with bash's `-D`, `--version` and its other options that
print something and exit), envdrift adds nothing to it. The commands that set the hooks
up exit 1 on such a hook: run that program from a shell hook, take that option out of the
`#!` line, or use `method = "precommit.yaml"`. `lock --check` and `sync --verify` report
it as a warning, and their exit code stays their verdict. For a `#!/usr/bin/env` line,
envdrift reads env's options as env does, with their values (`-u NAME`, `-C DIR`, `-S`), so
`#!/usr/bin/env -S -u bash python3` runs python3; a hook whose env has an option envdrift
does not know is refused as well, since that option's value could be taken for the program.
So is one whose `-S` string has quotes, a backslash, a `${NAME}` or a `#` comment, which env
reads and envdrift does not: `#!/usr/bin/env -S -u "foo bash bar" python3` runs python3 too.

### [partial_encryption] — Partial Encryption Settings

Configuration for the partial encryption feature. Two modes are supported — see the
[Partial Encryption Guide](../guides/partial-encryption.md) for full details.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `enabled` | `bool` | `false` | Enable partial encryption |

```toml
[partial_encryption]
enabled = true
```

#### [[partial_encryption.environments]] — Environment Configuration

Each entry in the array configures one environment. Set `secrets_only = true` to use
secrets-only mode; omit it (or set `false`) for the default combine mode.

**Combine mode fields** (used when `secrets_only = false`, the default):

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `name` | `string` | **required** | Environment name |
| `clear_file` | `string` | **required** | Path to plaintext (non-sensitive) variables file |
| `secret_file` | `string` | **required** | Path to secret variables file (encrypted in place) |
| `combined_file` | `string` | **required** | Path to the merged output file written by `push` |

**Secrets-only mode fields** (used when `secrets_only = true`):

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `name` | `string` | **required** | Environment name |
| `secrets_only` | `bool` | `false` | Enable secrets-only mode |
| `secrets_dir` | `string` | **required** | Directory containing secret env files to encrypt/decrypt. Must be set and resolve to a directory; `push` and `pull-partial` refuse `secrets_only = true` without a `secrets_dir`. |
| `pattern` | `string` | `".env*"` | Glob pattern applied inside `secrets_dir`. Non-recursive by default — use `**/.env*` for nested subdirectories. |

Each environment entry is checked by the commands that use it (`push` and
`pull-partial` check every field before they start), not when the config
loads, so a mistake here never stops an unrelated command. A missing field
for the selected mode is an error (e.g. combine-mode entries without
`clear_file`/`secret_file`/`combined_file`, or secrets-only entries without
`secrets_dir`), and so are `enabled` and `secrets_only` values that are not
`true` or `false`: `pull` and `lock` refuse those before they process any
environment.

```toml
# Combine mode — merges .clear + encrypted .secret into a single output file
[[partial_encryption.environments]]
name = "staging"
clear_file = ".env.staging.clear"
secret_file = ".env.staging.secret"
combined_file = ".env.staging"

# Secrets-only mode — encrypts/decrypts secrets_dir in place, configs are never touched
[[partial_encryption.environments]]
name = "production"
secrets_only = true
secrets_dir = "secrets/production/"
pattern = ".env*"
```

### [guardian] — Background Agent Settings

Per-project configuration for the background agent (envdrift-agent), which
watches `.env` files and auto-encrypts them after a period of inactivity.

> **Note:** `enabled = true` does **not** auto-register the project with the
> agent. Registration is explicit — run `envdrift agent register` from the
> project root to add it to
> `~/.envdrift/projects.json`. The daemon then loads the project and honors
> the `[guardian]` settings below. `enabled = false` (the default) tells the
> daemon to skip an already-registered project.

| Option | Type | Default | Description |
|:-------|:-----|:--------|:------------|
| `enabled` | `bool` | `false` | Permit the agent to watch this project (requires explicit `envdrift agent register`) |
| `idle_timeout` | `string` | `"5m"` | Encrypt after the file is idle for this long; format `<number><s\|m\|h\|d>` (e.g. `30s`, `5m`, `1h`) |
| `patterns` | `list[string]` | `[".env*"]` | File patterns to watch |
| `exclude` | `list[string]` | `[".env.example", ".env.sample", ".env.keys"]` | Files to skip |
| `notify` | `bool` | `true` | Show a desktop notification when encrypting |

```toml
[guardian]
enabled = false
idle_timeout = "5m"
patterns = [".env*"]
exclude = [".env.example", ".env.sample", ".env.keys"]
notify = true
```

## Complete Example

```toml
# envdrift.toml

[validation]
check_encryption = true
strict_extra = true

[guard]
scanners = ["native", "gitleaks"]
fail_on_severity = "high"
ignore_paths = ["tests/**"]

[encryption]
backend = "dotenvx"

[encryption.dotenvx]
auto_install = true

[vault]
provider = "azure"

[vault.azure]
vault_url = "https://my-keyvault.vault.azure.net/"

[vault.sync]
default_vault_name = "my-keyvault"
env_keys_filename = ".env.keys"

[[vault.sync.mappings]]
secret_name = "app-prod-key"
folder_path = "."
environment = "production"

[[vault.sync.mappings]]
secret_name = "app-staging-key"
folder_path = "."
environment = "staging"

[[vault.sync.mappings]]
secret_name = "app-local-key"
folder_path = "."
profile = "local"
activate_to = ".env"
```

## Environment Variables

Some settings can be overridden with environment variables:

| Variable | Description |
|:---------|:------------|
| `DOTENV_PRIVATE_KEY` | dotenvx private key for decryption |
| `DOTENV_PRIVATE_KEY_{ENV}` | Environment-specific private key |
| `SOPS_AGE_KEY_FILE` | Path to age private key file |
| `VAULT_TOKEN` | HashiCorp Vault token |
| `AZURE_CLIENT_ID` | Azure service principal client ID |
| `AZURE_CLIENT_SECRET` | Azure service principal secret |
| `AZURE_TENANT_ID` | Azure tenant ID |
| `ENVDRIFT_AZURE_VERIFY_CHALLENGE_RESOURCE` | Set to `0`/`false` to disable the Key Vault challenge-resource check (required for emulators such as Lowkey Vault, whose challenge resource is not `*.vault.azure.net`). Defaults to enabled; malformed values fail loudly |
| `AWS_ACCESS_KEY_ID` | AWS access key |
| `AWS_SECRET_ACCESS_KEY` | AWS secret key |
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to GCP service account key |
| `ENVDRIFT_SCHEMA_EXTRACTION` | Set to skip Settings instantiation during schema extraction |

## See Also

- [Encryption Backends](../concepts/encryption-backends.md) — Compare dotenvx vs SOPS
- [Vault Providers](../concepts/vault-providers.md) — Compare cloud vault providers
- [Env File Sync Guide](../guides/env-file-sync.md) — Detailed vault sync setup

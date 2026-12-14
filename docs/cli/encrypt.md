# envdrift encrypt

Check or perform encryption on .env files using dotenvx or SOPS.

## Synopsis

```bash
envdrift encrypt [OPTIONS] [env_files]...
```

## Description

The `encrypt` command works with [dotenvx](https://dotenvx.com/) or
[SOPS](https://github.com/getsops/sops) to manage encryption of .env files. It can:

- **Check encryption status** - Report which variables are encrypted/plaintext
- **Detect plaintext secrets** - Identify sensitive values that should be encrypted
- **Perform encryption** - Encrypt the file using the selected backend

> Vault verification has moved to `envdrift decrypt --verify-vault`. Use decrypt for drift checks; encrypt no longer supports `--verify-vault`.

If `--backend` is omitted, envdrift uses the configured backend (envdrift.toml/pyproject.toml) or defaults to dotenvx.

### Safety guarantees

The `encrypt` command verifies its own outcome rather than trusting the backend's
exit code (dotenvx can exit `0` without encrypting):

- **Refuses content-free files.** An empty, blank-line-only, or comment-only file
  has no variables to encrypt, so the command declines with a non-zero exit
  instead of letting dotenvx scaffold a placeholder-secrets template into it.
- **Refuses key stores and companion files when encrypting.** `envdrift encrypt .env.keys`
  would encrypt the dotenvx private-key store itself — the keys become
  ciphertext under a brand-new keypair whose private half is never saved,
  permanently locking out every encrypted file in the project — so the command
  refuses any `.keys`/`.example`/`.sample`/`.template` target by name, for
  every backend. The name match is case-insensitive (`.env.KEYS` names the
  same file on macOS/Windows default filesystems), and a renamed or symlinked
  key store (`mv .env.keys prodkeys.env`) is still refused by content: a file
  carrying `DOTENV_PRIVATE_KEY*` entries is never encrypted. With `--check`,
  companions are instead reported as skipped so a pre-commit filename batch
  still checks its secret stores.
- **Handles leading-dash filenames.** A file like `-dash.env` is passed to
  dotenvx as `./-dash.env` so its CLI cannot misparse the name as flags
  (which previously fabricated a different file full of placeholder secrets).
  Use `envdrift encrypt -- -dash.env` so envdrift's own CLI accepts the name.
  A path that starts with whitespace, such as a folder whose name is a space and
  then `partial`, gets the same `./`: dotenvx trims that whitespace off the file it
  encrypts but not off its keys file, so it failed, or encrypted a placeholder file
  it made in `partial/`.
- **Refuses filenames dotenvx cannot turn into a valid key name.** dotenvx derives
  `DOTENV_PRIVATE_KEY_<NAME>` from the filename, so a name with a space or
  non-ASCII character (e.g. `my secrets.env`, `café.env`) encrypts cleanly yet is
  permanently undecryptable. The command refuses such names up front with the
  plaintext intact — rename the file to use only ASCII letters, digits, `.`, `-`
  and `_` (the guard's `[A-Za-z0-9._-]` set, so an accented name like `résumé.env`
  is rejected too).
- **Reports silent encryption failures.** When the key is missing or malformed
  (a `.env.keys` that is a directory, garbage, or a mismatched key), the file is
  re-read after the call; if any plaintext value survives, the command fails
  loudly instead of printing `[OK]`, and names the values left in plaintext.
- **Leaves dotenvx's `_PLAIN` keys to dotenvx.** dotenvx never encrypts a key whose name
  ends with `_PLAIN` (case-sensitive: `NOTE_PLAIN` and `_PLAIN`, not `note_plain`),
  unless an `Envfile` in the directory it runs in sets its own policy. So with the
  dotenvx backend, the outcome check, `push`, `push --check`, `lock` and `lock --check`
  do not count such a value as plaintext the encryption missed, and `push` does not count
  it as encrypted. It is still plaintext: `encrypt --check` and `guard` keep reporting a
  secret-looking value in one, such as `API_KEY_PLAIN=sk_live_...`. With an `Envfile`,
  every plaintext value counts again. SOPS has no `_PLAIN` rule, so nothing changes for it.
  A file of nothing but `_PLAIN` keys holds no ciphertext, and dotenvx leaves it as it
  is: `push`, `push --check`, `lock` and `lock --check` count it as done. A `_PLAIN`
  value that spans lines is one value: a line inside it, such as `TOKEN=hello` or
  `TOKEN=ENC[AES256_GCM,...]`, is no variable of its own.
- **Reads ciphertext in every quote style dotenvx keeps.** dotenvx keeps a value's
  quotes around its ciphertext, backticks included (`` API_KEY=`encrypted:...` ``), so
  the outcome check, `encrypt --check`, `decrypt`, `pull` and `lock` read ciphertext
  inside `"`, `'` or backticks alike, instead of calling a backtick-quoted encryption a
  key problem, or a file whose values are all quoted unencrypted. A comment glued to the
  closing quote (`` PORT=`encrypted:...`#note ``) is no part of the value, as dotenvx
  reads it.
- **Gitignores the key file on failure too.** `.env.keys` is added to `.gitignore`
  after a run that fails its outcome check as well, since dotenvx may already have
  written a new private key to it. A `.gitignore` that is not UTF-8 (a Latin-1 comment,
  say), which git reads without complaint, is extended as it is, byte for byte. When
  `.gitignore` cannot be read or written, `encrypt` exits 1 either way, and the key may be
  on disk by then, so add it to `.gitignore` yourself. After a failed encryption, the
  encryption's error is followed by the warning
  `Could not add .env.keys to .gitignore (<why>): do not commit it.` After a successful
  one, the error is `` Could not add <dir>/.env.keys to .gitignore (<why>), so `git add .`
  would stage the private key it holds ``.
- **Checks that git really ignores the key file.** A `.gitignore` entry has no effect on
  a file git already tracks, nor on one that a later `!` rule re-includes (in a deeper
  `.gitignore`, say). So after the entry is written, git is asked whether it ignores
  `.env.keys`. When it does not, or cannot say, `encrypt` exits 1 even though the file
  was encrypted: for a committed `.env.keys` the error says to run
  `git --literal-pathspecs rm --cached -- .env.keys`, commit that, and rotate the keys its
  history holds; for a `!` rule it says to remove or narrow that rule. For a key file in
  another folder, the command runs git there, where git finds the repository that tracks
  the file: `git -C services/api --literal-pathspecs rm --cached -- .env.keys` for one in a
  submodule, say, which the superproject's git cannot untrack. git reads the name
  literally (`--literal-pathspecs`), so a `*`, `?` or `[` in it names no other file.
- **Keeps a symlinked key file out of git, link and target.** `git add .` stages a
  `.env.keys` that is a symlink as the link itself, and the file it points to as a file of
  its own when that is in a repository. Each gets its `.gitignore` entry and the check, in
  the repository that would stage it: only the target used to, so the link was staged
  without a word. A committed link fails the check too, as a clone without the target has
  a broken link, and dotenvx writes the next private key in its place, where
  `git commit -a` commits it; its `git rm --cached` runs in the link's folder and names
  the link. When the target is the file git tracks, the error names it and says where to
  run `git rm --cached`, `git -C keys --literal-pathspecs rm --cached -- .env.keys` say.
- **Refuses a value dotenvx would cut at a `#`.** dotenvx ends an unquoted value at its
  first `#` and keeps the rest of the line as a comment, while python-dotenv (and so
  envdrift) starts a comment only at a `#` after whitespace. `DB_PASSWORD=hunter2#Spring2024!`
  would be encrypted as `hunter2`, with `#Spring2024!` left in the file as plaintext, and
  `COLOR=#FF0000` not at all. dotenvx `encrypt`, `lock`, `vault-push` and `push` refuse such
  a file before dotenvx runs, name the variables, and change nothing: put each value in
  quotes (`DB_PASSWORD='hunter2#Spring2024!'`) and encrypt again. `NOTE=plain # comment`
  is fine, and so is a `_PLAIN` key, which dotenvx encrypts none of unless an `Envfile`
  sets its own policy (it still reads `DOCS_PLAIN=https://example.com/a#b` only up to the
  `#`). `encrypt --check` reports a file dotenvx already cut this way as holding
  plaintext, not as fully encrypted.
- **Refuses a value dotenvx would leave as it is.** dotenvx loads a value written as
  `DB_PASSWORD: hunter2` like `DB_PASSWORD=hunter2`, but encrypts only `KEY=value` lines,
  and it skips a line whose name it cannot read, such as `CAFÉ=...` or `MY KEY=...`.
  Either value would stay in the file as plaintext. So the same commands refuse such a
  file before dotenvx runs, name the variables and change nothing: write the value with
  `=`, or rename the variable with ASCII letters, digits and underscores. An empty value,
  such as `NOTE: # a comment`, holds nothing to encrypt, and a `_PLAIN` key is plaintext
  by design, unless an `Envfile` where dotenvx runs sets its own policy. A colon line
  after a UTF-8 byte order mark is refused as well, since dotenvx reads past the mark.
  `KEY : value`, with a space before the colon, is no assignment, and the first colon
  ends a name, so `a:b: c` is none either. dotenvx's colon takes a line break as its
  whitespace, so `DB_PASSWORD:` with the value on the next line is refused as well, and
  that line is no variable of its own. Its `=` takes one too: `KEY` alone on a line, with
  `=value` on the next, is `KEY=value` to dotenvx, which encrypts it, so it is not
  refused. A line with nothing before its `=` is no variable to dotenvx, which leaves it
  as it is, so it is refused. `encrypt --check` counts a `KEY: value` line as plaintext
  too, and warns, even when its value is ciphertext with a `#` touching its unquoted end,
  or with text after it in its quotes: dotenvx ends an unquoted value at that `#` and
  keeps the rest of the line as plaintext, and in quotes a `#` is value text. `push` and
  `lock` count such a value as plaintext as well, on its own line or the next, so they
  never skip the file as already encrypted.
- **Encrypts with the key the folder already holds.** dotenvx 2.x creates a brand-new
  key whenever a file has no `DOTENV_PUBLIC_KEY` header, even when `.env.keys` already
  holds the file's key, and the file then needs a key only this machine has. So before
  dotenvx runs, envdrift reads `.env.keys` the way dotenvx reads it (a BOM, `export`,
  spaces around `=`, quotes and inline comments included), takes the key held under the
  name dotenvx gives the file (`DOTENV_PRIVATE_KEY_<ENV>` for `.env.<env>`,
  `DOTENV_PRIVATE_KEY` for `.env`, `DOTENV_PRIVATE_KEY_PROD_EU` for `.env.prod.eu.west`),
  and writes that key's public key into the header, exactly as dotenvx itself would.
  A header for another key is corrected while the file holds no encrypted value yet,
  unless correcting it would drop or change a line python-dotenv reads as a variable,
  other than the header's own (a dropped line that sets a header's name counts too), or
  change a value an expansion such as `${API_KEY:-x}` reads from the header. dotenvx reads a backtick-quoted header value across lines, and
  python-dotenv takes no backtick as a quote, so the line after it can be a variable the
  app loads (`KEY=` included), even one a later line sets again. A name alone on a line is
  a variable too: python-dotenv reads it as unset, so it hides an earlier value of the
  name, and what an expansion of the name gives depends on the environment. Such a line
  is dropped with the header only when no other line sets that name and no expansion
  reads it. Otherwise the command refuses (`could not rewrite it safely`) and changes
  nothing.
  The command refuses, with both files left as they were, when that name holds more
  than one different key, when the value is not a key dotenvx can use (`is not a valid
  dotenvx key`), when the file is already encrypted under another public key, or when it
  holds encrypted values but no public key, so nothing shows which key they need.
  A `.env.keys` that is a directory, unreadable or not UTF-8 is a clean error too.
- **Checks what dotenvx did with the keys.** After dotenvx runs, both files are read
  again. If a key that was there before changed or gained a second value, if dotenvx
  created a new key although one was held, or if the file now carries a public key
  whose private key was not saved, both files are put back byte for byte (line endings
  included) and the command fails instead of printing `[OK]`. Each file is put back on its
  own: when one cannot be, the other still is, and the error names the one that could not.
  An env file that cannot be put back may hold values encrypted with a key dotenvx wrote, so
  the keys file dotenvx wrote is first saved as a gitignored `.env.keys.backup.<timestamp>`.
  If no backup can be made, the keys file is left as dotenvx wrote it: no key is deleted.
- **Keeps a renamed file's header.** A header block under another name is removed only
  when the file's own header is also there. On its own it still holds the public key the
  file's values were encrypted with, so `.env.staging` renamed to `.env.production` keeps
  encrypting with its key instead of getting a second one.
- **Encrypts the file a symlink points to.** An env file that is a symlink stays a link,
  and its target is encrypted, whatever its line endings. Before dotenvx runs, envdrift
  writes the file with CRLF or CR endings turned into LF. That write, and the put-back
  after a failed run, replaced the link with a regular file: dotenvx encrypted the copy,
  and the target, the file git tracks, kept its plaintext behind an `[OK] Encrypted`.

Multiple env files can be passed in one invocation. With `--check`, each secret
store gets its own report, plaintext companions are skipped, and the exit code is 1
if any file should block a commit — this keeps the command usable as a pre-commit
`pass_filenames: true` hook, where every matched staged file is appended to a single
command line. Without `--check`, each file is encrypted in turn.

## Arguments

| Argument      | Description                    | Default |
| :------------ | :----------------------------- | :------ |
| `[env_files]`... | Path(s) to the .env file(s)    | `.env`  |

## Options

### `--check`

Only check encryption status without modifying the file. Exits with code 1 if plaintext secrets are detected.
A backtick-quoted value is judged by the value inside the backticks, which is what dotenvx
encrypts, so `` STRIPE=`sk_live_...` `` is reported as a plaintext secret, with a comment
glued after the closing backtick or not. A `STRIPE: sk_live_...` line, which dotenvx loads
but never encrypts, is a plaintext value as well, though python-dotenv does not read it.

```bash
envdrift encrypt .env.production --check
```

### `--schema`, `-s`

Schema for better sensitive field detection. Fields marked with `json_schema_extra={"sensitive": True}` are checked.
A variable is matched to its field as pydantic-settings matches it, the way `validate`
and `diff` match it: by the field's alias (every `AliasChoices` candidate counts) or by
its field name, with `env_prefix` applied according to `env_prefix_target` (`"variable"`,
`"alias"`, or `"all"`), in the schema's case policy. So `API_KEY` and `api_key` are both
the value of a sensitive field `api_key` under the default case-insensitive matching,
`MYAPP_DB_PASSWORD` is the value of `DB_PASSWORD` under `env_prefix="MYAPP_"`, and
`MYAPP_TOK` is the value of `alias="TOK"` when `env_prefix_target` is `"alias"` or `"all"`.
A variable named exactly like a sensitive field (`DB_PASSWORD` there) is checked as well,
even though the app does not read it under that prefix: by its name it holds that secret,
so `--check` does not let it stay in plaintext. Under `env_nested_delimiter`, the nested
variables of a sensitive field are checked too: each `DB__…` variable of a model field `db`,
and `CONFIG__VALUE` for a field read by `AliasPath("CONFIG", "value")` (`CONFIG__AUTH` and
`CONFIG__AUTH__VALUE` for `AliasPath("CONFIG", "auth", "value")`). Another variable of that
container, such as `CONFIG__REGION`, is not that field's: the schema does not make it
sensitive. A sensitive field of a complex type (a `dict` or a nested model) read by a path is
the exception: every variable under the path's first name still counts as its own.

With `--check`, a schema that cannot be imported fails the check with exit code 1 and
`Could not load schema: …`: without it the check cannot tell which values the schema
marks sensitive. Encryption itself does not consult the schema, so without `--check` a
load failure is only a warning.

```bash
envdrift encrypt .env.production --check --schema config.settings:ProductionSettings
```

### `--service-dir`, `-d`

Directory to add to Python's `sys.path` for schema imports. **Defaults to the current
directory**, as for `validate`, so a schema in your project root imports without this flag.

```bash
envdrift encrypt .env.production --check -s config.settings:Settings -d /app/backend
```

### `--backend`, `-b`

Select the encryption backend (`dotenvx` or `sops`). Defaults to config or dotenvx.

```bash
envdrift encrypt .env.production --backend sops
```

### SOPS Options

- `--sops-config` Path to `.sops.yaml`
- `--age` Age public key(s) for encryption
- `--age-key-file` Age private key file for decryption (sets `SOPS_AGE_KEY_FILE`;
  the explicit flag overrides an ambient `SOPS_AGE_KEY_FILE` export)
- `--kms` AWS KMS key ARN
- `--gcp-kms` GCP KMS resource ID
- `--azure-kv` Azure Key Vault key URL

Re-running `encrypt` on an already-encrypted SOPS file verifies the post-state: a
fully encrypted file is an honest exit-0 no-op (`already encrypted (no change)`),
while surviving plaintext values or recipient flags missing from the file's metadata
fail loudly. A file encrypted with the other backend is refused instead of being
double-encrypted. The refusal rests on the ciphertext the values hold, so a file
`dotenvx decrypt` left with only its `DOTENV_PUBLIC_KEY` header encrypts with SOPS. See the
[SOPS guide](../guides/sops.md#re-running-encrypt-on-an-already-encrypted-file).

## Examples

### Check Encryption Status

```bash
envdrift encrypt .env.production --check
```

Output:

```text
╭─────────────────── envdrift encrypt --check ───────────────────╮
│ Encryption Status: .env.production                             │
╰────────────────────────────────────────────────────────────────╯

File is partially encrypted

Variables:
  Encrypted:  3
  Plaintext:  5
  Empty:      0
  Encryption ratio: 38%

PLAINTEXT SECRETS DETECTED:
  * API_KEY_BACKEND
  * JWT_SECRET

WARNINGS:
  * 'API_KEY_BACKEND' has a value that looks like a secret
  * 'JWT_SECRET' has a name suggesting sensitive data

Recommendation:
  Run: envdrift encrypt .env.production
```

The `Run:` line names the file as one shell word, and is never broken at the terminal's
width, so it runs as printed: a path that needs quotes is quoted for your shell, such as
`Run: envdrift encrypt 'my dir/.env.production'` on Linux and macOS (see
[Output Streams](index.md#output-streams)).

### Check with Schema

```bash
envdrift encrypt .env.production --check --schema config.settings:ProductionSettings
```

With a schema, envdrift knows exactly which fields are sensitive:

```python
class ProductionSettings(BaseSettings):
    DATABASE_URL: str = Field(json_schema_extra={"sensitive": True})
    API_KEY: str = Field(json_schema_extra={"sensitive": True})
    DEBUG: bool = False  # Not sensitive
```

### Encrypt with dotenvx

```bash
envdrift encrypt .env.production
```

This will:

1. Install dotenvx if `encryption.dotenvx.auto_install` is enabled
2. Use the key `.env.keys` already holds for the file, or generate an ECIES
   (secp256k1) keypair when it holds none, encrypt every value with the public
   key (ECIES envelope around an AES-256-GCM payload), and rewrite the file in
   place
3. Create `.env.keys` with the matching private key when a new one was
   generated (never commit this!)

### Encrypt with SOPS

```bash
envdrift encrypt .env.production --backend sops --age age1example
```

SOPS uses `.sops.yaml` (or the key options above) and does not create `.env.keys`.
Ensure the `sops` binary is installed or enable `encryption.sops.auto_install`.

### CI/CD Encryption Check

```yaml
# GitHub Actions
- name: Check secrets are encrypted
  run: |
    envdrift encrypt .env.production --check \
      --schema config.settings:ProductionSettings
```

The command exits with code 1 if plaintext secrets are detected, failing the pipeline.

## Encryption Report

The `--check` option provides a detailed report:

| Section           | Description                                            |
| :---------------- | :----------------------------------------------------- |
| Overall Status    | Fully encrypted, partially encrypted, or not encrypted |
| Variables         | Count of encrypted, plaintext, and empty variables     |
| Encryption Ratio  | Percentage of variables that are encrypted             |
| Plaintext Secrets | Variables detected as secrets but not encrypted        |
| Warnings          | Additional concerns (e.g., credentials in URLs)        |

Encryption-tool bookkeeping is excluded from the counts: dotenvx's plaintext
`DOTENV_PUBLIC_KEY_*` line and SOPS's `sops_*` metadata trailer (`sops_version=`,
`sops_lastmodified=`, the recipient key, `sops_mac=`, …) are neither encrypted nor
plaintext variables, so a fully SOPS-encrypted file reports as fully encrypted. A real
user variable that merely starts with `sops_` (e.g. `sops_token`) is still counted
and scanned.

## How dotenvx Encryption Works

envdrift integrates with [dotenvx](https://dotenvx.com/) for encryption:

1. **Encrypted format**: dotenvx uses ECIES (secp256k1 public-key encryption)
   wrapping an AES-256-GCM payload. Every value is encrypted to the project's
   public key and prefixed with `encrypted:`
2. **Key storage**: The matching private key lives in `.env.keys` (add to
   `.gitignore`); the public key is written into the encrypted file as
   `DOTENV_PUBLIC_KEY_<ENV>` so anyone can encrypt new values without the
   private key
3. **Safe to commit**: Encrypted `.env` files can be committed to git

Example encrypted file:

```bash
#/-------------------[DOTENV_PUBLIC_KEY]--------------------/
DOTENV_PUBLIC_KEY_PRODUCTION="03abc123..."
DATABASE_URL=encrypted:BDQE1234567890abcdef...
API_KEY=encrypted:BDQEsecretkey123456...
DEBUG=encrypted:BDQEfalse1234567890...
#/----------------------------------------------------------/
```

The pinned dotenvx binary quotes the public-key value but writes ciphertext
values unquoted; the example preserves that generated format.

The sensitive-field detection below powers `--check` warnings; it does not make
dotenvx encryption selective. For selective encryption, use
[partial encryption](../guides/partial-encryption.md).

## How SOPS Encryption Works

envdrift shells out to [SOPS](https://github.com/getsops/sops) for encryption:

1. **Encrypted format**: Values use the `ENC[AES256_GCM,...]` format
2. **Key storage**: Keys live in your SOPS setup (age, KMS, PGP, etc.)
3. **Config**: `.sops.yaml` controls which files and keys are used
4. **Idempotent, but verified**: Re-encrypting a file that is already fully
   SOPS-encrypted with the same recipients is a clean no-op (exit 0,
   "already encrypted (no change)"). A pre-commit hook firing twice, a CI
   re-run, or a documented re-run will not fail. The no-op is declared only
   after verifying the post-state: surviving plaintext values, or recipient
   flags absent from the file's metadata, fail loudly instead.
5. **Explicit config is validated**: If you pass `--sops-config` (or set
   `sops_config_file` in `envdrift.toml`) pointing at a path that does not
   exist, encryption fails with `SOPS config file not found: <path>` rather
   than silently falling back to an ambient `.sops.yaml` (which could encrypt
   with the wrong keys).

## Sensitive Detection

envdrift detects sensitive values using:

### Schema-based Detection

Fields with `json_schema_extra={"sensitive": True}`:

```python
API_KEY: str = Field(json_schema_extra={"sensitive": True})
```

### Name-based Detection

Variable names, in any case, that are one of these words or end in one after an underscore:

- `KEY`, `SECRET`, `TOKEN`
- `PASSWORD`, `PASS`, `PASSCODE`, `PASSPHRASE`, `PIN`
- `DSN`

So `PASSWORD` and `DB_PASSWORD` match, while `PASSWORDLESS` and `SPIN` do not. A name
also matches when it starts with `JWT_`, `AUTH_` or `PRIVATE_`, or holds `CREDENTIAL` at
its start or after an underscore (`CREDENTIALS`, `GOOGLE_CREDENTIALS_FILE`). `init` and
`validate` use the same patterns.

### Value-based Detection

Values matching patterns:

- API keys: `sk-*`, `pk-*`, `ghp_*`, `gho_*`, `xox*-*`
- AWS keys: `AKIA*`
- Database URLs with credentials: `postgres://user:pass@...`
- JWT tokens: `eyJ*`

## Exit Codes

| Code | Meaning                                                          |
| :--- | :--------------------------------------------------------------- |
| 0    | No plaintext secrets detected (or encryption successful)         |
| 1    | Plaintext secrets detected (with `--check`) or encryption failed |

## See Also

- [decrypt](decrypt.md) - Decrypt encrypted files
- [validate](validate.md) - Validate with encryption warnings

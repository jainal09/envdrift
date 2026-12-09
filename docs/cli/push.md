# envdrift push

Encrypt secret files for partial encryption workflows.

## Synopsis

```bash
envdrift push [OPTIONS]
```

## Description

The `push` command is part of the [partial encryption](../guides/partial-encryption.md) workflow.
Its exact behaviour depends on the mode configured for each environment:

**Combine mode** (default):

1. Encrypts `.secret` files using dotenvx
2. Combines `.clear` and encrypted `.secret` files into a single output file
3. Adds a warning header to the generated file

**Secrets-only mode** (`secrets_only = true`):

1. Encrypts every file matching `pattern` inside `secrets_dir` in place
2. Does not read or write any configs directory
3. Produces no combined output file

The `pattern` glob is non-recursive by default; use `**/.env*` for nested
subdirectories. `secrets_dir` is required — pushing with `secrets_only = true`
but no `secrets_dir` is refused before anything is encrypted, and so is a
`secrets_only` that is not `true` or `false` (a quoted `"false"`).

The summary panel labels secrets-only counts as **"Encrypted files (secrets-only)"** and
combine-mode counts as **"Encrypted vars"** (and shows both when an
envdrift run mixes the two modes).

In both modes, `push` ensures the dotenvx private-key files are listed in
`.gitignore` so the decryption key is never committed. dotenvx writes the key to
the `.env.keys` next to the file it encrypts, so that is the file `push` ignores:
next to each `secret_file` in combine mode, and in secrets-only mode the
`.env.keys` in `secrets_dir` and in every folder the `pattern` reaches (a
recursive pattern like `**/.env*` gets one key file per folder). The entries are
relative to the repository root, so they still match when `push` runs from a
subdirectory, and gitignore syntax in a path is escaped (a folder named `[prod]` is
written `\[prod]`), so each entry matches exactly that file. An entry is compared with
the lines already there as git reads them: git drops trailing spaces but keeps a leading
one, so a `partial/.env.keys` line is no entry for the keys file of a folder whose name
is a space and then `partial`, and that entry is added. Each entry goes in the
`.gitignore` of the repository the file is in: for a file in a git submodule, the
submodule's, since `git add` there never reads the superproject's `.gitignore`. In
combine mode it also adds each `combined_file` to `.gitignore`. `pull-partial` adds
the same entries.

It then asks git, in each key file's own repository, whether it ignores the file.
A rule can still re-include one after the entry, such as `!.env.keys` in a deeper
`.gitignore`, and then `git add .` would stage the private key. git also never ignores
a file it already tracks: then the key is in the repository, and the message says to run
`git rm --cached` on it and rotate the key. In either case `push` exits 1 with
`git does not ignore <key file>, ...` before any environment runs, so nothing is
encrypted or decrypted. The check fails closed: when git cannot answer
for a key file in a repository (git fails, times out or is not installed), `push`
exits 1 the same way, with `git could not say whether it ignores <key file> (<why>), ...`.
Each combined file gets the same check, since `pull --merge` writes the decrypted secrets
into it: when a rule re-includes it, git tracks it, or git cannot say, `push` exits 1 with
`` git does not ignore <combined file>, the combined file that `pull --merge` writes the
decrypted secrets into, ... `` (or `git could not say ...`), and nothing is encrypted.
`pull-partial` and `pull --merge` make the same checks. `push --check` changes nothing, so it
writes no entries and makes no such check.

When a key file or combined file is a symlink (for example to a shared keys file outside
the repository), both the link itself and the file it points to are added to `.gitignore`
and checked in their own repositories, so `git add` never stages the link either.

This command requires partial encryption to be configured in `envdrift.toml`.

## Safety guarantees

`push` verifies its outcome instead of trusting the encryptor's exit code, and it
fails (exit 1, no success banner) rather than report a false success:

- **Encryption is verified.** After encrypting, `push` re-reads each secret file and
  fails if any plaintext value survived (for example when `.env.keys` is read-only,
  a directory, or malformed — dotenvx only warns and exits 0 in those cases).
- **Empty secret files are refused.** A `.secret` (or secrets-only) file with no
  variable assignments is rejected with "Nothing to encrypt" instead of being handed
  to dotenvx, which would scaffold placeholder secrets into it.
- **Filenames dotenvx cannot turn into a valid key name are refused.** dotenvx
  derives the `DOTENV_PRIVATE_KEY_<NAME>` entry from the filename, so a secret file
  whose name contains a space or non-ASCII character (e.g. `my secret.env`,
  `café.env.secret`) would encrypt cleanly yet be permanently undecryptable. `push`
  refuses such names before invoking dotenvx, leaving the plaintext intact — rename
  the file to use only ASCII letters, digits, `.`, `-` and `_` (the guard's
  `[A-Za-z0-9._-]` set, so an accented name like `résumé.env.secret` is rejected too).
- **The combined file is never replaced with an empty scaffold.** If *both* the
  `clear_file` and the `secret_file` are missing (deleted by mistake, or a path typo
  in `envdrift.toml`), `push` errors out and leaves the existing combined file
  untouched. A single missing source file is still fine.
- **The combined file is written atomically with owner-only permissions** (`0600` on
  POSIX, like `.env.keys`), since it carries the encrypted secret section and holds
  decrypted values after `envdrift pull --merge`.
- **git sees the re-encrypted file.** `pull-partial` marks each decrypted secret file
  `skip-worktree`, so that `git add .` skips it, and `push` lifts the mark once the file is
  encrypted. Run from a `pre-commit` hook of `git commit <path>` or `git commit -a`, git
  gives the hook the index of the commit in progress (`next-index-<pid>.lock`, or
  `index.lock`), and the mark could be lifted there only: git deletes the first when the
  commit ends, and the second when a later hook aborts the commit. The index git keeps
  (`.git/index`, or the one you named with `GIT_INDEX_FILE`) is locked meanwhile and keeps
  its mark, so `git status` would show nothing and the new ciphertext would never be
  committed. So when that index marks the file, `push` lifts the mark nowhere and exits 1
  (which stops the commit) with `<file> is encrypted, but git may not see its new
  ciphertext: ...`, naming the index git gave the hook. Since the mark stays in the hook's
  index too, a hook that runs `push` again (`envdrift push || envdrift push`) fails again.
  A secret file that git has never committed (untracked, or staged only) is another case.
  When `git commit <path>` does not name it, the hook's index has no entry for it, since git
  builds that index from HEAD and the paths the commit names. git does not tell the hook
  which index it keeps: `.git/index`, or the one you named with `GIT_INDEX_FILE`, and a
  `.git/index.lock` may be a stale one. So `push` cannot check that index, and exits 1 with
  `<file> is encrypted, but envdrift cannot check ...`, even when no index marks the file.
  To commit, step outside the commit, with its `GIT_INDEX_FILE` if it set one, run
  `envdrift push`, then `git add <file>`. Then either run `git commit` with no paths, whose
  hooks get the index git keeps, or name the file in the commit:
  `git commit -- <file> <your paths>`. For a symlinked secret file, `<file>` is the file the
  link leads to. These commands run in the repository whose commit is in progress, where that
  file is: a file in another repository, such as a submodule, is checked in that repository's
  own index, which no commit holds, so it never gets this error. A file that is in HEAD is
  always in the hook's index, and `push` passes when no index marks it.
  Outside a commit's hook too, `push` exits 1 when git could not lift the mark and still has
  it, or cannot say whether it does (another git process holds the index lock, the index is
  damaged, or git timed out), with `... git could not lift the mark ...`. After a failed lift,
  `push` passes only when git reads the index and finds no mark there (as for an untracked
  file), says there is no repository, or is not installed.
  The index git gave the hook is gone once the commit ends, so never set
  `GIT_INDEX_FILE` to it. Run `envdrift push` outside the commit, without `GIT_INDEX_FILE`,
  or with the one you set yourself for the commit (`GIT_INDEX_FILE=<your index> git commit`),
  if you did. Or lift the mark before you commit with
  `git update-index --no-skip-worktree <file>`, then commit the file. A plain `git commit`
  gives its hooks the index it keeps itself, where the lift lasts. In secrets-only mode
  `push` encrypts every file first and then names each one whose mark git keeps.
  `lock --all` lifts the mark of a `.secret` file the same way, and reports it the same way.

## Options

### `--env`, `-e`

Process only a specific environment instead of all configured environments.

```bash
envdrift push --env production
```

### `--check`

Dry run: verify that combined files are up to date with their source files
**without** encrypting, writing, or modifying `.gitignore`. Exits non-zero if any
combined file is missing or out of date (for example, after editing a `.clear`
file but forgetting to re-run `push`, or after manually editing the generated
combined file). Ideal for CI or a pre-commit hook.

```bash
envdrift push --check
```

In secrets-only mode, `--check` reports how many files would be encrypted and
exits non-zero if any plaintext files remain.

## Configuration

Partial encryption must be enabled in `envdrift.toml`:

```toml
[partial_encryption]
enabled = true

# Combine mode
[[partial_encryption.environments]]
name = "staging"
clear_file = ".env.staging.clear"
secret_file = ".env.staging.secret"
combined_file = ".env.staging"

# Secrets-only mode
[[partial_encryption.environments]]
name = "production"
secrets_only = true
secrets_dir = "secrets/production/"
pattern = ".env*"
```

## Examples

### Push All Environments

```bash
envdrift push
```

Encrypts and combines files for all configured environments.

### Push Specific Environment

```bash
envdrift push --env production
```

Only processes the production environment.

### Typical Workflow

```bash
# 1. Edit source files
vim .env.production.clear    # Non-sensitive changes
vim .env.production.secret   # Sensitive changes (decrypted)

# 2. Encrypt and combine
envdrift push

# 3. Commit source files only — the combined file is gitignored
git add .env.production.clear .env.production.secret
git commit -m "Update configuration"
```

### Verify Combined Files Are Up to Date (CI / pre-commit)

```bash
envdrift push --check
```

Reports whether each combined file matches its source files and exits non-zero
if a `push` is needed. Nothing is written.

## Output

The combined file includes a warning header. The box auto-sizes to fit the file
paths, so the right-hand border stays aligned even with long paths:

```bash
#/--------------------------------------------------------------------/
#/ WARNING: AUTO-GENERATED FILE                                       /
#/ DO NOT EDIT THIS FILE DIRECTLY                                     /
#/                                                                    /
#/ This file is generated by: envdrift push                           /
#/                                                                    /
#/ To make changes:                                                   /
#/   1. Run:  envdrift pull-partial (decrypts the .secret file)       /
#/   2. Edit: .env.production.clear                                   /
#/   3. Edit: .env.production.secret                                  /
#/   4. Run:  envdrift push (re-encrypts .secret and regenerates this)/
#/--------------------------------------------------------------------/

# From .env.production.clear
DEBUG=false
LOG_LEVEL=info

# From .env.production.secret (encrypted)
DATABASE_URL="encrypted:BD7HQzbvYWcHPy8jGI..."
```

The reported "encrypted vars" count reflects only real secret variables; dotenvx's
`DOTENV_PUBLIC_KEY_*` line is not counted (public keys are not secrets).

## Exit Codes

| Code | Meaning                              |
| :--- | :----------------------------------- |
| 0    | Push completed successfully (or, with `--check`, everything is up to date) |
| 1    | Error (missing config, file not found, encryption failed, or git keeps a skip-worktree mark), or `--check` found an out-of-date combined file |

## See Also

- [pull-partial](pull-partial.md) - Decrypt secret files for editing
- [Partial Encryption Guide](../guides/partial-encryption.md) - Full workflow documentation
- [encrypt](encrypt.md) - Standard encryption command

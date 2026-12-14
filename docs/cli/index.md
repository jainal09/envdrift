# CLI Reference

envdrift provides a command-line interface for validating environment files
against Pydantic schemas, comparing environments, managing encryption, and
scanning for exposed secrets.

## Installation

```bash
pip install envdrift
# or with uv
uv add envdrift
```

## Commands

| Command                          | Description                                            |
| -------------------------------- | ------------------------------------------------------ |
| [validate](validate.md)          | Validate .env files against Pydantic schemas           |
| [diff](diff.md)                  | Compare two .env files and show differences            |
| [encrypt](encrypt.md)            | Check or perform encryption using dotenvx or SOPS      |
| [decrypt](decrypt.md)            | Decrypt encrypted .env files (dotenvx or SOPS)         |
| [push](push.md)                  | Encrypt and combine files (partial encryption)         |
| [pull-partial](pull-partial.md)  | Decrypt secret files for editing (partial encryption)  |
| [guard](guard.md)                | Scan for unencrypted .env files and exposed secrets    |
| [pull](pull.md)                  | Pull keys from vault and decrypt all env files         |
| [lock](lock.md)                  | Verify keys and encrypt all env files (opposite of pull) |
| [sync](sync.md)                  | Sync encryption keys from cloud vaults to local files  |
| [vault-push](vault-push.md)      | Push encryption keys from local files to cloud vaults  |
| [vault-pull](vault-pull.md)      | Pull a single key from a vault (config-free) + decrypt |
| [init](init.md)                  | Generate Pydantic Settings from .env files             |
| [hook](hook.md)                  | Manage pre-commit hook integration                     |
| [version](version.md)            | Show envdrift version                                  |

Two advanced command groups are also available: `agent` (manage the background
agent and project registration) and `install` (install optional components).
Run `envdrift agent --help` or `envdrift install --help` to see their
subcommands.

## Global Options

`--help` is available on every command:

```bash
--help                  Show help message and exit
```

The following options are available only on the top-level `envdrift` command:

```bash
--version, -V           Show version and exit
--install-completion    Install shell completion
--show-completion       Show completion script
```

## Output Streams

Human-readable command results are written to stdout. Human `[ERROR]` and
`[WARN]` diagnostics are written to stderr, so redirecting or piping stdout
does not hide failures or mix diagnostic prose into downstream input.

Machine-readable modes keep their documented stdout contracts. In particular,
`diff --format json` and `guard --json`/`guard --sarif` emit machine-readable
error documents on stdout rather than replacing them with human diagnostics.

The `[OK]`, `[ERROR]` and `[WARN]` messages, the human output of `diff`,
`encrypt`, `decrypt`, `guard`, `hook`, `init`, `sync`, `pull`, `lock`, `push`,
`pull-partial`, `vault-push`, `vault-pull`, `agent` and `install`, and `validate`'s report
show paths, variable and secret names, values and error messages exactly as they are: square
brackets and backslashes in them are never read as terminal styling, so
`cfg[prod]/.env` or `C:\[2024]\.env` is printed as written. No command turns a
`:name:` code in such text into an emoji, so `:fire:.env` is printed as written
too.

A command that envdrift suggests you run, such as the `Run:` line of `encrypt --check`,
the repair steps of `decrypt --verify-vault`, the next step `init` prints, the agent commands
`install agent` prints or the fix in a `guard` finding, names each path and value as one shell
word, so it runs as printed when
you paste it. A word that needs quotes gets them: single quotes on Linux and macOS
(`'my dir/.env.production'`), double quotes on Windows (`"my dir\.env.production"`). On
Windows that includes a word that starts with `~`, which PowerShell 7.6 reads as your home
folder (`"~\.env"`). A quoted word that ends in `\` gets it doubled, which keeps the
closing quote a quote (`"\\server\my share\\"`), and so does a double quote in a word, which a
git ref can hold (`"release""blue"`). A path that starts with `-` gets a leading
`./` (`.\` on Windows), so the command does not read it as an option, and so does one that
starts with `:`, which git reads as pathspec magic. Where the quoted word is the program to
run, as in the agent commands, cmd.exe runs it as printed and PowerShell only after `&`: a
note under the command says so.

A suggested command is never broken across two lines at the terminal's width, however long its
paths are: copied in two pieces, it ran without its tail, or with a line break in a quoted
path. That holds for a command on a line of its own, such as the `Run:` line, the repair steps,
the next step and the hints of `agent status` and `install check`, and for one inside a
message, such as the advice in an error or warning, the command that installs a missing scanner
or vault extra, or the fix in a `guard` finding when guard stacks its findings in a narrow log.
The message still wraps between words, but a command wider than the terminal stays on one line,
which the terminal wraps on screen without a line break, so it copies as one line. A path that
holds a backtick does not end a command early. Two places fit their text to a box instead. The
findings table `guard` shows in a terminal, or in a log at least 100 columns wide, fits each
finding to its column: `guard --json` gives the whole fix. The notice that `pull-partial` and
`pull` print in a box about decrypted files keeps its `envdrift push` on one line in a terminal
at least 19 columns wide.

Inside double quotes cmd.exe still expands `%NAME%` (and `!NAME!` with delayed expansion),
and PowerShell expands `$NAME`, reads a backtick as its escape character and ends the
string at a curly double quote. No quoting stops both shells, so on Windows, when a word in
a suggested command holds `%`, `!`, `$`, a backtick or a curly quote, the message adds a
note: check that your shell passes the name as it is (in PowerShell, put it in single
quotes) before you run the command. A double quote in a word gets a note of its own.
cmd.exe and PowerShell 7.3 and later pass the doubled quote on as one, but Windows
PowerShell 5.1 passes a double quote on to the program it runs without escaping it, even
from single quotes, so git reads `release"blue` as `releaseblue`. There, write the name in
single quotes with `\"` for each double quote in it (`'release\"blue'`). A `guard` finding
gives the note for the path it shows. The `git rm --cached` in a `guard` finding and in
the advice of `encrypt` and `lock`, the `git checkout` in the recovery advice of
`pull-partial` and `decrypt`, and the `git restore` that `decrypt --verify-vault` gives read
the path literally (`git --literal-pathspecs`), so a `*`, `?` or `[` in it names no other
file.

No command fails on a character its output cannot encode. Linux lets a file name hold a
byte that is not UTF-8, such as `caf\xe9` (`café` in Latin-1). In a UTF-8 locale such a
byte is printed as its escape, `caf\udce9/.env`, and the command still reports its real
result and exit code; the C and C.UTF-8 locales write the byte back as it is. A suggested
command that names such a path shows the escape too, so type that name yourself.

dotenvx cannot open such a file at all: it reads its arguments and its working directory
as UTF-8, so the byte becomes another character and dotenvx opens a path that does not
exist, from inside the folder too. The commands that encrypt or decrypt a file with dotenvx
(`encrypt`, `decrypt`, `lock`, `pull`, `pull-partial`, `push`, `vault-pull`, `vault-push`)
refuse such a path before dotenvx runs and say so (`holds a byte that is not UTF-8`, naming
the path that holds it): the encrypt or decrypt they refuse leaves its file as it was. An
encrypt hands dotenvx the file and its `.env.keys`, so either path is checked, the folders
included. A decrypt hands it the keys file and a copy of the file in the temp folder, so it
checks the keys file, the file's own name and the temp folder (`TMPDIR`); it hands dotenvx
no path for a file with no encrypted value, which is left as it is, as anywhere else.
`pull` and `lock --sync-keys` sync the keys first, so they can write a missing `.env.keys`
(step 1 reports each key it created) before they refuse the decrypt or the encrypt.
`vault-pull` refuses before it writes the key it fetched, so a refused `vault-pull` leaves
no new key on disk, and it pulls the key for a file with nothing to decrypt.
`sync --check-decryption` writes the keys, then checks a copy of each file in the temp
folder: a folder that holds such a byte does not stop it, but a file name or a temp folder
that holds one fails the check: its row says `Decryption: FAILED`, and why on the next
line. A mapping can find a file by its name in the folder (`svc-production.env`,
say), so the name can hold such a byte. Give the folder or file a UTF-8 name, or point
`TMPDIR` at a folder whose path is UTF-8.

## Quick Examples

```bash
# Validate production env against schema
envdrift validate .env.production --schema config.settings:ProductionSettings

# Compare dev vs prod environments
envdrift diff .env.development .env.production

# Check if secrets are encrypted
envdrift encrypt .env.production --check

# Guard against plaintext secrets
envdrift guard --ci --fail-on high

# Generate schema from existing .env
envdrift init .env --output settings.py
```

## Exit Codes

Exit codes are per-command. Most commands use:

| Code | Meaning                                                       |
| ---- | ------------------------------------------------------------- |
| 0    | Success                                                       |
| 1    | Validation failed, file not found, or other error             |

The [guard](guard.md) command uses severity-based exit codes, plus
dedicated codes for an incomplete scan and operational errors (see
[guard exit codes](guard.md#exit-codes)):

| Code | Meaning                                                  |
| ---- | -------------------------------------------------------- |
| 0    | No blocking findings                                     |
| 1    | Critical severity findings                               |
| 2    | High severity findings                                   |
| 3    | Medium severity findings                                 |
| 4    | Low severity findings (policy violations)                |
| 5    | Scan incomplete: a selected scanner ran but failed       |
| 6    | Operational error (bad config, invalid path or flags)    |

## Environment Variables

| Variable                     | Description                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `ENVDRIFT_SCHEMA_EXTRACTION` | Set by envdrift during schema loading. Check this in your settings module to skip instantiation during validation. |

## Schema Path Format

The `--schema` option uses Python's dotted import path format:

```text
module.submodule:ClassName
```

Examples:

- `config.settings:Settings`
- `myapp.config:ProductionSettings`
- `src.config.settings:AppConfig`

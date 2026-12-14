# envdrift diff

Compare two .env files and show differences.

## Synopsis

```bash
envdrift diff [OPTIONS] {env1} {env2}
```

## Description

The `diff` command compares two .env files and shows:

- **Added variables** - Present in `{env2}` but not `{env1}`
- **Removed variables** - Present in `{env1}` but not `{env2}`
- **Changed variables** - Different values between files
- **Unchanged variables** - Same in both (with `--include-unchanged`)

Both files are read the way python-dotenv reads them, so every key it loads is
compared, including names that are not Python identifiers (`X-API-KEY`,
`2FA_ENABLED`) and multi-line quoted values under them. Non-comment content that
cannot be parsed at all is left out, as python-dotenv leaves it out, and a warning
names the file and line numbers (on stderr with `--format json`).

This is useful for:

- Reviewing differences between development and production
- Auditing environment changes before deployment
- Detecting drift between team members' environments

## Arguments

| Argument | Description                           |
| :------- | :------------------------------------ |
| `{env1}` | Path to first .env file (baseline)      |
| `{env2}` | Path to second .env file (comparison)  |

## Options

### `--schema`, `-s`

Schema for sensitive field detection. When provided, sensitive fields are masked in output.
A variable is matched to its field as pydantic-settings matches it: by the field's alias
(when `validate_by_alias` is enabled) or by its field name (when the field has no alias,
`validate_by_name`/`populate_by_name` is enabled, or `validate_by_alias=False`), with
`env_prefix` applied according to `env_prefix_target` (`"variable"`, `"alias"`, or
`"all"`), in the schema's case policy. So `X-API-KEY` (or `MYAPP_X-API-KEY` under
`env_prefix_target="all"`) is masked when it is the alias of a sensitive field, and
compared through that field's type. A name that several fields share is masked when any
one of them is sensitive, and its values differ when any one of those fields reads them
differently. Under `env_nested_delimiter`, the nested variables of a sensitive field are
masked too: each `DB__…` variable of a model field `db`, and `CONFIG__VALUE` for a field read
by `AliasPath("CONFIG", "value")` (`CONFIG__AUTH` and `CONFIG__AUTH__VALUE` for
`AliasPath("CONFIG", "auth", "value")`). Another variable of that container, such as
`CONFIG__REGION`, is not that field's and is printed. A sensitive field of a complex type (a
`dict` or a nested model) read by a path is the exception: every variable under the path's
first name is still masked.

A schema that cannot be imported fails the command with exit code 1 and
`Could not load schema: …`, and no value is printed: without the schema, diff cannot
tell which values to mask.

```bash
envdrift diff .env.dev .env.prod --schema config.settings:Settings
```

### `--service-dir`, `-d`

Directory to add to Python's `sys.path` for schema imports. **Defaults to the current
directory**, as for `validate`, so a schema in your project root imports without this flag.

```bash
envdrift diff .env.dev .env.prod -s config.settings:Settings -d /app/backend
```

### `--format`, `-f`

Output format: `table` (default) or `json`. The value is case-insensitive
(`JSON` is accepted); any other value exits with code 1 instead of silently
falling back to the table view. In `json` mode, stdout is always pure JSON —
diagnostics such as a line that `diff` cannot parse are routed to stderr, and **errors
on the failure path, such as a `--schema` that cannot be loaded, are emitted as a
clean `{"error": "…"}` object** (no ANSI, no Rich prose, even under `FORCE_COLOR=1`)
so a `--format json > drift.json` capture stays parseable.

Bad inputs fail cleanly with a non-zero exit, never a traceback: a directory
where a file is expected reports `Not a file: <path>`, and a binary / non-UTF-8
file reports `Could not read <path> as UTF-8 text`.

```bash
# Human-readable table (default)
envdrift diff .env.dev .env.prod --format table

# Machine-readable JSON
envdrift diff .env.dev .env.prod --format json
```

### `--show-values`

Show actual values instead of masking them. Use with caution - this may expose secrets!

```bash
envdrift diff .env.dev .env.prod --show-values
```

By default, values are shown but sensitive fields (when schema is provided) are masked.

### `--include-unchanged`

Include variables that are identical in both files.

```bash
envdrift diff .env.dev .env.prod --include-unchanged
```

### `--exit-on-drift`, `--ci`

Exit with code 1 after rendering the normal table or JSON output when drift is detected. Both option names are aliases.

```bash
# Suitable for a CI gate: exits 1 for added, removed, or changed variables
envdrift diff .env.dev .env.prod --exit-on-drift

# Short CI-oriented alias with machine-readable output
envdrift diff .env.dev .env.prod --format json --ci
```

The flag is opt-in. Without it, detected drift remains a successful comparison and exits 0, preserving the command's existing scripting behavior.
Identical files exit 0 with or without the flag.

### `--normalize`, `--strict`

Normalize values before comparing so trivially-equivalent strings don't show up
as drift. Enabled by default; pass `--strict` to fall back to raw string compare.
`--strict` compares the text the files hold: a `${VAR}` reference is compared, and
shown, as written, so `${STAGING_STRIPE_KEY}` and `${PROD_STRIPE_KEY}` differ even
when neither variable is set. Without `--strict`, references are expanded the way
pydantic-settings expands them (a value defined earlier in the file, then the
environment, then the `:-` default or `""`) before the values are compared.

When `--normalize` is in effect, two values are considered equal if:

- they match after stripping leading/trailing whitespace
  (`DATABASE_URL="foo "` vs `DATABASE_URL=foo`),
- both look like booleans (`true|false|yes|no|on|off|1|0`, any case) and share
  the same truthiness (`DEBUG=true` vs `DEBUG=True`), or
- both look like JSON lists/objects and parse to the same structure, regardless
  of single- vs double-quote style
  (`CORS_ORIGINS=["http://x"]` vs `CORS_ORIGINS=['http://x']`).

When `--schema` is also passed, each value is coerced through the matching
Pydantic field type (`bool`, `int`, `list[str]`, `Literal[...]`, etc.) using the
same pydantic-settings semantics `validate` uses, so the two commands always
agree. Complex types (`list`/`dict`/nested models) are JSON-decoded first, like
the real env source. A name that reaches its fields only through a dotenv
fallback (an unprefixed `items` for a field the `APP_` prefix binds as
`APP_items`) gets to them as raw text, so it is compared without JSON decoding
or `env_parse_none_str`. Schema coercion is definitive in exactly three cases:

- Both sides coerce to the **same** value: equal (`PORT=1` vs `PORT=01`).
- Both sides coerce to values of **different types** (e.g. `None` via
  `env_parse_none_str` vs `False`): that is **drift**.
- One side coerces and the other fails (it would crash the real app): that is
  **drift** — e.g. `PORT=1` vs `PORT=true` under `PORT: int` is CHANGED; the
  bool-truthiness rule above never overrules a non-bool schema type.

Everything else — variables not in the schema, same-type values that coerce on
both sides to *different* values (such as `str`), or values failing coercion on
both sides — falls back to the universal rules above (minus the bool rule when a
typed field failed coercion on both sides, and minus the JSON rule when JSON
decoding is disabled for the field via `NoDecode`, or via `enable_decoding=False`
unless the field is marked `ForceDecode`). Note the wider bool spellings Pydantic
accepts (`t`/`f`/`y`/`n`, ...) only compare equal through this schema path; the
universal bool rule recognizes just `true|false|yes|no|on|off|1|0`.

```bash
# Default — normalization on
envdrift diff .env.dev .env.prod

# Disable normalization for strict raw-string compare
envdrift diff .env.dev .env.prod --strict

# Schema-aware coercion plus normalization
envdrift diff .env.dev .env.prod --schema config.settings:Settings
```

Displayed values are always the original ones from the file — normalization
only affects the `changed` / `unchanged` classification, never what you see in
the table or JSON output. A `${VAR}` reference is the exception: without
`--strict` it is shown expanded, which can print the value of an environment
variable, while `--strict` shows the reference as written.

## Examples

### Basic Comparison

```bash
envdrift diff .env.development .env.production
```

Output:

```text
╭────────────────────── envdrift diff ──────────────────────╮
│ Comparing: .env.development vs .env.production            │
╰───────────────────────────────────────────────────────────╯

┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┓
┃ Variable        ┃ .env.development┃ .env.production ┃ Status   ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━━━━━┩
│ DEBUG           │ true            │ false           │ changed  │
│ LOG_LEVEL       │ DEBUG           │ WARNING         │ changed  │
│ SENTRY_DSN      │ (missing)       │ https://...     │ added    │
│ DEV_ONLY_VAR    │ testing         │ (missing)       │ removed  │
└─────────────────┴─────────────────┴─────────────────┴──────────┘

Summary: 2 changed, 1 added, 1 removed

Drift detected between environments
```

### JSON Output for CI/CD

```bash
envdrift diff .env.dev .env.prod --format json
```

Output:

```json
{
  "env1": ".env.dev",
  "env2": ".env.prod",
  "summary": {
    "added": 1,
    "removed": 1,
    "changed": 2,
    "has_drift": true
  },
  "differences": [
    {
      "name": "DEBUG",
      "type": "changed",
      "value_env1": "true",
      "value_env2": "false",
      "sensitive": false
    },
    {
      "name": "SENTRY_DSN",
      "type": "added",
      "value_env1": null,
      "value_env2": "https://...",
      "sensitive": false
    }
  ]
}
```

### With Schema for Sensitive Detection

```bash
envdrift diff .env.dev .env.prod --schema config.settings:Settings
```

Sensitive fields (marked with `json_schema_extra={"sensitive": True}`) are labeled in output.

### Show All Variables

```bash
envdrift diff .env.dev .env.prod --include-unchanged
```

### Expose Values (Use with Caution)

```bash
envdrift diff .env.dev .env.prod --show-values
```

### CI/CD Drift Detection

To fail a CI job when drift exists, enable the opt-in exit gate:

```yaml
- name: Gate on environment drift
  run: envdrift diff .env.development .env.production --exit-on-drift
```

If a later step needs to parse and comment on the report, the default exit-0 behavior remains available:

```yaml
# GitHub Actions - Comment on PR with drift report
- name: Check drift
  id: drift
  run: |
    envdrift diff .env.development .env.production --format json > drift.json

- name: Comment on PR
  uses: actions/github-script@v7
  with:
    script: |
      const fs = require('fs');
      const drift = JSON.parse(fs.readFileSync('drift.json', 'utf8'));

      if (drift.summary.has_drift) {
        github.rest.issues.createComment({
          issue_number: context.issue.number,
          owner: context.repo.owner,
          repo: context.repo.repo,
          body: `## Environment Drift Detected\n\n` +
                `- Added: ${drift.summary.added}\n` +
                `- Removed: ${drift.summary.removed}\n` +
                `- Changed: ${drift.summary.changed}`
        });
      }
```

## Exit Codes

| Code | Meaning                                                            |
| :--- | :----------------------------------------------------------------- |
| 0    | Comparison completed; this remains the default even when drift exists |
| 0    | `--exit-on-drift` / `--ci`: files match                            |
| 1    | `--exit-on-drift` / `--ci`: drift was detected after output        |
| 1    | Invalid format or unreadable, missing, or invalid input             |

## Diff Types

| Type        | Description                                       |
| :---------- | :------------------------------------------------ |
| `added`     | Variable exists in `{env2}` but not `{env1}`              |
| `removed`   | Variable exists in `{env1}` but not `{env2}`              |
| `changed`   | Variable exists in both but with different values |
| `unchanged` | Variable is identical in both files               |

## Use Cases

### Pre-Deployment Review

Before deploying, compare staging and production:

```bash
envdrift diff .env.staging .env.production
```

### Onboarding New Team Members

Compare your .env with the template:

```bash
envdrift diff .env.example .env
```

### Detecting Configuration Drift

Monitor differences across environments:

```bash
for env in staging production; do
  echo "=== Development vs $env ==="
  envdrift diff .env.development .env.$env
done
```

## See Also

- [validate](validate.md) - Validate against schema
- [encrypt](encrypt.md) - Check encryption status

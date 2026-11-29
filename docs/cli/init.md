# envdrift init

Generate a Pydantic Settings class from an existing .env file.

## Synopsis

```bash
envdrift init [OPTIONS] [env_file]
```

## Description

The `init` command bootstraps your schema by generating a Pydantic Settings class from an existing .env file. It:

- **Infers types** - Detects booleans, integers, and strings
- **Detects sensitive fields** - Marks likely secrets with `sensitive=True`
- **Creates required fields** - String values and detected sensitive fields become required (no default)
- **Adds defaults** - Non-sensitive boolean and integer values get defaults
- **Reports malformed content** - Warns with the line numbers of non-comment
  content that could not become schema fields

This is useful when:

- Starting with an existing project that has .env files
- Migrating from dotenv to pydantic-settings
- Creating a baseline schema to customize

## Arguments

| Argument   | Description                   | Default |
| :--------- | :---------------------------- | :------ |
| `[env_file]` | Path to the .env file to read | `.env`  |

## Options

### `--output`, `-o`

Output file path for the generated Settings class.

```bash
envdrift init .env --output config/settings.py
envdrift init .env -o settings.py
```

### `--class-name`, `-c`

Name for the generated Settings class.

```bash
envdrift init .env --class-name AppConfig
envdrift init .env -c ProductionSettings
```

### `--detect-sensitive`

Enable automatic detection of sensitive variables. This is on by default, so the
flag is rarely needed; there is currently no CLI option to turn detection off.

```bash
# Enable detection (the default)
envdrift init .env --detect-sensitive
```

### `--force`, `-f`

Overwrite an existing output file. Without it, `init` refuses to clobber an
existing (possibly hand-edited) file and errors:

```text
[ERROR] Output file already exists: settings.py (use --force to overwrite)
```

Re-run with `--force` (or `-f`) to regenerate over the existing file:

```bash
envdrift init .env -o settings.py --force
envdrift init .env -o settings.py -f
```

## Examples

### Basic Generation

```bash
envdrift init .env
```

Input `.env`:

```bash
DATABASE_URL=postgres://localhost/mydb
API_KEY=sk-123456
DEBUG=true
PORT=8000
LOG_LEVEL=INFO
```

Generated `settings.py`:

```python
"""Auto-generated Pydantic Settings class."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Settings generated from .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="forbid",
    )

    API_KEY: str = Field(json_schema_extra={"sensitive": True})
    DATABASE_URL: str
    DEBUG: bool = True
    LOG_LEVEL: str
    PORT: int = 8000
```

The console reports `Detected 1 sensitive variable(s)` — only `API_KEY` matches
(its value starts with `sk-`). `DATABASE_URL=postgres://localhost/mydb` has no
embedded credentials, so it stays a required `str`.

### Custom Output Path

```bash
envdrift init .env.production --output config/production.py
```

### Custom Class Name

```bash
envdrift init .env --output settings.py --class-name AppSettings
```

## Type Inference

| .env Value                  | Inferred Type | Has Default   |
| :-------------------------- | :------------ | :------------ |
| `true`, `false`             | `bool`        | Yes           |
| `123`, `8000`               | `int`         | Yes           |
| `012345678901`, `02134`     | `str`         | No (required) |
| more than 4300 digits       | `str`         | No (required) |
| `hello`, `postgres://...`   | `str`         | No (required) |

Multi-digit values with a leading zero stay strings so account numbers and postal
codes retain their original value. A single `0` is still inferred as an integer.
A digit string longer than 4300 digits also stays a string: pydantic refuses to load
a longer number into an `int` field, and Python's default limit refuses to convert one.
If Python's limit is set lower (`PYTHONINTMAXSTRDIGITS`,
`sys.set_int_max_str_digits()`), `init` uses that lower limit instead.
Detected sensitive fields never receive defaults, even when inferred as `bool` or
`int`, so their values are not copied into the generated module. They must be
supplied by the environment or `.env` file when the application starts.

## Variable Names and Identifiers

The generated module is always valid, importable Python:

- **Keyword names get an alias.** A key whose name is a valid identifier but a
  Python keyword (e.g. `class`, `import`) is emitted under a sanitized attribute
  name plus a Pydantic `alias` so the field still binds to the original variable:

  ```python
  class_: str = Field(alias='class')
  ```

- **Pydantic-reserved names get an alias.** A key that is a valid identifier but
  collides with Pydantic's protected `model_` namespace (e.g. `model_dump`,
  `model_config`) or with a `BaseSettings`/`BaseModel` attribute (e.g. `schema`,
  `dict`, `json`, `validate`) is renamed with a `field_` prefix plus a Pydantic
  `alias`, so it cannot raise at import or shadow model internals:

  ```python
  field_model_dump: str = Field(alias='model_dump')
  ```

- **Names are checked as Python binds them.** Python folds identifiers with NFKC
  at compile time, so a key written in other Unicode forms of the same letters,
  such as the fullwidth `ｍｏｄｅｌ_config` or `ｃｌａｓｓ`, would bind `model_config`
  or `class`. The keyword and reserved-name checks compare that folded name, so
  such a key is renamed and aliased like the name it folds to:

  ```python
  field_model_config: int = Field(alias='ｍｏｄｅｌ_config', default=1)
  ```

- **Non-identifier keys are aliased, not dropped.** Keys that are not
  identifier-style (a leading digit like `2FA_ENABLED`, a dash like
  `MY-DASH-VAR`, a dot, or an emoji) are emitted with a sanitized attribute name
  plus a Pydantic `alias`, so every key ends up in the schema and still binds to
  the original environment variable:

  ```python
  field_2FA_ENABLED: str = Field(alias='2FA_ENABLED')
  MY_DASH_VAR: str = Field(alias='MY-DASH-VAR')
  ```

  Each character that cannot be part of a Python identifier becomes `_`, including
  letters and numbers Unicode keeps out of identifiers, such as `ⸯ` (U+2E2F) or `༳`
  (U+0F33): the key `A༳` becomes `A_: int = Field(alias='A༳', default=1)`.

- **Names the module itself uses get an alias.** The generated module calls
  `Field(...)` and writes the type hints `str`, `int` and `bool`. Written bare, a key
  with one of those names would replace it for every field after it, and the module
  would not import, so it is renamed and aliased:

  ```python
  field_int: int = Field(alias='int', default=5)
  ```

- **Valid non-ASCII identifiers are kept verbatim.** A key that passes
  `str.isidentifier()`, does not start with `_`, and is already NFKC-normalized
  (e.g. `CAFÉ`, `ΑΛΦΑ`) becomes a bare field with no alias. Python folds
  identifiers with NFKC at compile time, so a key whose folded form differs from
  the raw key — an NFD-composed `CAFÉ` or the ligature `ﬁle` — is aliased
  instead, preserving the exact original variable name.

- **Leading-underscore keys are aliased, not kept bare.** A key like `_PRIVATE`
  passes `str.isidentifier()`, but Pydantic rejects field names with a leading
  underscore ("Fields must not use names with leading underscores"), so the key
  is emitted with a sanitized attribute name plus an `alias` — exactly like the
  non-identifier and reserved-name cases above:

  ```python
  field__PRIVATE: str = Field(alias='_PRIVATE')
  ```

- **The round-trip holds.** `envdrift validate` parses the `.env` the same way
  (recovering non-identifier / non-ASCII keys) and matches schema fields by their
  alias, so `init` → `validate` passes instead of falsely flagging the aliased
  fields as missing.

- **Malformed content is not silent.** If non-comment content cannot be parsed
  as a dotenv binding, `init` warns with its starting line number. The warning
  does not echo the source text, which may contain a secret. Blank lines,
  comments, and valid python-dotenv bare bindings are not reported as malformed.

- **Invalid class names fail fast.** A `--class-name` that is not a valid Python
  identifier (e.g. `123Bad`) or is a keyword (e.g. `class`, or the fullwidth
  `ｃｌａｓｓ` that Python folds to it) errors with a non-zero exit code instead of
  writing a module that would raise `SyntaxError` on import, or define a class
  that no code can import. `init` also refuses a name that starts with `_`, or
  that names a pydantic settings attribute, such as `schema`, `copy` or any name
  that starts with `model_`. Any other name is written as Python binds it: the
  fullwidth `Ｓｅｔｔｉｎｇｓ` becomes `Settings`, in the module and in the `validate`
  command `init` prints. A name such as `int` or `Field` is a valid class name.

- **The module is compiled before it is written.** The `.env` path in the class
  docstring is escaped, so a path holding `"""` or a backslash stays in the
  docstring as written and never runs as code. A control character, such as a
  newline or a tab, is shown as its escape (`\n`, `\t`), so the docstring reads
  the same on every Python: Python 3.13 and later would rewrite it. If the
  generated module would not compile anyway, `init` errors with a non-zero exit
  code instead of reporting `[OK]`, and writes nothing: an existing output file
  stays as it was, even with `--force`.

  ```text
  [ERROR] The generated settings module does not compile, so it was not written: ...
  ```

## Sensitive Detection

Variables are marked sensitive if their **name**, in any case, is one of these words or
ends in one after an underscore:

- `KEY`, `SECRET`, `TOKEN`
- `PASSWORD`, `PASS`, `PASSCODE`, `PASSPHRASE`, `PIN`
- `DSN`

So `PASSWORD=84721956` and `ATM_PIN=4821` are marked sensitive and get no default, while
`PASSWORDLESS` and `SPIN` are not. A name is also sensitive when it starts with `JWT_`,
`AUTH_` or `PRIVATE_`, or holds `CREDENTIAL` at its start or after an underscore. These are
the patterns `encrypt --check` and `validate` use.

Or if their **value** matches patterns:

- API keys: `sk-*`/`sk_*`, `pk-*`/`pk_*` (dash or underscore)
- GitHub tokens: `ghp_*`, `gho_*`
- Slack tokens: `xox*` (e.g. `xoxb-`, `xoxp-`)
- AWS keys: `AKIA*`
- Database URLs with embedded credentials (`postgres://`, `mysql://`,
  `redis://`, `mongodb://`)
- JWT tokens

## Generated Schema Features

The generated schema includes:

```python
model_config = SettingsConfigDict(
    env_file=".env",      # Reads from .env by default
    extra="forbid",       # Rejects unknown variables
)
```

This provides strict validation out of the box.

## Customization

After generating, you should customize:

1. **Add descriptions**:

   ```python
   DATABASE_URL: str = Field(
       description="PostgreSQL connection string",
       json_schema_extra={"sensitive": True}
   )
   ```

2. **Add validators**:

   ```python
   @field_validator("PORT")
   @classmethod
   def validate_port(cls, v: int) -> int:
       if not 1 <= v <= 65535:
           raise ValueError("Invalid port number")
       return v
   ```

3. **Split by environment**:

   ```python
   class BaseSettings(BaseSettings):
       DATABASE_URL: str = Field(json_schema_extra={"sensitive": True})

   class DevelopmentSettings(BaseSettings):
       DEBUG: bool = True

   class ProductionSettings(BaseSettings):
       DEBUG: bool = False
   ```

## Workflow

1. **Generate initial schema**:

   ```bash
   envdrift init .env --output config/settings.py
   ```

2. **Review and customize**:
   - Add descriptions
   - Adjust types if needed
   - Add validators
   - Mark additional sensitive fields

3. **Validate**:

   ```bash
   envdrift validate .env --schema config.settings:Settings
   ```

4. **Set up pre-commit**:

   ```bash
   envdrift hook --config
   ```

## See Also

- [validate](validate.md) - Validate against schema
- [hook](hook.md) - Set up pre-commit hooks

# envdrift validate

Validate one or more .env files against a Pydantic Settings schema.

## Synopsis

```bash
envdrift validate [OPTIONS] [env_files]... --schema SCHEMA
```

## Description

The `validate` command checks that your .env file matches your Pydantic Settings schema. It verifies:

- **Required variables** - All required fields in the schema exist in the .env file
- **Type validation** - Values are accepted by the field's type using real pydantic-settings semantics
- **Extra variables** - Warns about variables not defined in the schema (errors if `extra="forbid"`)
- **Encryption status** - Optionally warns if sensitive fields are not encrypted

Type validation mirrors what the real app does at startup:

- Booleans accept every spelling Pydantic v2 accepts (`true/false`, `1/0`, `yes/no`,
  `on/off`, `t/f`, `y/n`, any case).
- A present-but-empty value (`PORT=`) is validated as the empty string
  pydantic-settings actually passes through, so an empty `int`/`float`/`bool`
  field fails like the real app (unless the schema sets `env_ignore_empty=True`,
  in which case the value counts as unset).
- `SettingsConfigDict(env_prefix="MYAPP_")` is applied according to `env_prefix_target`
  (`"variable"` by default, `"alias"`, or `"all"`). With `"variable"`, plain field names
  take the prefix (`api_key` binds to `MYAPP_API_KEY` under the default case-insensitive
  matching) while explicit field aliases and validation aliases bypass it, including every
  candidate in `AliasChoices`. With `"alias"`, aliases take the prefix (`MYAPP_TOK` for
  `alias="TOK"`) while plain field names stay unprefixed; with `"all"`, both take it. If
  several choices are present, the first declared choice supplies the value; every choice
  is still recognized as a schema variable and, for sensitive fields, as sensitive.
  `case_sensitive=True` requires each binding's casing to match exactly. Under
  `env_prefix_target="alias"` when `extra` is not `"forbid"`, `DotEnvSettingsSource` also
  passes unconsumed prefixed variables through with `env_prefix` stripped (`MYAPP_PORT`
  for `port`). `populate_by_name=True` and `validate_by_name=True` also accept the field's
  own name alongside an alias, and `validate_by_alias=False` binds only the field's name.
  Undeclared empty variables (`LEGACY_FLAG=`) are ignored as extras even under
  `extra="forbid"`, matching `DotEnvSettingsSource`. When `env_prefix` is set, a variable
  that binds no field but whose name, folded unless `case_sensitive=True`, matches a field's
  declared name is skipped the same way. With the default `env_prefix_target="variable"`
  (or `"all"`), `port` binds `MYAPP_PORT` under `env_prefix="MYAPP_"`, so the app skips
  `PORT=5`, which sets neither `port` nor an extra. Under `"alias"`, `port` binds `PORT`
  itself.
- `SettingsConfigDict(dotenv_filtering=...)` decides which undeclared names
  `DotEnvSettingsSource` passes on to the model, and so which of them `extra="forbid"`
  rejects. With `"only_existing"` it passes on none. With `"match_prefix"` it passes on
  only those that start with `env_prefix`, matched in any case unless
  `case_sensitive=True`: under `env_prefix="MYAPP_"`, `MYAPP_OTHER=1` still fails the file
  and `UNKNOWN=1` does not. A name the source drops is reported as a warning, as an extra
  variable is under `extra="ignore"`. Under `"match_prefix"` a prefixed name is passed on
  even when its value is empty (`MYAPP_OTHER=`), unless `env_ignore_empty=True` drops it.
- Complex fields (`list`, `dict`, nested models) are JSON-decoded first, exactly
  like the pydantic-settings env source: `TAGS=a,b,c` fails for `TAGS: list[str]`
  while `TAGS=["a","b","c"]` passes. `NoDecode`, `ForceDecode`, and
  `SettingsConfigDict(enable_decoding=False)` are respected so custom `mode="before"`
  validators receive raw strings when decoding is disabled.
- A JSON value nested too deeply for Python's `json.loads` stops the app with a
  `RecursionError`, so it fails its field, and the message does not print the value. The
  depth differs by Python version (3.11 stops near 1000 levels, later versions parse far
  deeper), and `validate` judges with the Python it runs on. A value the app loads passes at
  any depth. The one exception is a schema with validators of its own and an encrypted value
  in the same file: `validate` then copies the model's input, and when that copy or a decode
  inside the model checks raises `RecursionError`, the file fails with a `Model validation`
  error that says so. The run goes on to the next file either way.
- `SettingsConfigDict(env_nested_delimiter="__")` (and `env_nested_max_split`) explodes
  nested variables (`DATABASE__URL`, `DATABASE__POOL_SIZE`) into complex fields, satisfying
  required nested models without flagging the exploded names as extra variables and
  validating nested field types and constraints. An encrypted nested key still counts as a
  key, whatever it holds: a nested model with `extra="forbid"` rejects one it does not
  declare, a mapping rejects one its key type cannot read (`DATABASE__ABC` under a
  `dict[int, str]`), and a mapping's `max_length` and `min_length` count it as the
  mapping's key type reads it under its model's config (`"1"` and `"+1"` are one `int`
  key; with `str_to_lower`, `HOST` and `host` are one key), beside the keys a default model
  gives under `nested_model_default_partial_update`. A nested model reads an encrypted key
  by any of a field's alias choices, and through an `AliasPath`: `AliasPath("conn", "port")`
  reads an encrypted `DATABASE__CONN__PORT`, so `conn` is no extra input, and an encrypted
  `DATABASE__CONN` gives `AliasChoices("p", AliasPath("conn", "port"))` its value when `p` is
  not set. A key off the path excuses nothing, nor does a path the field does not read
  because an earlier choice is set, nor an encrypted key the source never writes because an
  earlier nested variable left something other than a mapping above it (`DB__CONN=null`
  before `DB__CONN__PORT`); the field's own JSON value does not, as the source merges the
  nested variables over it. A path reads its keys after the first as written, so
  an index (`AliasPath("ports", 0)`) never reads a variable's key. Nor does a capitalized key
  (`AliasPath("conn", "Port")`) under the default case-insensitive matching, which lowercases
  a variable's keys; with `case_sensitive=True` they keep their case, and it does.
  Under a union, one member must take
  the whole mapping at once: every key name, plain or encrypted, the plain values beside
  them, and the member's own length limits (a model takes a key it declares, or any key
  unless it forbids extras). The union's own limits count the keys by the member it picks:
  with `union_mode="left_to_right"` its first that takes them; otherwise, for values read
  exactly (`str`, a `Literal`), the member that reads the keys and plain values most exactly
  (`dict[str, str]` in `dict[int, str] | dict[str, str]`, which keeps `"1"` and `"+1"`
  apart, unless a plain value is coerced), and for coerced values (a number, an enum) its
  first. Limits and `union_mode` hold as pydantic sets them, from its own markers (`MinLen`,
  `MaxLen`, `Len`, `Field`; an app's own marker sets none): on a mapping the last limit
  does (an alias's own come before the ones around it), on a union each of the field's
  limits does, and the last `union_mode` holds. A member's own `too_short` error is judged
  by that member's keys, under its `Tag` if it has one. When the
  encrypted values decide the pick, the file passes if every count the union may read
  passes and fails if every one fails; when some pass and some do not, or a member
  validate does not read (`Any`, a model) may take the keys, validation fails because it
  cannot check the length. A key validator that raises fails the file. Validate asks it
  about a rejected key once; it can ask again about the keys of a member's mapping that it
  checks as a whole. A nested input the model never reads is not checked. The field, or a
  parent within it, may
  be set directly to a value that is not a mapping (`DATABASE=null`,
  `DATABASE__OPTIONS=null`), which gets none of the keys under it, or a variable after it
  may assign its parent whole (`DATABASE__OPTIONS={...}` after `DATABASE__OPTIONS__X`; not
  `env_parse_none_str`, which the source writes only over a missing or empty parent), or
  assign the same key again through another of the field's aliases (`LEGACY__HOST` after
  `PRIMARY__HOST`). Or a
  field declared later writes the same input key: the model then reads that later field's
  value, so the earlier field's nested input is not checked. Every field that reads that key
  (one field's name can be another's alias) gets the value of the field declared last that
  writes it, so an error there is judged on that field's inputs and reported under it,
  whichever field raised it. A field reads the first of its alias choices the file sets, so
  one whose earlier choice is set does not read the key. A field that reads into the key by a
  multi-part `AliasPath` reads a value inside it. pydantic-settings still writes that field's
  variable under the key, over a value an earlier field wrote there, but validate counts it
  neither among the key's readers nor as its writer when it judges an error at the key.
  When the fields that read it share the writer's type and its field metadata (the same
  constraints), the error is that field's own, union members included; otherwise its
  encrypted keys excuse the error only when they would for each field that reads the key. An
  earlier field's encrypted value, written over, excuses nothing.
- A field read from inside a JSON value, by an `AliasPath` with more than one component such
  as `AliasPath("PAYLOAD", "token")`, is read the way pydantic-settings reads it. The value
  of `PAYLOAD` is JSON-decoded, and a plaintext value that is not JSON fails validation as it
  stops the app, even when the field has a default. Not when decoding is disabled, the value
  is the schema's `env_parse_none_str` (which reaches the model as `None`), or the field's union
  takes the raw text; an encrypted value is not checked. The field's type is checked on the
  value at the path, not on the JSON text. Under `env_nested_delimiter`, nested variables
  such as `PAYLOAD__TOKEN=abc` are merged into that value when pydantic-settings reads the
  field by the path: by the first of its names the file sets, else by the last of its names,
  so not under `AliasChoices(AliasPath("PAYLOAD", "token"), "TOKEN")` or
  `populate_by_name=True`. For a field of a plain type, such as `token: str`,
  pydantic-settings also passes them on as extra variables, which `extra="forbid"` rejects. A
  mapping read by the path takes them with none left over: `PAYLOAD__DB__PORT=1` for
  `db: dict[str, int]` at `AliasPath("PAYLOAD", "db")`. A key read from a variable is a
  string, so an index (`AliasPath("PORTS", 0)`) never reads it. Under the default
  case-insensitive matching it is lowercased, so a capitalized key does not read it either;
  with `case_sensitive=True` it keeps the variable's case.
- `SettingsConfigDict(env_parse_none_str="...")` converts matching raw values to `None`
  before validation, so non-nullable fields reject that literal and nullable fields accept
  it.
- Integer parsing is ASCII-only, matching Pydantic (fullwidth digits are rejected).
- Model-level `SettingsConfigDict(str_min_length=..., str_max_length=...)` limits
  are enforced even when string fields have no individual `Field` constraints.
- The model's own checks judge the file alone: envdrift builds the model from the file's
  values as its one settings source, not from the process environment or the model's own
  `env_file`. A settings class whose own `__init__` has a fixed signature (no `**kwargs`) can
  take the values only as init kwargs, which also read the process environment and the
  model's own `env_file`, and one that takes `**kwargs` without passing them on to
  `BaseSettings.__init__` reads those instead of the file. One that adds a settings source
  of its own to the ones it is passed, such as an `EnvSettingsSource`, also gets that
  source's values beside the file's, and one that runs the sources it is passed a second
  time may have built the model from others. When such a class has checks to run,
  validation fails and says its validators could not judge the file. One that runs them
  once and then builds the model from fresh sources is not caught, so its checks can
  follow the shell (see [Known limits](#known-limits)). A field
  whose type is itself a settings class (a `BaseSettings` subclass, not a `BaseModel`) is
  built by that class's own `__init__`, which reads the process environment and its own
  `env_file` too, so the checks on it can follow the shell,
  as they do in the app (see [Known limits](#known-limits)). Declare nested models as
  `BaseModel`s to have them judged on the file alone.
- An encrypted value (`encrypted:...` or `ENC[...]`, also inside the backticks dotenvx keeps
  around a backtick-quoted value's ciphertext, a comment glued after them or not) is not
  checked against its field's constraints, since its plaintext is unknown. Nor is the
  field's default, which the real app does not use when the file supplies a value.
  A value the parser reads as plaintext is checked like any other: `encrypted:` text with a
  `#` in it, which dotenvx leaves unencrypted, and a SOPS envelope in backticks, which SOPS
  never writes.
- A schema's model validators (of any mode) and `model_post_init` see a stand-in for each
  encrypted value, and a field validator sees one for each encrypted field declared before
  its own, the fields `info.data` holds. So does a `default_factory` that takes the validated
  data (`default_factory=lambda data: ...`), for each encrypted field declared before its
  own, which is all the data pydantic gives it: left out, an encrypted field before it
  failed on its ciphertext, pydantic then did not call the factory, and the file failed
  although the app loads it. A field declared after the last such factory gets no stand-in
  for it, and nor does one that only a factory reads whose own field the file supplies,
  plainly (a JSON value its `AliasPath` reaches counts) or encrypted: the app never calls
  that factory, and so it reads no encrypted nested variable either. No check can read a
  stand-in, since envdrift does not
  have its plaintext (a `SecretStr` field gets a `SecretStr` that holds the stand-in). An
  encrypted field's own validators run on its ciphertext instead, as its constraints do, and a
  validation error from them is not used. One that takes `info` can read the fields declared
  before its own, and its verdict on them can turn on the plaintext: a validator of an
  encrypted `POLICY` that checks `PORT` only when `POLICY` is `strict` skipped that check, and
  passed a file the app rejects ([#1127](https://github.com/jainal09/envdrift/issues/1127)).
  So an encrypted field whose own validator takes `info` fails validation, saying its
  validators could not judge the file: validate the decrypted file to check it. Not when a
  field declared after it reads the same name with a plaintext value (see below): the
  encrypted field's validators then judge that plaintext, which the app gives both fields.
  Left out, a
  required value stopped the `mode="after"` validators,
  `model_post_init` and the part of a `mode="wrap"` validator after its handler, which run
  only once every field is valid, and an optional value was judged by its default, also
  where a field validator read it through `info.data`. With the stand-in they run on every
  plaintext value: `PORT=0` fails beside an encrypted `API_KEY`, and a check that `API_KEY`
  is not `None` passes. A value whose field has a validator of its own is checked a second
  time as `None`, since that validator may make it `None` and envdrift cannot tell which
  validators can, so any one counts, an identity validator too. Validation fails if the
  checks then judge the file otherwise: a check of `PORT` run only without a key passed a
  file whose key decrypts to `disabled`, which its validator makes `None`. So is every
  encrypted value when the schema
  sets `env_parse_none_str`: pydantic-settings makes `None` of that text for any field,
  whatever its type, before any validator runs, so the `mode="before"` validators see it
  too. Where a field's own checks reject that `None` (its type does, for a field that cannot
  be `None`, unless a validator of its own makes a value of it), the rejection, like its
  constraints, says nothing about the file, so only the model's checks judge it there. Each
  of these runs gets its own copy of the values, so a validator that changes a list in
  place does not change the next run's. A check that reads an encrypted
  value, by comparing it, testing whether it is true, calling one of its methods or using it
  any other way, a field validator's read through `info.data` included, fails validation,
  saying it read that value: run on the ciphertext, a check that tests `PORT` only when
  `POLICY == "strict"` skipped the test, and passed a file the app rejects.
  Whether a value is true is a read too: `FLAG=false` decrypts as false, dotenvx encrypts an
  empty `API_KEY=` too, and `str_strip_whitespace` makes `""` of a value of spaces. So a
  model that requires `API_KEY` to be true fails `validate` while the key is encrypted:
  validate the decrypted file to check it. A value's type is a read too:
  `isinstance(API_KEY, str)` and `case str():` fail validation, saying they read
  `API_KEY`, and on Python 3.12 and later `type(API_KEY)`, `functools.partial(type)(API_KEY)`,
  and `isinstance(API_KEY, typing.Optional[str])` do as well (via `sys.monitoring`; on Python
  3.11, which has no `sys.monitoring`, those `type(...)` and `typing.Optional` checks are
  undetected, as are calls that reach `type` indirectly, such as `map(type, ...)`,
  `map(functools.partial(type), ...)` and `type.__call__(type, API_KEY)`,
  on all Python versions (see [Known limits](#known-limits)); if
  all six `sys.monitoring` tool IDs are already occupied on Python 3.12+, `validate` fails
  closed). Calling `type()` on plaintext fields or unrelated classes continues to work normally.
  Fields that read one name, such as a field named `payload` and another field whose alias is
  `payload`, all get the value of the field declared last, as pydantic-settings gives them.
  A plaintext value there is checked against every one of those fields, by the validators of
  an encrypted one that take `info` too. An encrypted value
  there is what they all read, so they share one stand-in, and the plaintext an earlier field's
  variable holds is not checked in its place. When the validators raise anything other than
  a validation error with a stand-in in place (an encrypted field's own validators too, and
  a call that refuses a stand-in it is given through `info.data`, as `re.fullmatch` does
  with a `TypeError`), or remove or replace a stand-in (an optional field then takes its
  default), validation fails and says the checks did not finish or could not run. When the
  schema has validators of its own, an encrypted value that its
  field reads from inside a JSON value (an `AliasPath` with more than one component, as the
  first alias choice that names the variable, in any case unless the schema is
  case-sensitive) gets no stand-in, since none reaches the field there, and neither does any
  encrypted value when envdrift cannot build the model the stand-ins need. Such a value
  fails validation, saying the model's validators could not run: its default, even a valid
  one, is not the value the app reads. With a stand-in in place, `validate` never reports
  `PASSED` for checks that did not run; with none, a validator that raises anything but a
  validation error fails the file too (below).
- Field and model validators run against the assembled settings values, and so do
  `model_post_init` and a pydantic v1 style `@root_validator`, even when the schema has no
  other check. A model-level rejection appears as a `Model validation` type error instead
  of a false pass.
- A field the file leaves unset is checked with the default the app gives it at startup,
  even when the schema has no other check: its `default_factory` runs, and the value the
  factory makes, or a plain default, is validated when the effective `validate_default`
  says so (on in `BaseSettings`, and settable per field), as in the app. A factory that
  raises, as one that reads an unset variable with `os.environ["NAME"]` does, fails the file
  whatever `validate_default` says; one that falls back, as `os.getenv("NAME", "x")` does,
  passes when its value does. A value the field's type rejects fails it only when the
  default is validated: a factory's `"eighty"` for an `int`, `API_URL: str = None`, or
  `float("inf")` under `allow_inf_nan=False`. A default of exactly its field's plain type needs no model build
  of its own, but a model-level option such as `allow_inf_nan=False` still asks for one,
  which judges that default too. When the file holds an encrypted value for a field, directly,
  in a nested variable or inside the JSON value an `AliasPath` reads, the app reads the
  decrypted value instead of calling the field's factory, so the ciphertext (or, for a
  nested one, the container it sits in) takes the factory's place in the build, at the end
  of the `AliasPath` for one, unjudged. For an `AliasPath`, that holds in each layout
  (below) that gives the path its place: in one where the path misses, as where another
  field reads a scalar at a spot the path goes on through, the factory runs, as it does in
  the app with that JSON. The factory of a field the file leaves unset still runs. The
  model is built with the `--service-dir` first on `sys.path` and the modules of it that
  importing the schema ran, so a factory that imports a module beside the schema gets the
  one the app gets. All the
  `AliasPath`s that read one encrypted variable are laid out together, as one JSON value
  the decrypted one can be, whatever order the fields are declared in.
  Indices counted from the start and from the end get slots of their own. Where the fields
  whose paths end at one spot all take only containers (a `list`, a `dict`, a model, a
  `RootModel` of one, a `NamedTuple`, which pydantic reads from a list or from a mapping of
  its fields, or a union of them), the spot holds an empty container of a kind every one of
  them takes, not the ciphertext, so a container read whole above it sees what they read.
  Where they all take a scalar, or share no kind of container, the spot holds the
  ciphertext. At a key or an item inside the value, the fields whose paths end there and
  each container read whole above it read one value, of a kind of JSON they all take: a
  scalar, a mapping, a list, or null, which `None`, an optional type and `Literal[None]`
  take, while `Any` takes every kind. A container read whole says what its items take by
  its arguments (`list[str]`, `tuple[str, int]`, `dict[str, int]`), and a model by the
  field that reads the key: any value at a key it ignores, none at one it forbids. Where
  null is the only kind they share, the ciphertext stands for it, but only where every
  container read whole above is known to take null there, which a `NamedTuple`, a
  `TypedDict`, a `Counter`, or a model at a key it keeps as an extra or reads through an
  `AliasPath` does not say. There `validate` fails such a file even where the app loads
  the null (see [Known limits](#known-limits)). With no kind in
  common, the spot holds no value, and under a container read whole its key is left out.
  Where no JSON value suits every path, the layout is one the decrypted JSON can be, and
  the paths it leaves out miss, so their factories run, as they do in the app with that
  JSON. The likeliest layout comes first:
  - a field that reads a plain scalar (`str`, `int`, ...) keeps its spot, and a longer path
    through that spot misses; a field that can hold an object there reads the one the
    longer path needs;
  - a spot read both by key and by index is a mapping or a list, whichever more paths
    need (a mapping on a tie).

  When the model does not load the likeliest layout, the model is built on the other shapes
  the decrypted JSON can take: at each spot a scalar, a mapping or a list, and under a
  container a field reads whole, the same container without a key a path goes on by, a
  list in which an index from the start and one from the end share an item (which holds a
  value of a kind they all take, as above), and a list as long
  as a fixed-length tuple read whole there, the items between the ones the paths read
  holding any value, and each shorter list, in which the indices past its end miss and their
  factories run (a `max_length=1` list or a `tuple[str]` read whole leaves `[1]` no item). A
  list shorter than a whole reader's `min_length` still passes, since the decrypted JSON can
  add the items, unless an index was left out of it, or an index from each end shares an
  item in it, which more items would part, or an index from the end reads it while it is
  shorter than a fixed-length tuple read whole there, which more items would move. The file
  passes
  when the model loads any of them: with a factory for `PAYLOAD.k` that raises and
  factories for `PAYLOAD[0]` and `PAYLOAD[1]` that make values, a mapping holds `k`. A
  shape that loads says only that the decrypted JSON can have that shape. Its values are
  still ciphertext, so the checks on them, such as a `min_length` on a decrypted value, do
  not run, and the app can still reject the plaintext. An error against a shape a layout
  made up is not dropped with the field's other errors: a `list[str]` read whole at a spot
  laid out as a mapping for a longer path, a model that forbids a key laid out for another
  path, or one that needs a key a layout left out. A union read whole there passes when one
  of its members takes that kind of container: `dict[str, int] | list[str]` takes the
  mapping laid out for a longer path. Each layout suits one member at every key or item
  it lays out, as the plaintext must: `tuple[str, list[str]] | tuple[list[str], str]` read
  whole takes no `str` at both items. Another member's refusal of an item still fails a
  layout, though (see [Known limits](#known-limits)). When no shape loads, the file fails with the likeliest
  layout's errors, and such an error says no shape `validate` tried serves every field that
  reads the value. Past 64 shapes, none of which loads, or a path of a field with a
  `default_factory` that reads an index past 1000 from either end of a value the app
  JSON-decodes, the file fails, as `validate` cannot judge it. A value the app keeps as
  text (below) is laid out as no JSON, so its paths miss, whatever index they read. A
  field with no factory takes no part in the layout: its value stays unjudged, as for any
  encrypted value. The layout trials
  build the model once for each shape tried, and the build that decides is the one the
  result comes from, so a model whose own code keeps state across builds (a
  `default_factory` that counts, or one that works only once) sees one trial build when the
  likeliest layout loads, and more only when an encrypted value's shape is ambiguous. The
  checks of an encrypted value as `None` (above) build the model again on top of that:
  whenever the field has a validator of its own (any one, an identity validator too), and
  under `env_parse_none_str`. The app decodes such a variable as the last field declared to
  read it does, through the alias choice the file serves it by: under `NoDecode`, or
  `enable_decoding=False` without `ForceDecode`, that field keeps the
  decrypted text, so every `AliasPath` into the variable misses and its factory runs, in
  `validate` too. Past the kinds of JSON above, when two fields read one encrypted value
  with types no one value satisfies (an `int` and a `list[str]` without factories, or a
  `Literal["a"]` and a `Literal["b"]`), `validate` does not catch it
  (see [Known limits](#known-limits)).
- If building the model raises an unexpected non-validation exception (from a validator,
  `model_post_init` or a `default_factory`), and no stand-in was in place (one made for a
  name whose value is another field's plaintext never reaches the model), validation stays
  crash-safe and fails the file with a `Model validation` error that names only the
  exception type: that code runs when the app builds its settings from the file. The
  exception message is omitted because it may contain setting values; re-run the model
  directly to see it.
- dotenvx's `DOTENV_PUBLIC_KEY*` artifact is exempt from the extra-variable check
  and the sensitive-name warning, so encrypted files validate cleanly against an
  `extra="forbid"` schema.

The file itself is parsed with python-dotenv's quoting rules — the parser
pydantic-settings uses — so quoted values (well-formed or malformed) are
judged exactly as the real app loads them:

- A value opened with `"` or `'` continues across physical lines until the
  matching close quote (multiline PEM certificates and keys parse as one
  value); interior `KEY=value`-looking lines are part of the value, never
  separate variables.
- Inside quoted values the python-dotenv escape sequences are decoded (`\n`,
  `\t`, `\"`, `\\`, ... in double quotes; `\\` and `\'` in single quotes).
- Malformed quoted bindings are rejected exactly like python-dotenv: an
  unterminated quote, or non-comment content after the close quote, drops the
  whole binding (no truncated value, no phantom variables from interior lines).
  A validation warning identifies the binding's starting line so the omission
  is never silent.
- `${VAR}` and `${VAR:-default}` references are expanded the way
  `dotenv_values` does: a name defined earlier in the same file wins over
  `os.environ` (looked up case-sensitively, exactly like python-dotenv), and
  an unset name falls back to the default (or `""`), so `PORT=${OFFSET}234`
  is judged as the value the app receives.
- Unquoted values follow python-dotenv's comment rule: the whitespace right
  after `=` is consumed first, then the value is cut at the first
  whitespace-preceded `#`. `MSG=user's data # comment` is `user's data` even
  though the value contains a stray quote. A `#` directly after `=` is value
  content (`K=#FF0000` is `#FF0000`), while whitespace then `#` after `=` is an
  inline comment on an empty value (`K= # c` is `""`), matching
  python-dotenv 1.2.4 and later.
- Physical lines end at `\n` / `\r\n` / `\r` only; other Unicode line
  boundaries (U+2028, form feed, ...) are value content.
- A leading UTF-8 BOM is stripped instead of becoming part of the first key,
  exactly like python-dotenv 1.2.3 and later, so the verdict is about the key
  you wrote. `validate` also warns, because whether the running app sees that
  key depends on the app's own environment, which envdrift cannot inspect
  (envdrift is often installed in an isolated venv, pipx or `uv tool`). A
  pydantic-settings app loads it under its real name only with python-dotenv
  1.2.3 or later (pydantic-settings accepts 0.21.0 and later) or
  `env_file_encoding='utf-8-sig'`. With an older python-dotenv and the default
  encoding the key keeps an invisible `U+FEFF` prefix, a non-UTF-8
  `env_file_encoding` decodes the BOM bytes into other characters (`latin-1`
  gives `ï»¿`), and a shell sourcing the file does not set the key at all. Each
  way, a required field backed by it comes up missing at startup. Re-save the
  file as UTF-8 without a BOM. Like every `validate` warning, it does not affect the `--ci`
  exit code.

Quoted keys and bare `KEY` bindings without `=` also follow python-dotenv. Bare
bindings are omitted from validation because pydantic-settings filters their
`None` values before model validation. Other non-comment content that the lexer
cannot parse is ignored with a line-numbered warning; comments and blank lines
do not warn.

Multiple env files can be validated in one invocation (each gets its own report;
with `--ci` the exit code is 1 if any file fails). This keeps the command usable
as a pre-commit `pass_filenames: true` hook, where every matched staged file is
appended to a single command line.

## Arguments

| Argument        | Description                                      | Default |
| :-------------- | :----------------------------------------------- | :------ |
| `[env_files]`... | Path(s) to the .env file(s) to validate          | `.env`  |

## Options

### `--schema`, `-s` (required)

Dotted path to your Pydantic Settings class.

```bash
envdrift validate .env.production --schema config.settings:ProductionSettings
envdrift validate .env -s myapp.config:Settings
```

The format is `module.path:ClassName` where:

- `module.path` is the Python import path
- `ClassName` is the Settings class name

### `--service-dir`, `-d`

Directory to add to Python's `sys.path` for imports. **Defaults to the current
directory**, so a schema generated by `envdrift init` in your project root (e.g.
`settings.py`) imports without this flag. Set it for monorepos or when the schema
lives in a different directory.

```bash
# Schema in the project root (settings.py) — no --service-dir needed
envdrift validate .env -s settings:Settings

# Schema is in /app/backend/config/settings.py
envdrift validate .env -s config.settings:Settings -d /app/backend

# Monorepo structure
envdrift validate services/api/.env -s config:Settings -d services/api
```

### `--ci`

CI mode: exit with code 1 if validation fails. Use this in CI/CD pipelines.

```bash
envdrift validate .env.production -s config.settings:ProductionSettings --ci
```

Without `--ci`, the command always exits with code 0 (unless there's a fatal error like missing file).

### `--check-encryption` / `--no-check-encryption`

Control whether to check if sensitive variables are encrypted.

```bash
# Check encryption (default)
envdrift validate .env.production -s config.settings:ProductionSettings --check-encryption

# Skip encryption check
envdrift validate .env.production -s config.settings:ProductionSettings --no-check-encryption
```

When enabled, unencrypted sensitive fields are reported as **warnings** (not errors). Use `envdrift encrypt --check` for strict encryption enforcement.
Sensitive fields are matched by every validation alias when present, so aliased
fields (including all `AliasChoices` candidates) are not also reported as unmarked
sensitive. Under `env_nested_delimiter`, a plaintext nested variable counts for its
sensitive field too: each `DB__…` variable of a model field `db`, and `CONFIG__VALUE` for a
field read by `AliasPath("CONFIG", "value")` (`CONFIG__AUTH` and `CONFIG__AUTH__VALUE` for
`AliasPath("CONFIG", "auth", "value")`). Another variable of that container, such as
`CONFIG__REGION`, does not count for it. A sensitive field of a complex type (a `dict` or a
nested model) read by a path is the exception: every variable under the path's first name
still counts for it.

### `--fix`

Output a template for missing variables. Useful for quickly adding required fields.

Note: `--fix` only prints a template when validation fails; it is a no-op when validation passes.

```bash
envdrift validate .env.production -s config.settings:ProductionSettings --fix
```

Example output:

```text
Fix template:
# Missing required variables:
# API key for external service
NEW_API_KEY="encrypted:YOUR_VALUE_HERE"

# Database connection string
DATABASE_URL=
```

A missing optional variable is written commented out, with its default (`# WORKERS=4`).
The default is written as text the app reads back as that default once the line is
uncommented: JSON for a `list`, `dict`, `tuple`, `set` or nested model
(`# TAGS=["a", "b"]`, not Python's `['a', 'b']`, which is not JSON and stops the app), and
the value of an `Enum` member (`# COLOR=red`). A text python-dotenv reads otherwise when it
is bare (one with a space before a `#`, with spaces at either end, in quotes, or on several
lines) is written in the quotes it reads it back from: `# LABEL='changeme #1'`, not
`# LABEL=changeme #1`, which loads as `changeme`. `validate` reads each text the way it reads
a value of the file, and shows a default only when one reads back as it. A `SecretStr`
default is printed by pydantic only as its mask, which is no such text. Nor has a default
of a type `validate` does not check (`Any`) one, a complex default under
`enable_decoding=False`, a text python-dotenv expands (`${NAME}`), or a default the field
keeps unvalidated in another type than its own (`Field("5", validate_default=False)` on an
`int`). The model's own configuration has to read the text back as the default too: under
`val_json_bytes="hex"` the app reads `ab` as one byte, not as `b"ab"`, so that default is not
shown. Nor is a default the model keeps unvalidated when it has a validator of its own, which
can change the text it reads. The line is then written with no value, under a comment:

```text
# default: not shown (validate found no .env text the app reads back as it)
# PASSWORD=
```

The template does not call a `default_factory` to show the default it makes: the line is
`# TAGS=`, under a `# default: from default_factory` comment. Validation itself still
calls the factory of a field the file leaves unset, in the model it builds, as the app's
startup does.

Each variable is written under the name its field binds to, so the template works once
pasted into the file: `MYAPP_DATABASE_URL=` for a field `DATABASE_URL` under
`env_prefix="MYAPP_"`, and the alias for an aliased field (prefixed when
`env_prefix_target` is `"alias"` or `"all"`, using the first choice of an `AliasChoices`
that a plain value binds and a `.env` file can hold).

An `AliasPath` with more than one component, such as `AliasPath("PAYLOAD", "token")`,
reads its field from inside the JSON value of `PAYLOAD` (`PAYLOAD={"token": "..."}`), and
pydantic-settings fails to load a plain `PAYLOAD=value`. So the template never writes
`PAYLOAD=` for it: for `AliasChoices(AliasPath("PAYLOAD", "token"), "TOKEN")` it writes
`TOKEN=`, and for a field that has no other choice it prints a comment instead:

```text
# token is not in this template: pydantic-settings reads it only from inside a JSON value of 'PAYLOAD'
```

python-dotenv reads a key that holds whitespace, `=` or `#` only in single quotes, so
such a name is written in them: `'MY KEY'=` for `alias="MY KEY"`. Written bare,
`MY KEY=` would bind nothing and `A=B=` would set a variable `A`. Single quotes cannot
hold a `'`, so no `.env` line sets a name that has one and needs the quotes, such as
`O'B RIEN`. Nor can one set a name that starts with `'` or holds a carriage return.
For a field that binds only such names, the template prints a comment saying so, never a
line that binds nothing:

```text
# obrien is not in this template: python-dotenv cannot read "O'B RIEN" as a .env key
```

The template is printed exactly as built: a long line is never broken at the terminal
width, and square brackets in a default or a description are printed as written. An
optional variable's default stays a comment, every line of it when it spans lines, so
pasting the template sets only the required variables.

### `--verbose`, `-v`

Show additional details including missing optional variables with their defaults.

```bash
envdrift validate .env.production -s config.settings:ProductionSettings -v
```

## Examples

### Basic Validation

```bash
envdrift validate .env.production --schema config.settings:ProductionSettings
```

Output when passing:

```text
╭─────────────────────── envdrift validate ───────────────────────╮
│ Validating: .env.production                                     │
│ Schema: config.settings:ProductionSettings                      │
╰─────────────────────────────────────────────────────────────────╯

Validation PASSED
```

### Validation with Errors

Diagnostics display values, field names, paths and schema patterns literally: square
brackets and backslashes are printed as written. Invalid values such as
`[/api, /health]` are reported without interrupting validation of the remaining files.

```bash
envdrift validate .env.production --schema config.settings:ProductionSettings
```

Output when failing:

```text
╭─────────────────────── envdrift validate ───────────────────────╮
│ Validating: .env.production                                     │
│ Schema: config.settings:ProductionSettings                      │
╰─────────────────────────────────────────────────────────────────╯

Validation FAILED

MISSING REQUIRED VARIABLES:
  * DATABASE_URL - PostgreSQL connection string
  * API_KEY - Backend service API key

TYPE ERRORS:
  * PORT: Expected integer, got 'not_a_number'

Summary: 3 error(s), 0 warning(s)

Run with --fix to generate template for missing variables.
```

That hint is printed only when the report failed, variables are missing, and
`--fix` was not already passed. `--fix` writes a template for those missing
variables and does not repeat the hint. A failure with no missing variables
(for example only type errors or forbidden extra variables) does not offer
the hint, because there is no template to write. Unencrypted secrets are
reported as warnings (use `envdrift encrypt --check` for strict enforcement).
Extra-variable warnings are listed in name order.

### CI/CD Pipeline

```yaml
# GitHub Actions
- name: Validate environment
  run: |
    pip install envdrift
    envdrift validate .env.production \
      --schema config.settings:ProductionSettings \
      --ci
```

### Generate Fix Template

```bash
envdrift validate .env.production -s config.settings:ProductionSettings --fix
```

### Validate Multiple Environments

```bash
# Development
envdrift validate .env.development -s config.settings:DevelopmentSettings --ci

# Staging
envdrift validate .env.staging -s config.settings:StagingSettings --ci

# Production
envdrift validate .env.production -s config.settings:ProductionSettings --ci
```

### Skip Encryption Warnings

```bash
envdrift validate .env.development -s config.settings:Settings --no-check-encryption
```

### Verbose Output

```bash
envdrift validate .env.production -s config.settings:ProductionSettings -v
```

Shows missing optional variables:

```text
MISSING OPTIONAL VARIABLES (have defaults):
  * DEBUG (default: False)
  * LOG_LEVEL (default: INFO)
  * WORKERS (default: 4)
```

A default that a `default_factory` makes is shown as `(default: from default_factory)`:
`-v` does not call the factory to show it. Validation itself still calls the factory of a
field the file leaves unset, in the model it builds, as the app's startup does.

`-v` prints a default as Python prints it (`['a', 'b']` for a list), which is not always
the text a `.env` line takes. The `--fix` template writes the line to paste.

## Schema Requirements

Your Pydantic Settings class should be importable. If you have module-level code that instantiates settings, check for `ENVDRIFT_SCHEMA_EXTRACTION`:

```python
import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    DATABASE_URL: str
    DEBUG: bool = False

# Skip instantiation during schema extraction
if os.getenv("ENVDRIFT_SCHEMA_EXTRACTION"):
    settings = None
else:
    settings = Settings()
```

## What Gets Validated

| Check                              | Error/Warning | Description                                          |
| :--------------------------------- | :------------ | :--------------------------------------------------- |
| Missing required vars              | Error         | Fields without defaults must exist                   |
| Type mismatches                    | Error         | Values must be accepted by pydantic for the type     |
| Field/model validator rejection    | Error         | Custom Pydantic validators must accept the settings  |
| Unexpected model-build exception   | Error         | A validator, `model_post_init` or `default_factory` raised; only the exception type is reported |
| Model checks that could not run    | Error         | A check read an encrypted value or removed its stand-in, the stand-in stopped them, none could be built, none reaches its field, or more shapes of an encrypted JSON value than `validate` tries could serve the fields that read it |
| Empty values for non-str fields    | Error         | `PORT=` crashes a real `int` field at startup        |
| Complex fields with invalid JSON   | Error         | `list`/`dict`/nested fields are JSON-decoded         |
| Extra vars (with `extra="forbid"`) | Error         | Unknown variables not allowed (`DOTENV_PUBLIC_KEY*` exempt) |
| Extra vars (with `extra="ignore"`) | Warning       | Unknown variables allowed but noted                  |
| Unencrypted sensitive vars         | Warning       | Fields marked `sensitive=True` should be encrypted   |
| Case-insensitive name collision    | Warning       | Two `.env` keys differ only in case                  |
| Unparsable non-comment content     | Warning       | Ignored content is reported by starting line number  |

> **Note:** Variable names are matched against schema fields
> case-insensitively, mirroring Pydantic Settings (`case_sensitive=False`). So an
> UPPERCASE `.env` (e.g. `API_KEY`) satisfies a lowercase field (`api_key`). If a
> single `.env` defines two keys that differ only in case (e.g. both `API_KEY` and
> `api_key`), they collapse to one field: the **last occurrence wins** (matching
> Pydantic) and a warning reports which value was kept and which was ignored, so
> the collision is never silent.

## Known limits

`validate` judges an encrypted value without its plaintext. For most schemas that is enough:
it checks every plaintext value, and tells you when a check of the model could not run. For
the schema shapes below it cannot follow what the app does with the decrypted file. They are
rare, and they are limits of the check, not planned fixes. If your schema has one, run
`validate` on the decrypted file as well, for example in the step that already decrypts it.

Shapes where `validate` can **fail a file the app loads**:

- Two fields read one key, one by its name and another by an alias, and the value there is
  encrypted or one of them reads it with a type the other cannot hold.
- An encrypted value sits behind a later `AliasChoices` entry or an `AliasPath`: in a member of
  a union of models, in a nested model with `loc_by_alias=False`, or where an earlier choice
  already gave the field its value.
- A union of fixed-length tuples reads an encrypted JSON list whole, and one member refuses an
  item another member takes.
- A null inside an encrypted JSON value that two fields share under a `NamedTuple`, a
  `TypedDict`, an `extra="allow"` model or an `AliasPath` reader.

Shapes where `validate` can **pass a file the app rejects**:

- Two fields read one encrypted value with types no single value satisfies.
- An encrypted first `AliasChoices` entry that decrypts to `null`, so the app falls back to
  the field's next choice, or a later `AliasPath` field's encrypted variable that writes over
  an earlier field's key.
- A JSON key and an encrypted nested variable that name the same mapping key in different
  case (`DB={"HOST": ...}` beside an encrypted `DB__HOST`).

Shapes where the verdict can **follow the shell** `validate` runs in:

- A nested field typed as a `BaseSettings` subclass. That class reads the process environment
  in the app too. Declare nested models as `BaseModel`s.
- A settings class whose constructor calls pydantic-settings' private build API itself and
  then builds from fresh sources.
- A validator that tests `type(value) is str` on an encrypted value, on Python 3.11 or through
  a C iterator such as `map(type, ...)`. Use `isinstance`.

## See Also

- [diff](diff.md) - Compare .env files
- [encrypt](encrypt.md) - Check/perform encryption
- [init](init.md) - Generate schema from .env

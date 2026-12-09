"""Tests for envdrift.integrations.dotenvx_keys: dotenvx's own key rules, ported.

Every expectation about how dotenvx parses ``.env.keys``, names keys and derives
public keys was first checked against the pinned dotenvx binary (the variants
below decrypt, or fail to, with ``dotenvx get -fk``); the integration suite
(tests/integration/test_dotenvx_key_reuse.py) re-checks the important ones
against the real binary at test time.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from envdrift.integrations.dotenvx_keys import (
    KeyReuseError,
    KeyTarget,
    assignment_line_pattern,
    assignment_values,
    distinct_keys,
    dotenvx_environment,
    dotenvx_key_names,
    has_encrypted_values,
    held_key_problem,
    key_outcome_problem,
    normalize_public_key,
    parse_assignments,
    plan_key_reuse,
    private_key_candidates,
    private_key_scalar,
    private_keys,
    public_key_for,
    public_key_values,
    rewrite_public_keys,
    seed_public_key,
)
from tests.helpers import DOTENVX_KEY_PAIRS

K1, PUB1 = DOTENVX_KEY_PAIRS[0]
K2, PUB2 = DOTENVX_KEY_PAIRS[1]
NAME = "DOTENV_PRIVATE_KEY_PRODUCTION"
BOM = chr(0xFEFF)


# --- public keys: plain secp256k1 arithmetic, checked against dotenvx ---------


@pytest.mark.parametrize(("private_key", "public_key"), DOTENVX_KEY_PAIRS)
def test_public_key_for_matches_dotenvx_generated_pairs(private_key: str, public_key: str):
    assert public_key_for(private_key) == public_key


@pytest.mark.parametrize(
    ("spelling", "valid"),
    [
        pytest.param(K1.upper(), True, id="uppercase-hex"),
        pytest.param(K1 + "zz", True, id="node-hex-stops-at-first-bad-pair"),
        pytest.param(K1 + "a", True, id="node-hex-drops-odd-digit"),
        pytest.param("0x" + K1, False, id="0x-prefix"),
        pytest.param(K1[:-2], False, id="short"),
        pytest.param(K1 + "ab", False, id="33-bytes"),
        pytest.param("0" * 64, False, id="zero-scalar"),
        pytest.param("zzz_not_hex", False, id="garbage"),
        pytest.param("", False, id="empty"),
    ],
)
def test_private_key_accepted_exactly_like_dotenvx(spelling: str, valid: bool):
    """dotenvx uses ``new PrivateKey(Buffer.from(hex, "hex"))``; mirror its verdicts."""
    assert (private_key_scalar(spelling) is not None) is valid
    if valid:
        assert public_key_for(spelling) == PUB1
    else:
        with pytest.raises(ValueError, match="not a valid dotenvx private key"):
            public_key_for(spelling)


def test_normalize_public_key_compresses_uncompressed_form():
    # 04 || x || y for the first pair: its y is odd (prefix 03).
    x_hex = PUB1[2:]
    from envdrift.integrations.dotenvx_keys import _P

    x = int(x_hex, 16)
    y_squared = (pow(x, 3, _P) + 7) % _P
    y = pow(y_squared, (_P + 1) // 4, _P)
    if y % 2 == 0:  # pick the odd root, as the compressed prefix 03 says
        y = _P - y
    uncompressed = "04" + x_hex + format(y, "064x")
    assert normalize_public_key(uncompressed.upper()) == PUB1
    assert normalize_public_key("pub") == "pub"


# --- the .env.keys parser is dotenvx's scanner (S2) ----------------------------


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(f"{NAME}={K1}", id="plain"),
        pytest.param(f"{BOM}{NAME}={K1}", id="utf8-bom"),
        pytest.param(f"export {NAME}={K1}", id="export"),
        pytest.param(f"{NAME} = {K1}", id="spaces-around-equals"),
        pytest.param(f"{NAME}= {K1}", id="space-after-equals"),
        pytest.param(f"{NAME}={K1} # team key", id="inline-comment"),
        pytest.param(f"{NAME}={K1}#c", id="comment-without-space"),
        pytest.param(f"   {NAME}={K1}", id="leading-spaces"),
        pytest.param(f"\t{NAME}={K1}", id="leading-tab"),
        pytest.param(f'{NAME}="{K1}"', id="double-quotes"),
        pytest.param(f"{NAME}='{K1}'", id="single-quotes"),
        pytest.param(f"{NAME}=`{K1}`", id="backticks"),
        pytest.param(f'{NAME}="{K1}" # c', id="quoted-with-comment"),
        pytest.param(f"{NAME}: {K1}", id="colon-form"),
    ],
)
def test_parser_reads_the_key_where_dotenvx_does(line: str):
    """Each line form decrypts with ``dotenvx get -fk`` in the pinned binary."""
    assert assignment_values(f"# header\n{line}\n", NAME) == [K1]


def test_parser_keeps_every_value_of_a_repeated_name_in_order():
    text = f"{NAME}={K1}\r\n# comment\r\n{NAME}={K2}\r\n"
    assert assignment_values(text, NAME) == [K1, K2]


def test_parser_does_not_read_a_lowercase_or_commented_name():
    text = f"dotenv_private_key_production={K1}\n# {NAME}={K2}\n"
    assert assignment_values(text, NAME) == []


def test_parser_empty_value_and_escapes():
    parsed = parse_assignments("A=\nB=\"x\\ny\"\nC='it\\'s'\n")
    assert parsed == {"A": [""], "B": ["x\ny"], "C": ["it's"]}


def test_private_key_candidates_split_like_the_dotenvx_key_ring():
    assert private_key_candidates([f"{K1},{K2}", K1]) == [K1, K2, K1]


def test_distinct_keys_treats_two_spellings_of_one_key_as_one():
    assert distinct_keys([K1, K1.upper(), K2, K1 + "zz"]) == [K1, K2]


def test_assignment_line_pattern_matches_reader_forms_only():
    pattern = assignment_line_pattern(NAME)
    assert pattern.match(f"{BOM}export {NAME} = x")
    assert pattern.match(f"{NAME}: x")
    assert not pattern.match(f"# {NAME}=x")
    assert not pattern.match(f"{NAME}_OTHER=x")


def test_public_key_values_and_encrypted_values():
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}" # -fk keys\nA=encrypted:abc\nB=plain\n'
    assert public_key_values(text) == [PUB1]
    assert has_encrypted_values(text)
    assert not has_encrypted_values(f'DOTENV_PUBLIC_KEY="{PUB1}"\nA=plain\n')


# --- key names exactly as dotenvx derives them (N1) ----------------------------


@pytest.mark.parametrize(
    ("filename", "suffix"),
    [
        (".env", None),
        (".env.txt", None),
        (".env.production", "PRODUCTION"),
        (".env.Production", "PRODUCTION"),
        (".ENV.Staging", "STAGING"),
        (".env.production.txt", "PRODUCTION"),
        (".env.prod.eu", "PROD_EU"),
        (".env.prod.eu.west", "PROD_EU"),
        (".env.a.b.c.d", "A_B"),
        ("config.env.prod", "PROD"),
        ("secrets.env", "SECRETSDEVELOPMENT"),
        ("postgresql.env", "POSTGRESQLDEVELOPMENT"),
        (".env-prod", "DEVELOPMENT-PROD"),
    ],
)
def test_dotenvx_key_names_match_the_binary(filename: str, suffix: str | None):
    """Each name is what the pinned dotenvx minted for that filename."""
    public, private = dotenvx_key_names(filename)
    if suffix is None:
        assert (public, private) == ("DOTENV_PUBLIC_KEY", "DOTENV_PRIVATE_KEY")
    else:
        assert public == f"DOTENV_PUBLIC_KEY_{suffix}"
        assert private == f"DOTENV_PRIVATE_KEY_{suffix}"


def test_dotenvx_environment_is_lowercase():
    assert dotenvx_environment(".env.PROD.eu.West") == "prod_eu"


# --- seeding the header dotenvx itself would write -----------------------------


def test_seed_public_key_writes_the_dotenvx_header(tmp_path: Path):
    env_file = tmp_path / ".env.prod"
    seeded = seed_public_key("A=1\n", env_file, tmp_path / ".env.keys", PUB1)
    assert seeded == (
        "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/\n"
        "#/            public-key encryption for .env files          /\n"
        "#/       [how it works](https://dotenvx.com/encryption)     /\n"
        "#/----------------------------------------------------------/\n"
        f'DOTENV_PUBLIC_KEY_PROD="{PUB1}"\n'
        "\n"
        "# .env.prod\n"
        "A=1\n"
    )


def test_seed_public_key_keeps_a_shebang_first_and_names_a_custom_keys_file(tmp_path: Path):
    env_file = tmp_path / ".env.production"
    seeded = seed_public_key("#!/bin/sh\nA=1", env_file, tmp_path / ".secrets.keys", PUB1)
    lines = seeded.split("\n")
    assert lines[0] == "#!/bin/sh"
    assert lines[5] == f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}" # -fk .secrets.keys'
    assert lines[-1] == "A=1"


# --- planning: reuse the held key or refuse (#938, B4) -------------------------


def _plan(
    env_text: str,
    keys_text: str | None,
    tmp_path: Path,
    name: str = NAME,
    held_key: str | None = None,
):
    target = KeyTarget(tmp_path / ".env.production", tmp_path / ".env.keys", name)
    if held_key is None:
        return plan_key_reuse(env_text, keys_text, target)
    return plan_key_reuse(env_text, keys_text, target, held_key=held_key)


def test_plan_without_a_held_key_changes_nothing(tmp_path: Path):
    plan = _plan("A=1\n", "DOTENV_PRIVATE_KEY_STAGING=" + K2 + "\n", tmp_path)
    assert plan.held_key is None
    assert plan.env_text == "A=1\n"


def test_plan_seeds_the_held_keys_public_key(tmp_path: Path):
    plan = _plan("A=1\n", f"{NAME}={K1}\n", tmp_path)
    assert plan.public_key == PUB1
    assert public_key_values(plan.env_text) == [PUB1]
    assert plan.env_text.endswith("# .env.production\nA=1\n")


def test_plan_keeps_a_matching_header(tmp_path: Path):
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\nA=encrypted:x\nB=new\n'
    assert _plan(text, f"export {NAME} = {K1} # vault\n", tmp_path).env_text == text


def test_plan_rewrites_another_keys_header_while_nothing_is_encrypted(tmp_path: Path):
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}" # -fk x\nA=plain\n'
    plan = _plan(text, f"{NAME}={K1}\n", tmp_path)
    assert plan.env_text == f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}" # -fk x\nA=plain\n'


def test_plan_leaves_a_public_key_line_inside_a_value_alone(tmp_path: Path):
    """A key-like line in a quoted value is the value's text: only the header is rewritten."""
    note = 'NOTE="text\nDOTENV_PUBLIC_KEY_X=literal\n"\n'
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"\n{note}A=plain\n'
    plan = _plan(text, f"{NAME}={K1}\n", tmp_path)
    assert plan.env_text == f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\n{note}A=plain\n'


def test_plan_refuses_ciphertext_without_a_public_key(tmp_path: Path):
    """Nothing ties the held key to values with no header: seeding one could mix two keys."""
    with pytest.raises(KeyReuseError, match="holds encrypted values but no DOTENV_PUBLIC_KEY"):
        _plan("A=encrypted:abc\nB=new\n", f"{NAME}={K1}\n", tmp_path)


def test_plan_drops_the_other_lines_of_a_multiline_public_key(tmp_path: Path):
    """A header whose quoted value spans lines is replaced whole: no line of it is left."""
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}\nDOTENV_PRIVATE_KEY_PRODUCTION=hidden"\nA=plain\n'
    plan = _plan(text, f"{NAME}={K1}\n", tmp_path)
    assert plan.env_text == f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\nA=plain\n'
    assert private_keys(plan.env_text) == {}


def test_plan_refuses_a_file_encrypted_under_another_key(tmp_path: Path):
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"\nA=encrypted:abc\nB=new\n'
    with pytest.raises(KeyReuseError, match="encrypted with another public key"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


def test_plan_refuses_two_different_held_keys(tmp_path: Path):
    with pytest.raises(KeyReuseError, match="holds 2 different keys"):
        _plan("A=1\n", f"{NAME}={K1}\n{NAME}={K2}\n", tmp_path)


def test_plan_refuses_a_comma_list_of_two_keys(tmp_path: Path):
    with pytest.raises(KeyReuseError, match="holds 2 different keys"):
        _plan("A=1\n", f"{NAME}={K1},{K2}\n", tmp_path)


def test_plan_accepts_the_same_key_twice(tmp_path: Path):
    assert _plan("A=1\n", f"{NAME}={K1}\n{NAME}={K1.upper()}\n", tmp_path).held_key == K1


@pytest.mark.parametrize("value", ["zzz_not_hex", ""])
def test_plan_refuses_a_value_dotenvx_cannot_use(tmp_path: Path, value: str):
    """A garbage key fails with what is wrong, not with a "second value" (B2)."""
    with pytest.raises(KeyReuseError, match="is not a valid dotenvx key"):
        _plan("A=1\n", f"{NAME}={value}\n", tmp_path)


# --- a key handed over in memory: ephemeral mode's vault key (#966) ------------


def test_plan_seeds_a_given_key_without_a_keys_file(tmp_path: Path):
    plan = _plan("A=1\n", None, tmp_path, held_key=K1)
    assert plan.held_key == K1
    assert plan.public_key == PUB1
    assert public_key_values(plan.env_text) == [PUB1]


def test_plan_uses_the_given_key_whatever_the_keys_file_holds(tmp_path: Path):
    """The given key is the key: a stale keys file is not read for it."""
    plan = _plan("A=1\n", f"{NAME}={K2}\n{NAME}={K1}\n", tmp_path, held_key=K1)
    assert plan.public_key == PUB1
    assert public_key_values(plan.env_text) == [PUB1]


def test_plan_refuses_a_given_key_dotenvx_cannot_use(tmp_path: Path):
    with pytest.raises(KeyReuseError, match=f"The key given for {NAME} is not a valid dotenvx"):
        _plan("A=1\n", None, tmp_path, held_key="f" * 64)


def test_plan_refuses_a_file_encrypted_under_another_key_than_the_given_one(tmp_path: Path):
    text = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"\nA=encrypted:abc\nB=new\n'
    with pytest.raises(KeyReuseError, match="encrypted with another public key"):
        _plan(text, None, tmp_path, held_key=K1)


def test_rewrite_public_keys_rewrites_split_headers_and_skips_multiline_values():
    """Split ``DOTENV_PUBLIC_KEY*`` headers rewrite cleanly; inner value lines stay untouched."""
    assert rewrite_public_keys("DOTENV_PUBLIC_KEY\n=old\n", PUB1) == f'DOTENV_PUBLIC_KEY="{PUB1}"\n'
    assert (
        rewrite_public_keys("DOTENV_PUBLIC_KEY:\nold\n", PUB1) == f'DOTENV_PUBLIC_KEY: "{PUB1}"\n'
    )
    assert (
        rewrite_public_keys("  export DOTENV_PUBLIC_KEY_PROD\n  =old\n", PUB1)
        == f'  export DOTENV_PUBLIC_KEY_PROD="{PUB1}"\n'
    )
    multiline = 'NOTE="hello\nDOTENV_PUBLIC_KEY\n=fake"\n'
    assert rewrite_public_keys(multiline, PUB1) == multiline
    assert (
        rewrite_public_keys(f'{multiline}DOTENV_PUBLIC_KEY="old"\n', PUB1)
        == f'{multiline}DOTENV_PUBLIC_KEY="{PUB1}"\n'
    )


@pytest.mark.parametrize("sep", ["\r", "\u2028", "\u2029"])
def test_rewrite_public_keys_handles_lone_cr_and_unicode_line_separators(sep: str, tmp_path: Path):
    """``rewrite_public_keys`` and ``plan_key_reuse`` rewrite headers ending in CR / LS / PS."""
    raw = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"{sep}SECRET=plain{sep}'
    expected = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"{sep}SECRET=plain{sep}'
    assert rewrite_public_keys(raw, PUB1) == expected
    assert _plan(raw, f"DOTENV_PRIVATE_KEY_PRODUCTION={K1}\n", tmp_path).env_text == expected
    split = f'DOTENV_PUBLIC_KEY_PRODUCTION{sep}="{PUB2}"{sep}SECRET=plain{sep}'
    assert rewrite_public_keys(split, PUB1) == expected
    if sep == "\r":
        assert (
            rewrite_public_keys(f"DOTENV_PUBLIC_KEY_PRODUCTION\r={PUB2}\rSECRET=plain\r", PUB1)
            == expected
        )


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (f"DOTENV_PUBLIC_KEY_PRODUCTION\n={PUB2}\n", f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\n'),
        (f"DOTENV_PUBLIC_KEY_PRODUCTION:\n{PUB2}\n", f'DOTENV_PUBLIC_KEY_PRODUCTION: "{PUB1}"\n'),
        (
            f"  export DOTENV_PUBLIC_KEY_PRODUCTION\n  ={PUB2}\n",
            f'  export DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\n',
        ),
    ],
)
def test_plan_rewrites_split_public_key_headers(tmp_path: Path, header: str, expected: str):
    plan = _plan(f"{header}A=plain\n", f"{NAME}={K1}\n", tmp_path)
    assert plan.env_text == f"{expected}A=plain\n"
    assert public_key_values(plan.env_text) == [PUB1]


def test_plan_refuses_a_header_it_cannot_rewrite(tmp_path: Path):
    """dotenvx reads a header with a leading ``\\v``; refuse instead of mangling."""
    text = f"\vDOTENV_PUBLIC_KEY_PRODUCTION={PUB2}\n"
    assert public_key_values(text) == [PUB2]
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


@pytest.mark.parametrize(
    "header",
    [
        "DOTENV_PUBLIC_KEY_PRODUCTION=`02aaaa\nAPI_KEY=secret`\n",
        "DOTENV_PUBLIC_KEY_PRODUCTION:\nAPI_KEY=secret\n",
        'DOTENV_PUBLIC_KEY_PRODUCTION="02aaaa\\\\"\nAPI_KEY=secret"\n',
    ],
    ids=["backtick-value", "value-on-the-next-line", "escaped-backslash-then-quote"],
)
def test_rewrite_public_keys_keeps_a_line_python_dotenv_reads(header: str, tmp_path: Path):
    """dotenvx reads the header's value across two lines, python-dotenv reads API_KEY (#1135).

    Replacing the header dropped the second line with it, so the app silently lost
    ``API_KEY``. The header is left as it is, and the plan refuses instead.
    """
    import io

    from dotenv import dotenv_values

    text = f"{header}OTHER=1\n"
    assert dotenv_values(stream=io.StringIO(text), interpolate=False)["API_KEY"]

    assert rewrite_public_keys(text, PUB1) == text
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


def _app_loads(text: str) -> list[dict[str, str]]:
    """What python-dotenv loads from ``text``, the header aside: as ``dotenv_values``, then
    as ``load_dotenv``.

    ``dotenv_values`` lets a value set earlier in the file win over the environment, and
    ``load_dotenv`` (``override=False``) the environment over the file: what it loads is
    what it sets, every variable with a value that the environment does not hold yet. A
    name without a value loads nothing.
    """
    import io
    import os

    from dotenv.main import DotEnv

    loads = []
    for override in (True, False):
        values = DotEnv(None, stream=io.StringIO(text), override=override).dict()
        if not override:
            values = {name: value for name, value in values.items() if name not in os.environ}
        header = {_HEADER, f"{_HEADER}:"}
        loads.append({k: v for k, v in values.items() if v is not None and k not in header})
    return loads


_HEADER = "DOTENV_PUBLIC_KEY_PRODUCTION"


def test_app_loads_reads_what_load_dotenv_sets_in_the_environment(monkeypatch):
    """``load_dotenv`` (``override=False``) keeps a variable the environment already holds.

    ``DotEnv(...).dict()`` gives the file's value for it all the same, so the helper counts
    only what ``load_dotenv`` sets: the same for two texts whatever the environment held
    before. Checked against what the real ``load_dotenv`` adds to ``os.environ``.
    """
    import io
    import os

    from dotenv import load_dotenv

    text = "API_KEY=from-the-file\nOTHER=${API_KEY:-fallback}\n"
    monkeypatch.setenv("API_KEY", "from-the-environment")
    monkeypatch.setenv("OTHER", "set")  # so that monkeypatch puts OTHER back as it was
    monkeypatch.delenv("OTHER")
    as_load_dotenv = _app_loads(text)[1]
    environment = dict(os.environ)

    load_dotenv(stream=io.StringIO(text), override=False)

    set_now = {name: value for name, value in os.environ.items() if environment.get(name) != value}
    assert set_now == {"OTHER": "from-the-environment"}
    assert as_load_dotenv == set_now


@pytest.mark.parametrize("in_environment", [False, True], ids=["unset", "set"])
@pytest.mark.parametrize(
    ("text", "rewritten"),
    [
        (
            f"{_HEADER}=`\nAPI_KEY=secret\n`\nOTHER=${{API_KEY:-fallback}}\nAPI_KEY=secret\n",
            f'{_HEADER}="{PUB1}"\nOTHER=${{API_KEY:-fallback}}\nAPI_KEY=secret\n',
        ),
        (
            f"{_HEADER}=`\nAPI_KEY=secret\n`\nOTHER=${{API_KEY}}\nAPI_KEY=secret\n",
            f'{_HEADER}="{PUB1}"\nOTHER=${{API_KEY}}\nAPI_KEY=secret\n',
        ),
        (
            f"{_HEADER}=`\nAPI_KEY=secret\n`\nA=${{API_KEY}}\nB=x-${{A}}\nAPI_KEY=secret\n",
            f'{_HEADER}="{PUB1}"\nA=${{API_KEY}}\nB=x-${{A}}\nAPI_KEY=secret\n',
        ),
        (
            f"{_HEADER}:\nAPI_KEY\nOTHER=${{API_KEY:-fallback}}\n",
            f'{_HEADER}: "{PUB1}"\nOTHER=${{API_KEY:-fallback}}\n',
        ),
        (
            f"{_HEADER}=`02aa\nDOTENV_PUBLIC_KEY_OTHER=x`\nOTHER=1\n",
            f'{_HEADER}="{PUB1}"\nOTHER=1\n',
        ),
        (
            f"{_HEADER}=02aa\nKEY_COPY=${{{_HEADER}}}\n",
            f'{_HEADER}="{PUB1}"\nKEY_COPY=${{{_HEADER}}}\n',
        ),
    ],
    ids=[
        "a-hidden-assignment-a-default-reads",
        "a-reference-without-default",
        "a-nested-reference",
        "a-bare-name-a-default-reads",
        "a-continuation-named-like-a-public-key",
        "a-reference-to-the-header",
    ],
)
def test_rewrite_public_keys_keeps_every_value_python_dotenv_loads(
    text: str, rewritten: str, in_environment: bool, tmp_path: Path, monkeypatch
):
    """A rewrite must not change a value the app loads, in any environment (#1135).

    Comparing the last value of each name, unexpanded, missed a dropped assignment that
    an expansion reads before a later one hides it, a name with no value (which expands
    to nothing), and a dropped line named like a public key. ``rewritten`` is the text
    the rewrite would make; python-dotenv loads other values from it.
    """
    for name in ("API_KEY", "A", _HEADER):  # an app whose environment lacks them
        monkeypatch.delenv(name, raising=False)
    assert _app_loads(text) != _app_loads(rewritten)

    if in_environment:  # what envdrift's own environment holds must not change the verdict
        monkeypatch.setenv("API_KEY", "from-the-environment")
    assert rewrite_public_keys(text, PUB1) == text
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


def test_rewrite_public_keys_keeps_an_assignment_a_later_line_sets_again(tmp_path: Path):
    """Each assignment python-dotenv reads counts, not only the last value of each name.

    Here the app would load ``API_KEY=two`` either way, but the dropped ``API_KEY`` line is
    still refused: the check fails closed, as the encrypt docs say.
    """
    text = f"{_HEADER}=`02aa\nAPI_KEY=one`\nAPI_KEY=two\n"
    assert _app_loads(text) == _app_loads(f'{_HEADER}="{PUB1}"\nAPI_KEY=two\n')

    assert rewrite_public_keys(text, PUB1) == text
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


@pytest.mark.parametrize(
    ("text", "rewritten", "environment"),
    [
        (
            f"API_KEY=secret\n{_HEADER}=`02aaaa\nAPI_KEY\n`\nOTHER=1\n",
            f'API_KEY=secret\n{_HEADER}="{PUB1}"\nOTHER=1\n',
            {},
        ),
        (
            f"B=\nA=${{B}}\n{_HEADER}=`02aaaa\nA\n`\nC=${{A}}\nA=\n",
            f'B=\nA=${{B}}\n{_HEADER}="{PUB1}"\nC=${{A}}\nA=\n',
            {"B": "ENV"},
        ),
    ],
    ids=["a-bare-name-hides-an-earlier-value", "the-environment-sets-a-name-a-line-reads"],
)
def test_rewrite_public_keys_keeps_what_a_bare_name_does_in_any_environment(
    text: str, rewritten: str, environment: dict[str, str], tmp_path: Path, monkeypatch
):
    """A name alone on a line is read as unset: it hides an earlier value of the name.

    Dropped with the header, it let ``API_KEY=secret`` load where nothing loaded before.
    With ``B`` set in the environment, ``load_dotenv`` (``override=False``) expands ``A=${B}``
    to ``ENV``, which the dropped ``A`` hid from ``C=${A}``: ``C`` went from ``''`` to
    ``ENV``. The earlier check resolved names as ``dotenv_values`` does and missed it.
    """
    for name in ("API_KEY", "A", "B", "C", _HEADER):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    assert _app_loads(text) != _app_loads(rewritten)

    assert rewrite_public_keys(text, PUB1) == text
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


def test_rewrite_public_keys_drops_a_bare_name_nothing_else_names(tmp_path: Path):
    """A name alone on a line that no other line sets or reads changes nothing python-dotenv
    loads in any environment, so a header correction may still drop it."""
    text = f"A=1\n{_HEADER}=`02aa\nlonely\n`\nB=${{A}}\n"
    expected = f'A=1\n{_HEADER}="{PUB1}"\nB=${{A}}\n'

    assert rewrite_public_keys(text, PUB1) == expected
    assert _plan(text, f"{NAME}={K1}\n", tmp_path).env_text == expected


@pytest.mark.parametrize(
    "text",
    [
        f"{_HEADER}=`02aa\n{_HEADER}=other`\nOTHER=1\n",
        f"A=`x\n{_HEADER}=kept`\n{_HEADER}=`02aa\n{_HEADER}=other`\nOTHER=1\n",
        f"DOTENV_PUBLIC_KEY_CI=02bb\n{_HEADER}=`02aa\nDOTENV_PUBLIC_KEY_CI=other`\n",
        f"{_HEADER}=`02aa\r\n{_HEADER}=other`\r\nOTHER=1\r\n",
    ],
    ids=["the-header-s-own-name", "after-a-line-it-keeps", "another-header-s-name", "crlf"],
)
def test_rewrite_public_keys_keeps_a_dropped_line_that_binds_a_header_name(
    text: str, tmp_path: Path
):
    """A line the rewrite drops is compared even when it binds a header's name.

    python-dotenv takes no backtick as a quote, so the second line of a backtick-quoted
    header value is an assignment of its own to it, here of a header's name. Leaving
    every binding of a header's name out of the comparison left that line out too, and
    the rewrite dropped it: python-dotenv loaded the new key where it loaded ``other``.
    Only each header's own binding, where dotenvx reads the header, is left out now.
    """
    assert rewrite_public_keys(text, PUB1) == text
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


@pytest.mark.parametrize(
    "text",
    [
        f"A=`x\n{_HEADER}=kept`\n{_HEADER}=02aa\nB=1\n",
        f"A=`x\r\n{_HEADER}=kept`\r\n{_HEADER}=02aa\r\nB=1\r\n",
        f"{BOM}A=1\n{_HEADER}=02aa\nB=1\n",
        f"A=1\n{BOM}{_HEADER}=02aa\nB=1\n",
        f"A=1\n\n\n  export {_HEADER} = 02aa # note\nB=1\n",
        f"A=1\n{BOM}{_HEADER}=02aa\nCOPY=${{A}}\n",
    ],
    ids=[
        "a-line-it-keeps-binds-the-name",
        "crlf",
        "a-bom-the-file-starts-with",
        "a-bom-before-the-header",
        "blank-lines-export-and-a-comment",
        "an-expansion-of-another-name",
    ],
)
def test_rewrite_public_keys_leaves_out_only_the_header_s_own_binding(text: str):
    """Each header's own binding is the one python-dotenv reads where dotenvx reads it.

    A line binding the header's name that the rewrite keeps compares equal, and whatever
    comes before the name (line ends, a BOM, blank lines, ``export``), python-dotenv's
    binding of the header is found where dotenvx reads the header. An expansion that reads
    no header does not stop the rewrite.
    """
    assert rewrite_public_keys(text, PUB1) == text.replace("02aa", f'"{PUB1}"')


@pytest.mark.parametrize("lead", ["", "  "], ids=["at-the-line-start", "after-spaces"])
def test_rewrite_public_keys_keeps_a_header_an_expansion_reads_with_its_bom(
    lead: str, tmp_path: Path
):
    """python-dotenv reads a BOM before a name as part of the name, in a ``${...}`` too.

    The check compared the names expansions read with dotenvx's header names, which hold
    no BOM, so it missed that ``COPY`` reads the header, and the rewrite changed ``COPY``
    from ``02aa`` to the new key. The names python-dotenv reads where the headers are are
    compared too now.
    """
    import io

    from dotenv import dotenv_values

    text = f"A=1\n{lead}{BOM}{_HEADER}=02aa\nCOPY=${{{BOM}{_HEADER}}}\n"
    rewritten = text.replace("02aa", f'"{PUB1}"')
    assert dotenv_values(stream=io.StringIO(text))["COPY"] == "02aa"
    assert dotenv_values(stream=io.StringIO(rewritten))["COPY"] == PUB1

    assert rewrite_public_keys(text, PUB1) == text
    with pytest.raises(KeyReuseError, match="could not rewrite it safely"):
        _plan(text, f"{NAME}={K1}\n", tmp_path)


# --- after dotenvx: the outcome check (#938) -----------------------------------


def _held_plan(tmp_path: Path):
    return _plan("A=1\n", f"{NAME}={K1}\n", tmp_path)


def test_outcome_holds_when_dotenvx_used_the_held_key(tmp_path: Path):
    plan = _held_plan(tmp_path)
    keys = f"{NAME}={K1}\n"
    assert key_outcome_problem(plan, keys, keys, plan.env_text + "A=encrypted:x\n") is None


def test_outcome_flags_a_second_value_for_the_held_name(tmp_path: Path):
    plan = _held_plan(tmp_path)
    problem = key_outcome_problem(plan, f"{NAME}={K1}\n", f"{NAME}={K1}\n{NAME}={K2}\n", "")
    assert problem == f"dotenvx changed {NAME} in the keys file"


def test_outcome_flags_a_replaced_value(tmp_path: Path):
    plan = _held_plan(tmp_path)
    assert key_outcome_problem(plan, f"{NAME}={K1}\n", f"{NAME}={K2}\n", "") is not None


def test_outcome_flags_any_new_key_name_when_one_was_held(tmp_path: Path):
    plan = _held_plan(tmp_path)
    after = f"{NAME}={K1}\nDOTENV_PRIVATE_KEY_PROD={K2}\n"
    problem = key_outcome_problem(plan, f"{NAME}={K1}\n", after, plan.env_text)
    assert problem == f"dotenvx created DOTENV_PRIVATE_KEY_PROD instead of using {NAME}"


def test_outcome_flags_a_file_left_without_the_held_public_key(tmp_path: Path):
    """No public key after dotenvx is not proof of the held key: never accept it."""
    plan = _held_plan(tmp_path)
    keys = f"{NAME}={K1}\n"
    problem = key_outcome_problem(plan, keys, keys, "A=encrypted:x\n")
    assert problem is not None
    assert "carries no public key" in problem


def test_outcome_flags_another_public_key_when_one_was_held(tmp_path: Path):
    plan = _held_plan(tmp_path)
    keys = f"{NAME}={K1}\n"
    env_after = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"\nA=encrypted:x\n'
    assert "another key than" in (key_outcome_problem(plan, keys, keys, env_after) or "")


def test_outcome_accepts_a_minted_key_that_was_saved(tmp_path: Path):
    plan = _plan("A=1\n", None, tmp_path)
    env_after = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"\nA=encrypted:x\n'
    assert key_outcome_problem(plan, None, f"{NAME}={K2}\n", env_after) is None


def test_outcome_flags_a_minted_key_that_was_not_saved(tmp_path: Path):
    plan = _plan("A=1\n", None, tmp_path)
    env_after = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB2}"\nA=encrypted:x\n'
    problem = key_outcome_problem(plan, None, None, env_after)
    assert problem == "dotenvx encrypted the file with a key it did not save in the keys file"


def test_outcome_accepts_the_teams_public_key_without_a_local_key(tmp_path: Path):
    """Encrypting with a header's public key needs no private key (no false refusal)."""
    text = f'DOTENV_PUBLIC_KEY="{PUB2}"\nA=1\n'
    plan = _plan(text, None, tmp_path, name="DOTENV_PRIVATE_KEY")
    assert key_outcome_problem(plan, None, None, text + "B=encrypted:x\n") is None


def test_outcome_flags_a_second_public_key_prepended_to_the_file(tmp_path: Path):
    text = f'DOTENV_PUBLIC_KEY_LOCAL="{PUB2}"\nA=1\n'
    plan = _plan(text, None, tmp_path)
    env_after = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\n' + text
    problem = key_outcome_problem(plan, None, f"{NAME}={K1}\n", env_after)
    assert problem == "the file now carries two different public keys"


# --- read-only check for encrypted files (lock, B4) ----------------------------


def test_held_key_problem_flags_ciphertext_without_a_public_key():
    """Nothing ties a held key to values with no header, so lock cannot vouch for it."""
    problem = held_key_problem("A=encrypted:x\n", f"{NAME}={K1}\n", NAME) or ""
    assert "holds encrypted values but no DOTENV_PUBLIC_KEY" in problem
    assert held_key_problem("A=encrypted:x\n", None, NAME) is None


def test_held_key_problem_cases():
    header = f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\nA=encrypted:x\n'
    assert held_key_problem(header, f"{NAME}={K1}\n", NAME) is None
    assert held_key_problem(header, None, NAME) is None
    # dotenvx skips a value it cannot use as a key, so nothing could decrypt the file.
    assert "not a valid dotenvx key" in (held_key_problem(header, f"{NAME}=dummy\n", NAME) or "")
    assert "2 different keys" in (held_key_problem(header, f"{NAME}={K1},{K2}\n", NAME) or "")
    assert "another public key" in (held_key_problem(header, f"{NAME}={K2}\n", NAME) or "")

"""What the encrypted-value layout tests share (#1098, #1160 review).

Factories that raise or make a value, the app's own startup from a decrypted file, and an
oracle that tries every small JSON value an encrypted ``PAYLOAD`` can decrypt to.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NoReturn

from pydantic import (
    BaseModel,
)
from pydantic_settings import BaseSettings

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import (
    Validator,
    _factory_inputs,
    _factory_placements,
)
from tests.validator_helpers import _dotenvx_ciphertext

_CALLS: list[str] = []


def _no_source() -> NoReturn:
    _CALLS.append("called")
    raise RuntimeError("no default source")


def _made() -> str:
    return "made"


def _raise_error() -> NoReturn:
    """A factory that raises, as the app's does when no source has the value."""
    raise RuntimeError("no default source")


def _app_loads(settings_cls: type[BaseSettings], tmp_path: Path, payload: str) -> bool:
    """Whether the app loads its settings from a file whose ``PAYLOAD`` decrypts to ``payload``."""
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text(f"PAYLOAD={payload}\n", encoding="utf-8")
    try:
        settings_cls(_env_file=decrypted)
    except Exception:  # any startup failure: the app does not load the file
        return False
    return True


def _encrypted_payload_result(settings_cls: type[BaseSettings]) -> Any:
    """What validate makes of a file whose ``PAYLOAD`` is encrypted."""
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n")
    return Validator().validate(env, schema, False)


class _Pair(BaseModel):
    a: str


def _likeliest_input(schema: Any, encrypted: dict[str, tuple[str, str]]) -> dict[str, Any]:
    """The model input that holds the likeliest layout of the factory fields' ciphertexts."""
    return next(_factory_inputs({}, _factory_placements(schema, encrypted, set())))


_ABSENT = object()


def _payloads(tails: list[tuple[Any, ...]], top: bool = False) -> Iterator[Any]:
    """Each small JSON value at a spot the paths ``tails`` reach: absent (but at the top), a
    scalar, a mapping or a list, which holds such a value where a path goes on.
    """
    if not top:
        yield _ABSENT
    yield "5"  # a scalar every type here takes: a str, and an int from text
    yield from _mapping_payloads(tails)
    yield from _list_payloads(tails)


def _first_steps(tails: list[tuple[Any, ...]], kind: type) -> list[Any]:
    """The first steps of ``kind`` (keys or indices) the paths ``tails`` go on by, sorted."""
    return sorted({tail[0] for tail in tails if tail and isinstance(tail[0], kind)})


def _going_on_by(tails: list[tuple[Any, ...]], key: str) -> list[tuple[Any, ...]]:
    """What is left of the paths ``tails`` that go on by ``key``."""
    return [tail[1:] for tail in tails if tail[:1] == (key,)]


def _mapping_payloads(tails: list[tuple[Any, ...]]) -> Iterator[dict[str, Any]]:
    """Each mapping with a small value, or none, under every key a path goes on by."""
    keys = _first_steps(tails, str)
    held = [list(_payloads(_going_on_by(tails, key))) for key in keys]
    for values in itertools.product(*held):
        yield {key: value for key, value in zip(keys, values, strict=True) if value is not _ABSENT}


def _list_payloads(tails: list[tuple[Any, ...]]) -> Iterator[list[Any]]:
    """Each list long enough for no item, one, or each index a path goes on by to reach."""
    indices = _first_steps(tails, int)
    first = max((index + 1 for index in indices if index >= 0), default=0)
    longest = first + max((-index for index in indices if index < 0), default=0)
    for length in range(max(longest, 1) + 1):
        yield from _lists_of(length, tails)


def _lists_of(length: int, tails: list[tuple[Any, ...]]) -> Iterator[list[Any]]:
    """Each list of ``length`` items: a small value where a path reaches, else a scalar."""
    held = []
    for slot in range(length):
        held.append(_item_payloads([tail[1:] for tail in tails if _reaches(tail, slot, length)]))
    for values in itertools.product(*held):
        yield list(values)


def _item_payloads(tails: list[tuple[Any, ...]]) -> list[Any]:
    """Each small value a list item the paths ``tails`` reach holds; a scalar where none does."""
    if not tails:
        return ["5"]
    return [value for value in _payloads(tails) if value is not _ABSENT]


def _reaches(tail: tuple[Any, ...], slot: int, length: int) -> bool:
    """Whether a path goes on through item ``slot`` of a list of ``length`` items."""
    if not tail or not isinstance(tail[0], int):
        return False
    return (tail[0] + length if tail[0] < 0 else tail[0]) == slot


def _some_payload_loads(model: type[BaseModel], tails: list[tuple[Any, ...]]) -> bool:
    """Whether pydantic loads ``model`` from some small JSON ``PAYLOAD`` decrypts to.

    It gets the JSON as the app's dotenv source hands it over, decoded.
    """
    for payload in _payloads(tails, top=True):
        if _model_loads(model, payload):
            return True
    return False


def _model_loads(model: type[BaseModel], payload: Any) -> bool:
    """Whether pydantic loads ``model`` with ``PAYLOAD`` decoded to ``payload``."""
    try:
        model.model_validate({"PAYLOAD": payload})
    except Exception:  # any failure: the model does not load this payload
        return False
    return True


def _fails_only_with(result: Any, field: str, message: str) -> bool:
    """Whether ``result`` fails the file with one type error, on ``field``, that starts with
    ``message``, and nothing else: the known failure an ``xfail`` tracks."""
    if result.valid or set(result.type_errors) != {field}:
        return False
    if result.extra_vars or result.missing_required:
        return False
    return result.type_errors[field].startswith(message)

"""Property tests of the encrypted ``AliasPath`` layout against pydantic itself (#1160 review).

The layout must not depend on the order the fields are declared in, and validate must pass a
file exactly when pydantic loads the model from some small JSON the value decrypts to.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from typing import Any

from pydantic import (
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    create_model,
)
from pydantic_settings import BaseSettings

from envdrift.core.schema import SchemaLoader
from tests.validator_layout_helpers import (
    _encrypted_payload_result,
    _likeliest_input,
    _made,
    _no_source,
    _raise_error,
    _some_payload_loads,
)

# Paths an ``AliasPath`` can take below its key: keys, indices from either end, nesting and
# shared prefixes. The space is small and walked whole, so every run tests the same sets.
_PATHS: list[tuple[Any, ...]] = [
    ("a",),
    ("b",),
    (0,),
    (1,),
    (-1,),
    ("a", "x"),
    ("a", 0),
    (0, "x"),
    (-1, 0),
    (1, -1),
]


def _one_slot_each(paths: tuple[tuple[Any, ...], ...]) -> bool:
    """Whether some JSON value gives each path a slot of its own.

    None does when one path ends where another goes on, or when one spot is read both by key
    and by index. Indices from either end can always have slots of their own.
    """
    for path, other in itertools.combinations(paths, 2):
        shorter = min(len(path), len(other))
        apart = next((i for i in range(shorter) if path[i] != other[i]), shorter)
        if apart == shorter or isinstance(path[apart], int) != isinstance(other[apart], int):
            return False
    return True


def _laid_out_in_order(paths: tuple[tuple[Any, ...], ...], order: tuple[int, ...]) -> Any:
    """What ``PAYLOAD`` holds after placement when field ``f{i}`` reads ``paths[i]``.

    The fields are declared in ``order``, each with a ``default_factory``, and each gets the
    ciphertext ``C-f{i}``.
    """
    fields: dict[str, Any] = {
        f"f{i}": (
            str,
            Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", *paths[i])),
        )
        for i in order
    }
    schema = SchemaLoader().extract_metadata(
        create_model("Settings", __base__=BaseSettings, **fields)
    )
    encrypted = {name: ("PAYLOAD", f"C-{name}") for name in schema.fields}
    return _likeliest_input(schema, encrypted)["PAYLOAD"]


def _read_by_pydantic(paths: tuple[tuple[Any, ...], ...], laid_out: Any) -> dict[str, Any]:
    """What pydantic's own ``AliasPath`` lookup reads for field ``f{i}`` at ``paths[i]``."""
    reading: dict[str, Any] = {
        f"f{i}": (Any, Field(None, validation_alias=AliasPath("PAYLOAD", *path)))
        for i, path in enumerate(paths)
    }
    return create_model("Reader", **reading).model_validate({"PAYLOAD": laid_out}).model_dump()


def _check_every_declaration_order(paths: tuple[tuple[Any, ...], ...]) -> None:
    """The layout is the same for every order, and pydantic reads each field's own ciphertext.

    The second holds wherever some JSON value gives each path a slot of its own.
    """
    orders = itertools.permutations(range(len(paths)))
    layouts = [_laid_out_in_order(paths, order) for order in orders]
    assert all(layout == layouts[0] for layout in layouts), (paths, layouts)
    if _one_slot_each(paths):
        expected = {f"f{i}": f"C-f{i}" for i in range(len(paths))}
        assert _read_by_pydantic(paths, layouts[0]) == expected, (paths, layouts[0])


def test_every_set_of_paths_is_laid_out_alike_in_every_declaration_order() -> None:
    """Each set of up to three paths in ``_PATHS``, declared in every order, on one key.

    The layout must not change with the order the fields are declared in, and where some JSON
    value gives each path a slot of its own, pydantic's own ``AliasPath`` lookup must read
    each field's own ciphertext from it. Placing one path at a time made each field's slot
    hang on what the fields declared before it had placed (#1098 review).
    """
    for count in (1, 2, 3):
        for paths in itertools.combinations(_PATHS, count):
            _check_every_declaration_order(paths)


# What fields read in ``PAYLOAD``, by the rest of the path and the type: a spot read by key
# and by index, and containers read whole that other paths go on through (``()`` reads
# ``PAYLOAD`` whole). Fields that read one spot read one value, which validate judges for each
# field, as it judges any encrypted variable two fields read, so no two here read one spot
# (#1188).
_READS: list[tuple[tuple[Any, ...], Any]] = [
    ((), list[str]),
    ((), dict[str, str]),
    (("a",), str),
    (("a",), list[str]),
    (("a",), dict[str, str]),
    (("a",), dict[str, int] | list[str]),
    (("a", "b"), str),
    (("a", 0), str),
    (("k",), str),
    ((0,), str),
    ((1,), str),
    ((-1,), str),
]


# A factory that makes a value of each type: the other kind raises (``_raise_error``).
_MAKES: dict[Any, Any] = {
    str: _made,
    list[str]: list,
    dict[str, str]: dict,
    dict[str, int] | list[str]: dict,
}


def _read_sets() -> Iterator[tuple[tuple[tuple[tuple[Any, ...], Any], ...], tuple[bool, ...]]]:
    """Each set of up to three reads of different spots, and which of their factories raise."""
    every = itertools.chain.from_iterable(itertools.combinations(_READS, n) for n in (1, 2, 3))
    apart = [reads for reads in every if len({path for path, _ in reads}) == len(reads)]
    for reads in apart:
        raisings = itertools.product((True, False), repeat=len(reads))
        yield from ((reads, raising) for raising in raisings)


class _JudgedAlone(BaseModel):
    """A model judged by pydantic alone, with the config ``BaseSettings`` gives its fields.

    ``BaseSettings`` builds its values from its sources even in ``model_validate``, the
    process environment among them.
    """

    model_config = ConfigDict(extra="forbid", validate_default=True)


def _model_reading(
    reads: tuple[tuple[tuple[Any, ...], Any], ...],
    raising: tuple[bool, ...],
    base: type[BaseModel],
) -> Any:
    """A model whose field ``f{i}`` reads ``reads[i]`` with a factory that raises or makes."""
    fields: dict[str, Any] = {}
    for i, ((path, annotation), raises) in enumerate(zip(reads, raising, strict=True)):
        factory = _raise_error if raises else _MAKES[annotation]
        alias = AliasPath("PAYLOAD", *path) if path else "PAYLOAD"
        fields[f"f{i}"] = (annotation, Field(default_factory=factory, validation_alias=alias))
    return create_model("Settings", __base__=base, **fields)


def test_validate_passes_exactly_when_some_small_payload_loads() -> None:
    """Each set of up to three reads in ``_READS``, each factory raising or making a value.

    validate must pass the encrypted ``PAYLOAD`` exactly when pydantic loads the model from
    some small JSON it can decrypt to. One layout alone failed a file the app loads in
    another shape, and an error against a shape the layout made up was dropped, which passed
    a file no JSON serves (#1160 review).
    """
    verdicts = set()
    for reads, raising in _read_sets():
        alone = _model_reading(reads, raising, _JudgedAlone)
        loads = _some_payload_loads(alone, [path for path, _ in reads])
        result = _encrypted_payload_result(_model_reading(reads, raising, BaseSettings))
        assert result.valid is loads, (reads, raising, result.type_errors)
        verdicts.add(loads)
    assert verdicts == {True, False}

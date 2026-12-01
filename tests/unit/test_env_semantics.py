"""Unit tests for envdrift.core.env_semantics (#472).

The shared coercion module must mirror pydantic-settings exactly, and must
return ``skip`` (never a false verdict) for annotations it cannot check.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, TypeVar, get_args

import pytest
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Json,
    RootModel,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing_extensions import TypeAliasType

from envdrift.core import env_semantics
from envdrift.core.diff import DiffEngine, DiffType
from envdrift.core.env_semantics import (
    EnvDecodeOptions,
    coerce_env_value,
    decoding_disabled,
    field_complexity,
)
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader, SchemaMetadata

_HAS_DECODE_ANNOTATIONS = True
try:
    from pydantic_settings import ForceDecode, NoDecode
except ImportError:
    _HAS_DECODE_ANNOTATIONS = False

    class ForceDecode:  # type: ignore[no-redef]
        pass

    class NoDecode:  # type: ignore[no-redef]
        pass


_NEEDS_DECODE_ANNOTATIONS = pytest.mark.skipif(
    not _HAS_DECODE_ANNOTATIONS,
    reason="NoDecode/ForceDecode require pydantic-settings>=2.7",
)

# `type Hosts = list[str]` is 3.12+ syntax; TypeAliasType is what it compiles
# to, and typing_extensions provides it on every supported Python.
Hosts = TypeAliasType("Hosts", list[str])
Port = TypeAliasType("Port", int)
_T = TypeVar("_T")
# `type Pair[T] = list[T]` — a *subscripted* alias resolves via its origin.
Pair = TypeAliasType("Pair", list[_T], type_params=(_T,))
# The Json() marker instance exactly as pydantic stores it in FieldInfo.metadata.
_JSON_MARKERS = get_args(Json[list[str]])[1:]


class TestFieldComplexity:
    """Mirror of pydantic-settings' complex-field decision."""

    @pytest.mark.parametrize(
        ("tp", "expected"),
        [
            (str, (False, False)),
            (int, (False, False)),
            (bool, (False, False)),
            (bytes, (False, False)),
            (int | None, (False, False)),
            (list[str], (True, False)),
            (dict[str, int], (True, False)),
            (set[int], (True, False)),
            (tuple[int, ...], (True, False)),
            (list, (True, False)),
            # Annotated wrapping is unwrapped before the decision.
            (Annotated[list[str], "meta"], (True, False)),
            # ... including when the inner type is a union (#517 review):
            # get_origin(tp) is Annotated, so the union branch must run on the
            # peeled type, not the wrapper.
            (Annotated[list[str] | None, "meta"], (True, True)),
            # A union containing a complex member tolerates JSON parse failure.
            (list[str] | None, (True, True)),
            (list[str] | str, (True, True)),
            # A pydantic Json marker suppresses complexity: the raw string
            # passes through the env source and Json decodes it at validation.
            (Json[list[str]], (False, False)),
            (Json[list[str]] | None, (False, False)),
            # PEP 695 `type X = ...` aliases resolve to their value first.
            (Hosts, (True, False)),
            (Port, (False, False)),
            (Hosts | None, (True, True)),
            (Pair[str], (True, False)),
            # RootModel complexity is judged by the *root* annotation.
            (RootModel[str], (False, False)),
            (RootModel[list[str]], (True, False)),
        ],
    )
    def test_complexity_matrix(self, tp, expected):
        assert field_complexity(tp) == expected

    def test_json_marker_in_field_metadata_is_not_complex(self):
        # pydantic strips `Json[list[str]]` to annotation=list[str] with
        # metadata=[Json()]; the mirror must honor the metadata the same way
        # the real _annotation_is_complex(annotation, metadata) does.
        assert field_complexity(list[str], _JSON_MARKERS) == (False, False)


class TestCoerceEnvValue:
    """Verdict semantics: ok / fail / skip."""

    def test_uncheckable_annotations_skip(self):
        assert coerce_env_value(None, "x").status == "skip"
        assert coerce_env_value(Any, "x").status == "skip"
        assert coerce_env_value(type(None), "x").status == "skip"

    def test_unadaptable_annotation_skips(self):
        # A dict is unhashable (uncached path) and TypeAdapter can't build for
        # it - the module must return skip, not crash or guess.
        weird = {"not": "a type"}
        assert coerce_env_value(weird, "x").status == "skip"

    def test_non_validation_error_from_scalar_validator_skips(self):
        def boom(value: object) -> object:
            raise RuntimeError("boom")

        weird = Annotated[int, BeforeValidator(boom)]
        assert coerce_env_value(weird, "5").status == "skip"

    def test_non_validation_error_from_complex_validator_skips(self):
        def boom(value: object) -> object:
            raise RuntimeError("boom")

        weird = Annotated[list[int], BeforeValidator(boom)]
        assert coerce_env_value(weird, "[1, 2]").status == "skip"

    def test_complex_union_falls_back_to_raw_string(self):
        result = coerce_env_value(list[str] | str, "not-json")
        assert result.status == "ok"
        assert result.value == "not-json"

    def test_complex_field_bad_json_fails_with_message(self):
        result = coerce_env_value(list[str], "a,b,c")
        assert result.status == "fail"
        assert "JSON" in (result.error or "")

    def test_scalar_failure_carries_pydantic_message(self):
        result = coerce_env_value(int, "not-a-number")
        assert result.status == "fail"
        assert "integer" in (result.error or "").lower()

    def test_adapter_cache_round_trip(self):
        # Same annotation twice: second call hits the cache and must agree.
        first = coerce_env_value(int, "42")
        second = coerce_env_value(int, "43")
        assert (first.status, first.value) == ("ok", 42)
        assert (second.status, second.value) == ("ok", 43)

    def test_json_metadata_field_accepts_json_string(self):
        # A Json[list[str]] field arrives as (list[str], metadata=[Json()]):
        # the raw string is not pre-decoded, the Json type parses it (#517).
        result = coerce_env_value(list[str], '["a","b"]', _JSON_MARKERS)
        assert result.status == "ok"
        assert result.value == ["a", "b"]

    def test_json_metadata_field_rejects_non_json(self):
        result = coerce_env_value(list[str], "a,b,c", _JSON_MARKERS)
        assert result.status == "fail"
        assert "JSON" in (result.error or "")

    def test_type_alias_list_is_json_decoded(self):
        result = coerce_env_value(Hosts, '["a","b"]')
        assert result.status == "ok"
        assert result.value == ["a", "b"]

    def test_type_alias_list_rejects_csv(self):
        result = coerce_env_value(Hosts, "a,b")
        assert result.status == "fail"

    def test_root_model_str_accepts_plain_string(self):
        result = coerce_env_value(RootModel[str], "plain")
        assert result.status == "ok"

    def test_root_model_list_is_json_decoded(self):
        result = coerce_env_value(RootModel[list[str]], '["a","b"]')
        assert result.status == "ok"
        assert coerce_env_value(RootModel[list[str]], "a,b").status == "fail"


def _split_csv_ints(value: object) -> object:
    if isinstance(value, str):
        return [int(part) for part in value.split(",")]
    return value


CsvInts = TypeAliasType("CsvInts", Annotated[list[int], NoDecode])
CsvParsedInts = TypeAliasType(
    "CsvParsedInts", Annotated[list[int], NoDecode, BeforeValidator(_split_csv_ints)]
)
ForcedInts = TypeAliasType("ForcedInts", Annotated[list[int], ForceDecode])
JsonListAlias = TypeAliasType("JsonListAlias", Json[list[str]])
Identity = TypeAliasType("Identity", _T, type_params=(_T,))
MaybeItem = TypeAliasType("MaybeItem", _T | None, type_params=(_T,))


class TestDecodeOptionsAndMarkers:
    """EnvDecodeOptions, TypeAliasType marker unwrapping, and pydantic-settings 2.0 fallback."""

    @_NEEDS_DECODE_ANNOTATIONS
    def test_skip_post_decode_returns_skip_status_across_paths(self):
        opts = EnvDecodeOptions(skip_post_decode=True)
        scalar = coerce_env_value(int, "not-an-int", options=opts)
        assert (scalar.status, scalar.value) == ("skip", "not-an-int")

        decoded = coerce_env_value(list[int], "[1, 2]", options=opts)
        assert (decoded.status, decoded.value) == ("skip", [1, 2])

        bad_json = coerce_env_value(list[int], "not-json", options=opts)
        assert bad_json.status == "fail"

        union_fallback = coerce_env_value(list[int] | str, "not-json", options=opts)
        assert (union_fallback.status, union_fallback.value) == ("skip", "not-json")

        raw_complex = coerce_env_value(CsvInts, "1,2,3", options=opts)
        assert (raw_complex.status, raw_complex.value) == ("skip", "1,2,3")

        none_opts = EnvDecodeOptions(parse_none_str="null", skip_post_decode=True)
        none_res = coerce_env_value(int, "null", options=none_opts)
        assert (none_res.status, none_res.value) == ("skip", None)

    def test_parse_none_str_validates_when_not_skipped(self):
        opts = EnvDecodeOptions(parse_none_str="null")
        ok_nullable = coerce_env_value(int | None, "null", options=opts)
        assert (ok_nullable.status, ok_nullable.value) == ("ok", None)
        assert coerce_env_value(int, "null", options=opts).status == "fail"

    @_NEEDS_DECODE_ANNOTATIONS
    def test_type_alias_preserves_no_decode_force_decode_and_json(self):
        assert field_complexity(CsvInts) == (True, False)
        assert decoding_disabled((), True, CsvInts) is True
        parsed = coerce_env_value(CsvParsedInts, "1,2,3")
        assert (parsed.status, parsed.value) == ("ok", [1, 2, 3])

        assert decoding_disabled((), False, ForcedInts) is False
        forced = coerce_env_value(
            ForcedInts, "[4, 5]", options=EnvDecodeOptions(enable_decoding=False)
        )
        assert (forced.status, forced.value) == ("ok", [4, 5])

        assert field_complexity(JsonListAlias) == (False, False)
        json_alias = coerce_env_value(JsonListAlias, '["a", "b"]', _JSON_MARKERS)
        assert (json_alias.status, json_alias.value) == ("ok", ["a", "b"])

    def test_generic_type_alias_substitutes_type_arguments(self):
        assert field_complexity(Identity[list[int]]) == (True, False)
        assert field_complexity(Identity[int]) == (False, False)
        assert field_complexity(MaybeItem[list[int]]) == (True, True)
        assert coerce_env_value(Identity[list[int]], "[1, 2]").value == [1, 2]
        assert coerce_env_value(Identity[list[int]], "not-json").status == "fail"

    def test_cyclic_type_alias_terminates(self):
        class _AliasCycle:
            __value__: Any

        left = _AliasCycle()
        right = _AliasCycle()
        left.__value__ = right
        right.__value__ = left
        assert field_complexity(left) == (False, False)
        assert decoding_disabled((), True, left) is False

    def test_missing_nodecode_forcedecode_fallback(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(env_semantics, "NoDecode", None)
        monkeypatch.setattr(env_semantics, "ForceDecode", None)
        assert decoding_disabled((), enable_decoding=True) is False
        assert decoding_disabled((None,), enable_decoding=True) is False
        assert decoding_disabled((), enable_decoding=False) is True
        ok = coerce_env_value(list[int], "[1, 2]")
        assert (ok.status, ok.value) == ("ok", [1, 2])
        disabled = coerce_env_value(
            list[int], "[1, 2]", options=EnvDecodeOptions(enable_decoding=False)
        )
        assert disabled.status == "fail"


class TestSchemaAndDiffSemanticsParity:
    """SchemaMetadata extraction and DiffEngine parity with env_semantics."""

    @_NEEDS_DECODE_ANNOTATIONS
    def test_schema_extracts_type_alias_metadata_and_caches_pre_type_validators(self):
        class PlainSettings(BaseSettings):
            port: int = 8000

        plain_meta = SchemaLoader().extract_metadata(PlainSettings)
        assert plain_meta.has_constraints is False
        assert plain_meta.has_pre_type_validator("port") is False
        assert SchemaMetadata("S", "m").has_pre_type_validator("port") is False

        class AliasSettings(BaseSettings):
            nums1: CsvParsedInts
            nums2: CsvParsedInts
            plain: int = 1

        alias_meta = SchemaLoader().extract_metadata(AliasSettings)
        assert NoDecode in alias_meta.fields["nums1"].type_metadata
        assert alias_meta.has_pre_type_validator("nums1") is True
        assert alias_meta.has_pre_type_validator("nums2") is True
        assert alias_meta.has_pre_type_validator("plain") is False
        # Repeated lookup uses the cached frozenset.
        assert alias_meta._pre_type_validators == frozenset({"nums1", "nums2"})
        assert alias_meta.has_pre_type_validator("nums1") is True

    def test_nested_basemodel_custom_validators_mark_has_own_checks(self):
        class DbFieldValidator(BaseModel):
            host: str

            @field_validator("host")
            @classmethod
            def non_empty(cls, value: str) -> str:
                return value

        class DbModelValidator(BaseModel):
            host: str

            @model_validator(mode="after")
            def check(self) -> DbModelValidator:
                return self

        class DbAnnotatedValidator(BaseModel):
            port: Annotated[int, AfterValidator(lambda v: v)]

        class DbPostInit(BaseModel):
            host: str

            def model_post_init(self, __context: Any) -> None:
                pass

        loader = SchemaLoader()
        for nested_cls in (
            DbFieldValidator,
            DbModelValidator,
            DbAnnotatedValidator,
            DbPostInit,
        ):
            settings_cls = type(
                "NestedSettings", (BaseSettings,), {"__annotations__": {"db": nested_cls}}
            )
            assert loader.extract_metadata(settings_cls).has_own_checks is True

    @_NEEDS_DECODE_ANNOTATIONS
    def test_diff_json_fallback_and_no_decode_respect_schema_decoding(self, tmp_path: Path):
        class Settings(BaseSettings):
            origins: list[str]
            raw_items: CsvInts
            port: int

        schema = SchemaLoader().extract_metadata(Settings)
        p1, p2 = tmp_path / ".env.1", tmp_path / ".env.2"
        p1.write_text('ORIGINS=[\'http://x\']\nRAW_ITEMS=["a","b"]\nPORT=true\n', encoding="utf-8")
        p2.write_text(
            'ORIGINS=[ \'http://x\' ]\nRAW_ITEMS=["a", "b"]\nPORT=yes\n', encoding="utf-8"
        )
        parser = EnvParser()
        diff = DiffEngine().diff(
            parser.parse(p1), parser.parse(p2), schema=schema, include_unchanged=True
        )
        by_name = {d.name: d.diff_type for d in diff.differences}
        # Decoding enabled: Python-literal list fails JSON decode on both sides
        # yet still normalizes structurally as UNCHANGED (cubic [39]).
        assert by_name["ORIGINS"] == DiffType.UNCHANGED
        # NoDecode field: raw strings are NOT JSON-decoded, so spacing differs.
        assert by_name["RAW_ITEMS"] == DiffType.CHANGED
        # Non-bool typed failure still suppresses bool-alias truthiness.
        assert by_name["PORT"] == DiffType.CHANGED

    def test_diff_respects_enable_decoding_false_and_parse_none_str(self, tmp_path: Path):
        class RawSettings(BaseSettings):
            model_config = SettingsConfigDict(enable_decoding=False, env_parse_none_str="NIL")
            tags: list[str]
            opt: int | None = None

        schema = SchemaLoader().extract_metadata(RawSettings)
        p1, p2 = tmp_path / ".env.1", tmp_path / ".env.2"
        p1.write_text('TAGS=["a","b"]\nOPT=NIL\n', encoding="utf-8")
        p2.write_text('TAGS=["a", "b"]\nOPT=0\n', encoding="utf-8")
        parser = EnvParser()
        diff = DiffEngine().diff(
            parser.parse(p1), parser.parse(p2), schema=schema, include_unchanged=True
        )
        by_name = {d.name: d.diff_type for d in diff.differences}
        assert by_name["TAGS"] == DiffType.CHANGED
        assert by_name["OPT"] == DiffType.CHANGED

        class OffNoneSettings(BaseSettings):
            model_config = SettingsConfigDict(env_parse_none_str="off")
            flag: bool | None = None

        off_schema = SchemaLoader().extract_metadata(OffNoneSettings)
        p1.write_text("FLAG=off\n", encoding="utf-8")
        p2.write_text("FLAG=false\n", encoding="utf-8")
        off_diff = DiffEngine().diff(
            parser.parse(p1), parser.parse(p2), schema=off_schema, include_unchanged=True
        )
        assert {d.name: d.diff_type for d in off_diff.differences}["FLAG"] == DiffType.CHANGED
        assert by_name["OPT"] == DiffType.CHANGED

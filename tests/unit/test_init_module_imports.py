"""``init`` writes a settings module that compiles and imports, or fails loudly (#1042).

Every test runs the real ``init`` (the CLI, and where it matters the public
``envdrift.api.init``) and then imports the module it wrote, so the checks are
about what the application gets: a digit string too long for an ``int`` field
(#1006).
"""

from __future__ import annotations

import importlib.util
import itertools
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner

from envdrift.api import init as api_init
from envdrift.cli import app

runner = CliRunner()

_module_names = (f"_envdrift_init_module_{n}" for n in itertools.count())


def _load(path: Path) -> ModuleType:
    """Import a generated settings module for real, under a fresh module name."""
    spec = importlib.util.spec_from_file_location(next(_module_names), path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _generate(env_file: Path, output: Path, entrypoint: str) -> None:
    """Run ``init`` through the CLI or the public API, and require success."""
    if entrypoint == "cli":
        result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])
        assert result.exit_code == 0, result.output
    else:
        assert api_init(env_file, output) == output


@pytest.fixture
def int_max_str_digits() -> Iterator[Callable[[int], None]]:
    """Change Python's int-string digit limit for one test, and restore it after."""
    original = sys.get_int_max_str_digits()
    yield sys.set_int_max_str_digits
    sys.set_int_max_str_digits(original)


# --- #1006: a digit string too long for an int field --------------------------------


@pytest.mark.parametrize("entrypoint", ["cli", "api"])
def test_digit_string_longer_than_4300_digits_is_a_str_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entrypoint: str
) -> None:
    """#1006: ``PORT=<5000 digits>`` failed with "Exceeds the limit (4300 digits)"."""
    monkeypatch.delenv("PORT", raising=False)
    value = "1" * 5000
    env_file = tmp_path / ".env"
    env_file.write_text(f"PORT={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, entrypoint)

    assert "    PORT: str\n" in output.read_text(encoding="utf-8")
    assert value == _load(output).Settings().PORT


@pytest.mark.parametrize(
    ("digits", "type_hint"), [(4300, "int"), (4301, "str")], ids=["4300-int", "4301-str"]
)
def test_int_fields_stop_at_the_longest_number_pydantic_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, digits: int, type_hint: str
) -> None:
    """#1006: 4300 digits is still an ``int`` with a default; one more is a ``str``."""
    monkeypatch.delenv("BIG_NUMBER", raising=False)
    value = "7" * digits
    env_file = tmp_path / ".env"
    env_file.write_text(f"BIG_NUMBER={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, "cli")

    source = output.read_text(encoding="utf-8")
    settings = _load(output).Settings()
    if type_hint == "int":
        assert f"    BIG_NUMBER: int = {value}\n" in source
        assert int(value) == settings.BIG_NUMBER
    else:
        assert "    BIG_NUMBER: str\n" in source
        assert value == settings.BIG_NUMBER


def test_lowered_python_digit_limit_makes_a_str_field_not_a_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    int_max_str_digits: Callable[[int], None],
) -> None:
    """#1006: under ``sys.set_int_max_str_digits(640)`` init exited 1 on 641 digits."""
    monkeypatch.delenv("BIG_NUMBER", raising=False)
    value = "7" * 641
    env_file = tmp_path / ".env"
    env_file.write_text(f"BIG_NUMBER={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"
    int_max_str_digits(640)

    result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])

    assert result.exit_code == 0, result.output
    assert "    BIG_NUMBER: str\n" in output.read_text(encoding="utf-8")
    assert value == _load(output).Settings().BIG_NUMBER


def test_disabled_python_digit_limit_still_writes_a_module_that_compiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    int_max_str_digits: Callable[[int], None],
) -> None:
    """#1006: with no limit, init wrote a 4301-digit ``int`` literal and exited 0.

    An interpreter with the default limit cannot compile that literal, so the
    application's import failed with a SyntaxError.
    """
    monkeypatch.delenv("BIG_NUMBER", raising=False)
    value = "7" * 4301
    env_file = tmp_path / ".env"
    env_file.write_text(f"BIG_NUMBER={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"
    int_max_str_digits(0)

    result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])

    # The application imports the module with Python's default limit.
    int_max_str_digits(sys.int_info.default_max_str_digits)
    assert result.exit_code == 0, result.output
    assert "    BIG_NUMBER: str\n" in output.read_text(encoding="utf-8")
    assert value == _load(output).Settings().BIG_NUMBER

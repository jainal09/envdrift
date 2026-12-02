"""Helpers the validator's tests share."""

from __future__ import annotations

import base64
import os
from typing import Any

import pytest


def _port_must_be_positive(model: Any) -> None:
    if model.PORT <= 0:
        raise ValueError("PORT must be positive")


def _without_env(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    """Keep the process environment out of a control that loads the settings from a file.

    pydantic-settings reads the environment before the file, by any case: an exported
    ``PORT`` replaced the file's ``PORT=0``, and the control did not raise. It merges a
    nested variable into the file's mapping too, so a name's ``__`` children go with it:
    an exported ``DB__OPTIONS__DEBUG`` reached a strict nested model as an extra key.
    """
    wanted = {name.lower() for name in names}
    for key in [key for key in os.environ if _named_or_nested(key.lower(), wanted)]:
        monkeypatch.delenv(key)


def _named_or_nested(key: str, names: set[str]) -> bool:
    """Whether ``key`` is one of ``names``, or a nested variable under one."""
    return key in names or any(key.startswith(f"{name}__") for name in names)


def _dotenvx_ciphertext(text_bytes: int) -> str:
    """A ciphertext shaped as dotenvx writes one, of a value ``text_bytes`` long.

    dotenvx puts 97 bytes of key, nonce and tag before the encrypted text, and encrypts an
    empty value too. Built, not written out, so no realistic key sits in the source.
    """
    return "encrypted:" + base64.b64encode(b"\x04" + bytes(96 + text_bytes)).decode()


__all__ = ["_dotenvx_ciphertext", "_port_must_be_positive", "_without_env"]

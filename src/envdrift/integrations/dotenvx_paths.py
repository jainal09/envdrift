"""The paths envdrift hands dotenvx, in the form dotenvx opens as those very files.

dotenvx's command line misreads some paths: a leading dash as options (#474), leading
whitespace, which it trims off ``-f`` but not off ``-fk`` (#1118), and a byte that is not
UTF-8, which it reads as another character, and so as another file (#1102). Each helper
here gives a path dotenvx reads as it is, or refuses it before dotenvx runs; a command that
writes before it decrypts asks first what the decrypt would refuse. ``DotenvxError`` and
``DotenvxWrapper`` come from ``envdrift.integrations.dotenvx``, which imports this module,
so they are imported where they are used.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from envdrift.integrations.dotenvx_keys import ciphertext_values


def _dash_safe_path(path: Path | str) -> str:
    """Return ``path`` as an argv string dotenvx cannot misparse as CLI flags.

    dotenvx's commander-based CLI treats a leading-dash argv value as bundled
    options: ``encrypt -f -dash.env`` eats ``-dash.env`` as flags, leaves the
    real file untouched, fabricates a different file (``-ash.env``) full of
    placeholder secrets, and appends a junk ``DOTENV_PRIVATE_KEY_-ASH...`` entry
    to ``.env.keys`` (#474). Prefixing a dash-leading relative path with the
    current directory makes it unambiguous; the key slug dotenvx derives from
    the basename is unchanged, so encrypt/decrypt round-trip normally.

    The ``./`` prefix is built literally (not via ``Path``): path arithmetic
    normalizes ``./-dash.env`` back to ``-dash.env``, which would silently
    defeat the protection.

    A path that starts with whitespace gets the prefix too. dotenvx trims the
    whitespace JavaScript's ``trim`` does (a tab, a no-break space, a BOM...)
    off the file it encrypts (``-f``) but not off its keys file (``-fk``), so
    for `` partial/.env.secret`` it wrote `` partial/.env.keys`` and then
    failed with ENOENT on ``partial/.env.secret``, or encrypted a placeholder
    file it made there and left the real one plaintext (#1118).
    """
    text = str(path)
    if text.startswith(("-", "\ufeff")) or text[:1].isspace():
        return f".{os.sep}{text}"
    return text


def _dotenvx_path(path: Path | str, cwd: Path | str | None) -> str:
    """Return ``path`` as the argument dotenvx, run in ``cwd``, opens as that very file.

    dotenvx runs on Node.js, which reads its arguments and its working directory as
    UTF-8 and turns a byte that is not UTF-8 into U+FFFD. It resolves a relative path
    against that directory, so a path whose full form holds such a byte (a folder
    named in Latin-1, say) is another path to it, from inside that folder too: it
    failed with ENOENT on a file that does not exist, and a decrypt blamed the key
    (#1102). No argument reaches such a file, so it is refused before dotenvx runs.

    Raises:
        DotenvxError: If dotenvx would read the path as another file.
    """
    resolved = Path(path)
    if not resolved.is_absolute():
        resolved = Path(cwd or os.curdir).resolve() / resolved
    from envdrift.integrations.dotenvx import DotenvxError

    full = os.path.normpath(resolved)  # as Node's path.resolve does
    if not _is_utf8(full):
        raise DotenvxError(
            f"dotenvx cannot open {full}: the path holds a byte that is not UTF-8 (a file or "
            "folder named in another encoding, such as Latin-1), and dotenvx reads paths as "
            "UTF-8, so it would open another file. Rename the folder or file whose name holds "
            "it. Nothing was changed."
        )
    return _dash_safe_path(path)


def _is_utf8(path: str) -> bool:
    """Whether dotenvx, which reads ``path`` as UTF-8, reads it as it is."""
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _sibling_env_keys_file(env_file: Path, env_keys_file: Path | str | None) -> Path | str:
    """Return the ``.env.keys`` path to hand dotenvx as ``-fk``.

    dotenvx **v2** writes and reads ``.env.keys`` in the *process working
    directory* when ``-fk`` is omitted; **v1** kept it next to the target file.
    envdrift's model — and every caller here — expects one key store per folder,
    living beside the env file (``env_file.parent/.env.keys``): the sync engine,
    :func:`normalize_dotenvx_metadata` and ``EnvKeysFile`` all read it there. So
    when the caller does not pin a keys file, default it to that sibling path,
    preserving v1's layout under v2 — a file in a subfolder keeps its private key
    beside it (and stays decryptable) instead of scattering it into cwd, where a
    later decrypt could not find it.
    """
    if env_keys_file is None:
        return env_file.parent / ".env.keys"
    return env_keys_file


def _decrypt_copy_name(env_file: Path) -> str:
    """The name of the temp copy a decrypt hands dotenvx: ``env_file``'s, without trailing
    whitespace.

    dotenvx trims whitespace off the end of ``-f`` too, so a copy named ``.env.production ``
    was looked for as ``.env.production`` (#1178). It finds the key by the public key, not
    the name, so the copy drops it.
    """
    return re.sub(r"[\s\ufeff]+\Z", "", env_file.name) or ".env"


def _decrypt_keys_arg(env_file: Path, keys_file: Path | str, cwd: Path | str | None) -> str:
    """Return the ``-fk`` argument a decrypt of ``env_file`` hands dotenvx, or refuse (#1102).

    A decrypt hands dotenvx a copy of the file in the temp folder, named as the file is
    (``_decrypt_copy_name``), and the keys file: a path of either that dotenvx would read
    as another file is refused before it runs. A refusal names a path of the user's, never
    the copy: the file when its own name holds the byte, else the keys file or temp folder.

    Raises:
        DotenvxError: If dotenvx would read one of the paths as another file.
    """
    from envdrift.integrations.dotenvx import DotenvxError

    if not _is_utf8(_decrypt_copy_name(env_file)):
        raise DotenvxError(
            f"dotenvx cannot decrypt {env_file}: its name holds a byte that is not UTF-8 (a "
            "file named in another encoding, such as Latin-1), and dotenvx reads paths as "
            "UTF-8, so it would open another file. Rename the file. Nothing was changed."
        )
    keys_arg = _dotenvx_path(keys_file, cwd)
    folder = tempfile.gettempdir()
    if not _is_utf8(folder):
        raise DotenvxError(
            f"dotenvx cannot decrypt {env_file}: the temp folder {folder}, where dotenvx is "
            "handed a copy of it, holds a byte that is not UTF-8, and dotenvx reads paths as "
            "UTF-8. Set TMPDIR to a folder whose path is UTF-8. Nothing was changed."
        )
    return keys_arg


def _decrypt_hands_dotenvx(env_file: Path) -> bool:
    """Whether a decrypt of ``env_file`` hands dotenvx a ciphertext, and so any path.

    The backend decrypts only a file ``is_file_encrypted`` finds a ciphertext in, and
    reports nothing to decrypt in any other; the wrapper then hands dotenvx the
    ``ciphertext_values`` of the file's text, if it has any. A file it cannot read, or not
    as UTF-8 text, it refuses for that before dotenvx runs: no path of it reaches dotenvx.
    """
    from envdrift.core.partial_encryption import is_file_encrypted
    from envdrift.integrations.dotenvx import DotenvxError, DotenvxWrapper

    try:
        return is_file_encrypted(env_file) and bool(
            ciphertext_values(DotenvxWrapper._decryptable_text(env_file)[1])
        )
    except (OSError, DotenvxError):
        return False


def refuse_a_decrypt_dotenvx_cannot_open(
    env_file: Path | str, env_keys_file: Path | str | None = None, cwd: Path | str | None = None
) -> None:
    """Raise the ``DotenvxError`` a decrypt of ``env_file`` raises before dotenvx runs when
    dotenvx would read one of its paths as another file (#1102); else do nothing.

    For a command that writes something before it decrypts: vault-pull wrote the key it
    fetched, and the refused decrypt left it on disk. It asks first instead, what the
    decrypt asks: whether it hands dotenvx any ciphertext (``_decrypt_hands_dotenvx``), so
    a file with none is not refused whatever its path, and then whether dotenvx opens the
    paths it hands it (``_decrypt_keys_arg``).
    """
    env_file = Path(env_file)
    if _decrypt_hands_dotenvx(env_file):
        _decrypt_keys_arg(env_file, _sibling_env_keys_file(env_file, env_keys_file), cwd)

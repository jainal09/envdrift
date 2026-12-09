"""Encryption and decryption commands for envdrift.

Supports multiple encryption backends:
- dotenvx (default): Uses dotenvx CLI for encryption
- sops: Uses Mozilla SOPS for encryption
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
from rich.text import Text

from envdrift.core.encryption import (
    EncryptionDetector,
    EncryptionReport,
    without_continuation_lines,
)
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader, SchemaLoadError, SchemaMetadata
from envdrift.encryption import EncryptionProvider, get_encryption_backend
from envdrift.encryption.base import (
    EncryptionBackend,
    EncryptionBackendError,
    EncryptionNotFoundError,
    EncryptionResult,
)
from envdrift.output.rich import (
    console,
    print_encryption_report,
    print_error,
    print_success,
    print_warning,
)
from envdrift.utils.git import GitError, git_tracks
from envdrift.utils.gitignore import ensure_gitignore_entries, unignored_paths
from envdrift.utils.shell import expansion_note, path_word, shell_word
from envdrift.vault.base import SecretNotFoundError, VaultError

if TYPE_CHECKING:
    from envdrift.config import EncryptionConfig, EnvdriftConfig


def _load_encryption_config():
    from envdrift.config import (
        ConfigLoadError,
        ConfigNotFoundError,
        EnvdriftConfig,
        find_config,
        load_config,
    )

    config_path = find_config()
    if not config_path:
        return EnvdriftConfig(), None

    try:
        return load_config(config_path), config_path
    except (ConfigNotFoundError, ConfigLoadError) as e:
        # An existing-but-broken config must abort: silently falling back to a
        # default EnvdriftConfig() used to encrypt a SOPS-configured project
        # with dotenvx (wrong backend, stray .env.keys minted) on exit 0 (#491).
        print_error(str(e))
        print_error(f"Fix (or remove) {config_path} and re-run.")
        raise typer.Exit(code=1) from None


def _resolve_config_path(config_path: Path | None, value: Path | str | None) -> Path | None:
    if not value:
        return None

    path = Path(value)
    if config_path and not path.is_absolute():
        return (config_path.parent / path).resolve()
    return path


def _refuse_companion_target(env_file: Path, action: str) -> None:
    """Refuse encrypt/decrypt on a companion file, by name, for every backend.

    ``envdrift encrypt .env.keys`` would encrypt the dotenvx private-key store
    itself: the keys become ciphertext under a brand-new keypair whose private
    half is never persisted, permanently locking out every encrypted file in
    the project — previously under a clean ``[OK]``/exit 0 (#474). The other
    companion suffixes (``.example``/``.sample``/``.template``) exist to be
    read as plaintext, so encrypting (or "decrypting") one is always a
    mistake. Reuses the canonical predicate that already excludes these names
    from push/pull.
    """
    from envdrift.env_files import _is_excluded_env_file

    if not _is_excluded_env_file(env_file.name):
        return
    if env_file.name.casefold().endswith(".keys"):
        consequence = (
            "Encrypting it would permanently lock out every file encrypted with its keys."
            if action == "encrypt"
            else "It is already plaintext; there is nothing to decrypt."
        )
        print_error(
            f"Refusing to {action} {env_file}: it is the dotenvx private-key "
            f"store and must stay plaintext. {consequence}"
        )
    else:
        print_error(
            f"Refusing to {action} {env_file}: it is a plaintext companion "
            "file (.example/.sample/.template), not a secret store."
        )
    raise typer.Exit(code=1)


def _is_companion_target(env_file: Path) -> bool:
    """Return whether ``env_file`` is a plaintext companion, by filename."""
    from envdrift.env_files import _is_excluded_env_file

    return _is_excluded_env_file(env_file.name)


def _refuse_companion_targets(
    files: list[Path],
    action: str,
    *,
    allow_plaintext_companions: bool,
) -> None:
    """Refuse companion files unless this is a non-destructive check batch."""
    if allow_plaintext_companions:
        return
    for env_file in files:
        _refuse_companion_target(env_file, action)


def _check_files_and_report(
    files: list[Path],
    analyze_file: Callable[[Path], EncryptionReport],
    detector: EncryptionDetector,
) -> bool:
    """Print check reports and return whether any non-companion file blocks a commit."""
    should_block = False
    for env_file in files:
        if _is_companion_target(env_file):
            print_warning(
                f"Skipping {env_file}: it is a plaintext companion file, not a secret store."
            )
            continue
        report = analyze_file(env_file)
        print_encryption_report(report)
        if detector.should_block_commit(report):
            should_block = True
    return should_block


def _protect_private_keys(env_file: Path) -> bool:
    """Ensure git ignores the dotenvx ``.env.keys`` private-key file; return whether it does.

    dotenvx writes the private decryption keys to ``.env.keys`` next to the
    encrypted file; committing it would defeat the encryption entirely. See
    :func:`protect_keys_file`; when git would still stage the file, the error is
    printed and False is returned.

    Raises:
        OSError: ``.gitignore`` could not be read or written.
    """
    problem = protect_keys_file(env_file.parent / ".env.keys")
    if problem is None:
        return True
    print_error(problem)
    return False


def protect_keys_file(keys_file: Path) -> str | None:
    """Make git ignore the private-key file ``keys_file``; say why `git add .` would still stage it.

    An entry goes in ``.gitignore`` when the file exists and is not already ignored (a
    no-op outside a git repository, and for SOPS, which writes no keys file), and the
    user is told. An entry does not keep git from staging a file it already tracks, or
    one that a later ``!`` rule re-includes: encrypt wrote the new private key into a
    tracked ``.env.keys``, and `git add .` staged it without a word (#1057). So git is
    asked whether it ignores the file. ``encrypt`` and ``lock`` (#1091) run this for the
    keys file they write or use.

    A keys file that is a symlink is two paths to git: the link, which `git add .` stages
    as a link, and the file it points to, which holds the key. Only that file was asked
    about, so `git add .` staged the link without a word, and in a clone without the
    file the link is broken, and dotenvx writes a new keys file in its place. Each path
    gets its entry, and the check, in the repository that would stage it.

    Returns:
        None when git ignores the file, or there is none; else what is wrong and what to do.

    Raises:
        OSError: ``.gitignore`` could not be read or written.
    """
    if not keys_file.exists():
        return None
    link = keys_file.is_symlink()
    added = ensure_gitignore_entries([keys_file])
    if link:
        added += ensure_gitignore_entries([keys_file], follow_symlinks=False)
    if added:
        print_warning(
            f"Added {', '.join(added)} to .gitignore — never commit your private keys (.env.keys)."
        )
    exposed = unignored_paths([keys_file])
    if exposed:
        return _stageable_keys_message(keys_file, exposed[0][1])
    exposed = unignored_paths([keys_file], follow_symlinks=False) if link else []
    if exposed:
        return _stageable_link_message(keys_file, exposed[0][1])
    return None


def _stageable_keys_message(keys_file: Path, reason: str | None) -> str:
    """Why `git add .` would stage the file that holds ``keys_file``'s key, and what to do.

    ``reason`` is ``unignored_paths``'s: None when git says it does not ignore the file.
    Through a symlink that file is the one the link leads to, which git was asked about:
    named by the link, the error gave a `git rm --cached` that matched no file git tracks.
    So it names that file. The command untracks it where git finds it, in its folder
    (``_git_for_written_file``): git is asked in the repository there, a submodule's say,
    and run from the superproject the command was refused. git reads the name literally
    (``--literal-pathspecs``): read as a pathspec, ``[x].keys`` also matched ``x.keys`` in
    a git newer than 2.43, and the command untracked that file too (#1123).
    """
    from envdrift.core.partial_encryption import (
        _git_for_written_file,
        _shown,
        _through_symlink,
    )

    held, name, holds = keys_file, str(keys_file), "which holds the private key"
    git, word = _git_for_written_file(keys_file)
    untrack = f"`{git} --literal-pathspecs rm --cached -- {word}`"
    # On Windows, a word the shell still changes in double quotes needs a warning (#1000).
    note = expansion_note(git, word)
    if _through_symlink(keys_file):
        held = keys_file.resolve()
        name = str(_shown(held))
        holds += f" ({keys_file} leads to it through a symlink)"
    if reason is not None:
        return (
            f"git could not say whether it ignores {name} ({reason}), {holds}, so envdrift "
            "cannot make sure `git add .` would not stage it. Never commit it."
        )
    try:
        tracked: bool | None = git_tracks(held)
    except GitError:
        tracked = None
    if tracked:
        return (
            f"git tracks {name}, {holds}, so .gitignore does not keep `git add .` from "
            f"staging it, and the keys it held are in the history. Run {untrack}, commit "
            "that, and rotate those keys."
        ) + note
    if tracked is False:
        return (
            f"git does not ignore {name}, {holds}: a rule in your git ignore files "
            "re-includes it (a `!` pattern, for example), so `git add .` would stage it. "
            "Remove that rule or make it more specific."
        )
    return (
        f"git does not ignore {name}, {holds}, so `git add .` would stage it: git tracks "
        "it, or a rule in your git ignore files re-includes it. If `git ls-files` lists "
        f"it, run {untrack} and rotate the keys it held."
    ) + note


def _stageable_link_message(link: Path, reason: str | None) -> str:
    """Why `git add .` would stage ``link``, a symlink to a private-key file, and what to do.

    git stages the link as a link, a blob that holds the path it points to, not the key.
    But in a clone where nothing is at that path, dotenvx writes a new keys file in the
    link's place, and `git commit -a` then commits the key. ``reason`` is
    ``unignored_paths``'s: None when git says it does not ignore the link. git reads the
    link's name literally, as in ``_stageable_keys_message`` (#1123).
    """
    from envdrift.core.partial_encryption import _shown

    link_to = f"a symlink to the private-key file {_shown(link.resolve())}"
    if reason is not None:
        return (
            f"git could not say whether it ignores {link} ({reason}), {link_to}, so envdrift "
            "cannot make sure `git add .` would not stage it. Never commit it."
        )
    git, word = _git_for_link(link)
    untrack = f"`{git} --literal-pathspecs rm --cached -- {word}`"
    note = expansion_note(git, word)
    try:
        tracked: bool | None = git_tracks(link, follow_symlinks=False)
    except GitError:
        tracked = None
    if tracked:
        return (
            f"git tracks {link}, {link_to}, so .gitignore does not keep `git add .` from "
            "staging it: in a clone without that file the link is broken, dotenvx writes "
            f"a new private key in its place, and `git commit -a` commits it. Run {untrack} "
            "and commit that."
        ) + note
    if tracked is False:
        return (
            f"git does not ignore {link}, {link_to}: a rule in your git ignore files "
            "re-includes it (a `!` pattern, for example), so `git add .` would stage it. "
            "Remove that rule or make it more specific."
        )
    return (
        f"git does not ignore {link}, {link_to}, so `git add .` would stage it: git tracks "
        "it, or a rule in your git ignore files re-includes it. If `git ls-files` lists "
        f"it, run {untrack} and commit that."
    ) + note


def _git_for_link(link: Path) -> tuple[str, str]:
    """The ``git`` to type, and the name to give, to act on the symlink ``link`` itself.

    git tracks the link in the repository of its folder, which ``git_tracks`` asks: a
    submodule's, say, where git run from the superproject refused the command. So the
    command runs git in that folder (``git -C``), unless it is the working directory,
    and names the link there. ``_git_for_written_file`` names the file the link leads to.
    """
    from envdrift.core.partial_encryption import _shown

    folder = _shown(link.parent.resolve())
    git = "git" if folder == Path() else f"git -C {path_word(folder)}"
    return git, path_word(link.name)


def _protect_private_keys_or_exit(env_file: Path) -> None:
    """``_protect_private_keys`` after an encryption, exiting 1 when it cannot be done.

    The key is on disk by then. A ``.gitignore`` that cannot be read or written raised a
    traceback that named neither the key nor the risk, and `git add .` staged the key
    (#1030): the error now names the key file. A key file git would stage all the same,
    one it tracks say, fails the command too (#1057).
    """
    try:
        protected = _protect_private_keys(env_file)
    except (OSError, UnicodeError) as exc:
        print_error(unwritable_gitignore_message(env_file.parent / ".env.keys", exc))
        raise typer.Exit(code=1) from None
    if not protected:
        raise typer.Exit(code=1)


def unwritable_gitignore_message(keys_file: Path, exc: BaseException) -> str:
    """The error for a ``.gitignore`` that could not take ``keys_file``'s entry (#1030)."""
    return (
        f"Could not add {keys_file} to .gitignore ({exc}), so `git add .` would stage "
        "the private key it holds: add it to .gitignore yourself and never commit it."
    )


def _report_not_installed(encryption_backend) -> None:
    """Print the not-installed error, surfacing any auto-install failure cause.

    When a backend recorded why its auto-install attempt failed (#475), telling
    the user only "X is not installed" plus instructions recommending
    ``auto_install`` (which just failed) hides the actionable cause.
    """
    from envdrift.cli_commands.encryption_helpers import print_install_guidance

    install_error = getattr(encryption_backend, "install_error", None)
    if isinstance(install_error, str) and install_error:
        print_error(
            f"{encryption_backend.name} auto-install failed: {install_error}", soft_wrap=True
        )
    print_install_guidance(encryption_backend, console)


@dataclass(frozen=True)
class _SopsEncryptOptions:
    """Resolved SOPS inputs from CLI flags and project configuration."""

    age_recipients: str | None = None
    kms_arn: str | None = None
    gcp_kms: str | None = None
    azure_kv: str | None = None
    config_file: Path | None = None
    age_key_file: Path | None = None


@dataclass(frozen=True)
class _EncryptAnalysisContext:
    """Dependencies shared while analyzing an encrypt/check file batch."""

    parser: EnvParser
    detector: EncryptionDetector
    schema_meta: SchemaMetadata | None
    backend: EncryptionProvider
    include_overridden_assignments: bool


def _resolve_sops_options(
    backend: EncryptionProvider,
    encryption_config: EncryptionConfig | None,
    config_path: Path | None,
    options: _SopsEncryptOptions,
) -> _SopsEncryptOptions:
    """Merge SOPS CLI values with configuration defaults."""
    if backend != EncryptionProvider.SOPS or encryption_config is None:
        return options

    config_file = options.config_file
    if config_file is None:
        config_file = _resolve_config_path(config_path, encryption_config.sops_config_file)

    age_key_file = options.age_key_file
    if age_key_file is None:
        age_key_file = _resolve_config_path(config_path, encryption_config.sops_age_key_file)

    return _SopsEncryptOptions(
        age_recipients=(
            options.age_recipients
            if options.age_recipients is not None
            else encryption_config.sops_age_recipients
        ),
        kms_arn=(
            options.kms_arn if options.kms_arn is not None else encryption_config.sops_kms_arn
        ),
        gcp_kms=(
            options.gcp_kms if options.gcp_kms is not None else encryption_config.sops_gcp_kms
        ),
        azure_kv=(
            options.azure_kv if options.azure_kv is not None else encryption_config.sops_azure_kv
        ),
        config_file=config_file,
        age_key_file=age_key_file,
    )


def _load_schema_metadata(
    schema: str | None, service_dir: Path | None, *, check: bool
) -> SchemaMetadata | None:
    """Load optional sensitive-field metadata, importing from the cwd without ``-d``.

    The cwd default is ``validate``'s, so a schema in the project root imports without
    ``-d .`` (#951). ``--check`` fails on a schema it cannot load: without it the gate
    cannot tell which values the schema marks sensitive, and it passed their plaintext.
    Encryption does not consult the schema, so there a load failure stays a warning.
    """
    if schema is None:
        return None

    loader = SchemaLoader()
    try:
        settings_cls = loader.load(schema, service_dir if service_dir is not None else Path.cwd())
        return loader.extract_metadata(settings_cls)
    except SchemaLoadError as e:
        if check:
            print_error(f"Could not load schema: {e}")
            raise typer.Exit(code=1) from None
        print_warning(f"Could not load schema: {e}")
        return None


def _analyze_encrypt_file(
    env_file: Path,
    context: _EncryptAnalysisContext,
) -> EncryptionReport:
    """Parse and analyze one env file, exiting cleanly on unreadable input."""
    try:
        # lenient=True so --check analyzes every KEY=value assignment dotenvx
        # would encrypt — a strict parse silently skips non-identifier keys
        # (e.g. MY-AWS-KEY) and would miss plaintext secrets in them.
        env = context.parser.parse(env_file, lenient=True)
    except (IsADirectoryError, ValueError) as e:
        # A directory passed instead of a file, or a non-UTF-8 / binary file —
        # surface cleanly instead of an uncaught traceback (#24, #25).
        print_error(str(e))
        raise typer.Exit(code=1) from None

    text = env_file.read_text(encoding="utf-8", errors="replace")
    analyzed_env = (
        without_continuation_lines(env, text)
        if context.backend == EncryptionProvider.DOTENVX
        else env
    )
    report = context.detector.analyze(
        analyzed_env,
        context.schema_meta,
        include_overridden_assignments=context.include_overridden_assignments,
    )
    # The parser drops a KEY: value line, which dotenvx loads and never encrypts (#1050)
    # and sops rejects as an invalid dotenv input line.
    context.detector.add_colon_assignments(report, text, context.schema_meta, context.backend.value)
    detected_backend = context.detector.detect_backend_for_file(env_file)
    if detected_backend:
        report.detected_backend = detected_backend
    elif report.detected_backend is None:
        report.detected_backend = context.backend.value
    return report


def _refuse_cross_backend_encryption(
    files: list[Path],
    analyze_file: Callable[[Path], EncryptionReport],
    detector: EncryptionDetector,
    backend: EncryptionProvider,
) -> None:
    """Analyze a whole batch before refusing ciphertext from another backend."""
    # Analyze every target before touching any backend: unreadable input and
    # cross-backend double encryption are refused up front (#475), and the
    # refusal must not depend on the selected backend being installed. Only
    # ciphertext can be double-encrypted, so the refusal rests on the ciphertext
    # the file holds: dotenvx keeps its DOTENV_PUBLIC_KEY header after a decrypt,
    # and that header alone blocked the dotenvx-to-SOPS migration (#949).
    for env_file in files:
        analyze_file(env_file)
        foreign = sorted(detector.ciphertext_backends_for_file(env_file) - {backend.value})
        if not foreign:
            continue
        report_backend = foreign[0]
        word = path_word(env_file)
        print_error(
            f"{env_file} is already encrypted with {report_backend}, but the "
            f"{backend.value} backend was selected. Double-encrypting would nest "
            f"ciphertexts and break decryption. Decrypt it first with "
            f"`envdrift decrypt {word} --backend {report_backend}` or re-run with "
            f"`--backend {report_backend}`." + expansion_note(word)
        )
        raise typer.Exit(code=1)


def _build_backend_config(
    backend: EncryptionProvider,
    encryption_config: EncryptionConfig | None,
    sops_options: _SopsEncryptOptions,
) -> dict[str, object]:
    """Build constructor configuration for the selected backend."""
    backend_config: dict[str, object] = {}
    if encryption_config and backend == EncryptionProvider.DOTENVX:
        backend_config["auto_install"] = encryption_config.dotenvx_auto_install
    if backend != EncryptionProvider.SOPS:
        return backend_config

    if encryption_config:
        backend_config["auto_install"] = encryption_config.sops_auto_install
    if sops_options.config_file:
        backend_config["config_file"] = sops_options.config_file
    if sops_options.age_key_file:
        backend_config["age_key_file"] = sops_options.age_key_file
    return backend_config


def _build_encrypt_kwargs(
    backend: EncryptionProvider,
    sops_options: _SopsEncryptOptions,
) -> dict[str, str]:
    """Build per-call encryption options for SOPS."""
    if backend != EncryptionProvider.SOPS:
        return {}

    encrypt_kwargs: dict[str, str] = {}
    for name in ("age_recipients", "kms_arn", "gcp_kms", "azure_kv"):
        value = getattr(sops_options, name)
        if value:
            encrypt_kwargs[name] = value
    return encrypt_kwargs


def _encrypt_one_file(
    env_file: Path,
    encryption_backend: EncryptionBackend,
    encrypt_kwargs: dict[str, str],
    *,
    smart_enabled: bool,
) -> None:
    """Encrypt one file or report its truthful smart-skip/no-op outcome."""
    from envdrift.cli_commands.encryption_helpers import should_skip_reencryption

    should_skip, skip_reason = should_skip_reencryption(
        env_file, encryption_backend, enabled=smart_enabled
    )
    if should_skip:
        print_success(f"Skipped re-encryption of {env_file} ({skip_reason})")
        return

    result = encryption_backend.encrypt(env_file, **encrypt_kwargs)
    if not result.success:
        print_error(result.message)
        # dotenvx may have written a new private key before the outcome check
        # failed: gitignore it before exiting, or `git add .` stages it (#950). A
        # .gitignore that cannot be read or written must not hide that failure.
        try:
            _protect_private_keys(env_file)
        except (OSError, UnicodeError) as exc:
            print_warning(f"Could not add .env.keys to .gitignore ({exc}): do not commit it.")
        raise typer.Exit(code=1)
    if result.changed:
        print_success(f"Encrypted {env_file} using {encryption_backend.name}")
    else:
        # Honest no-op (e.g. already encrypted): surface the backend's
        # message instead of an unconditional "Encrypted" banner (#475).
        print_warning(result.message)
    _protect_private_keys_or_exit(env_file)


def _encrypt_files(
    files: list[Path],
    backend: EncryptionProvider,
    encryption_config: EncryptionConfig | None,
    sops_options: _SopsEncryptOptions,
) -> None:
    """Construct the backend once and encrypt a preflighted file batch."""
    try:
        backend_config = _build_backend_config(backend, encryption_config, sops_options)
        encryption_backend = get_encryption_backend(backend, **backend_config)
        if not encryption_backend.is_installed():
            _report_not_installed(encryption_backend)
            raise typer.Exit(code=1)

        encrypt_kwargs = _build_encrypt_kwargs(backend, sops_options)
        smart_enabled = encryption_config.smart_encryption if encryption_config else False
        for env_file in files:
            _encrypt_one_file(
                env_file,
                encryption_backend,
                encrypt_kwargs,
                smart_enabled=smart_enabled,
            )
    except EncryptionNotFoundError as e:
        print_error(str(e))
        raise typer.Exit(code=1) from None
    except EncryptionBackendError as e:
        print_error(f"Encryption failed: {e}")
        raise typer.Exit(code=1) from None


def _prepare_encrypt_files(
    env_files: list[Path] | None,
    *,
    check: bool,
    deprecated_vault_options: tuple[object, ...],
) -> list[Path]:
    """Resolve and validate every target before loading project configuration."""
    files = list(env_files) if env_files else [Path(".env")]
    missing_files = [env_file for env_file in files if not env_file.exists()]
    if missing_files:
        for env_file in missing_files:
            print_error(f"ENV file not found: {env_file}")
        raise typer.Exit(code=1)

    # A check invocation can receive a broad pre-commit filename batch. It
    # permits plaintext companions while the check helper skips them, whereas
    # a destructive invocation refuses every companion target (#579).
    _refuse_companion_targets(
        files,
        "encrypt",
        allow_plaintext_companions=check,
    )
    if any(deprecated_vault_options):
        print_error("Vault verification moved to `envdrift decrypt --verify-vault ...`")
        raise typer.Exit(code=1)
    return files


def _ensure_encrypt_hook_setup(
    envdrift_config: EnvdriftConfig,
    config_path: Path | None,
) -> None:
    """Enforce configured hook prerequisites before selecting a backend."""
    from envdrift.integrations.hook_check import ensure_git_hook_setup

    hook_errors = ensure_git_hook_setup(config=envdrift_config, config_path=config_path)
    if not hook_errors:
        return
    for error in hook_errors:
        # An error can name what to install (pip install pyyaml): never broken (#1101).
        print_error(error, soft_wrap=True)
    raise typer.Exit(code=1)


def _resolve_encrypt_backend(
    requested_backend: str | None,
    encryption_config: EncryptionConfig | None,
) -> EncryptionProvider:
    """Resolve the CLI/config backend name and report invalid providers cleanly."""
    backend_name = requested_backend
    if backend_name is None:
        backend_name = encryption_config.backend if encryption_config else "dotenvx"
    try:
        return EncryptionProvider(backend_name.lower())
    except ValueError:
        print_error(f"Unknown encryption backend: {backend_name}")
        print_error("Supported backends: dotenvx, sops")
        raise typer.Exit(code=1) from None


def _run_encrypt_action(
    files: list[Path],
    *,
    check: bool,
    detector: EncryptionDetector,
    analyze_file: Callable[[Path], EncryptionReport],
    backend: EncryptionProvider,
    encryption_config: EncryptionConfig | None,
    sops_options: _SopsEncryptOptions,
) -> None:
    """Dispatch a prepared batch to the non-destructive check or encrypt path."""
    if check:
        if _check_files_and_report(files, analyze_file, detector):
            raise typer.Exit(code=1)
        return

    # The refusal reads the ciphertext in the values, so stripped-header
    # ciphertext is still refused before backend creation, and a header left
    # without ciphertext is not (#949).
    _refuse_cross_backend_encryption(files, analyze_file, detector, backend)
    _encrypt_files(files, backend, encryption_config, sops_options)


@dataclass(frozen=True)
class _EncryptCommandRequest:
    """Plain values collected by the Typer-facing encrypt callback."""

    env_files: list[Path] | None
    check: bool
    backend: str | None
    schema: str | None
    service_dir: Path | None
    age_recipients: str | None
    kms_arn: str | None
    gcp_kms: str | None
    azure_kv: str | None
    sops_config_file: Path | None
    age_key_file: Path | None
    verify_vault: bool
    vault_provider: str | None
    vault_url: str | None
    vault_region: str | None
    vault_secret: str | None


def _execute_encrypt_command(request: _EncryptCommandRequest) -> None:
    """Execute encrypt/check after Typer has parsed the command-line values."""
    files = _prepare_encrypt_files(
        request.env_files,
        check=request.check,
        deprecated_vault_options=(
            request.verify_vault,
            request.vault_provider,
            request.vault_url,
            request.vault_region,
            request.vault_secret,
        ),
    )

    envdrift_config, config_path = _load_encryption_config()
    encryption_config = getattr(envdrift_config, "encryption", None)
    _ensure_encrypt_hook_setup(envdrift_config, config_path)
    backend_enum = _resolve_encrypt_backend(request.backend, encryption_config)

    sops_options = _resolve_sops_options(
        backend_enum,
        encryption_config,
        config_path,
        _SopsEncryptOptions(
            age_recipients=request.age_recipients,
            kms_arn=request.kms_arn,
            gcp_kms=request.gcp_kms,
            azure_kv=request.azure_kv,
            config_file=request.sops_config_file,
            age_key_file=request.age_key_file,
        ),
    )
    detector = EncryptionDetector()
    analysis_context = _EncryptAnalysisContext(
        parser=EnvParser(),
        detector=detector,
        schema_meta=_load_schema_metadata(request.schema, request.service_dir, check=request.check),
        backend=backend_enum,
        include_overridden_assignments=request.check,
    )
    analyze_file = partial(_analyze_encrypt_file, context=analysis_context)
    _run_encrypt_action(
        files,
        check=request.check,
        detector=detector,
        analyze_file=analyze_file,
        backend=backend_enum,
        encryption_config=encryption_config,
        sops_options=sops_options,
    )


_EncryptFilesArg = Annotated[
    list[Path] | None, typer.Argument(help="Path(s) to .env file(s) (default: .env)")
]
_EncryptCheckOpt = Annotated[
    bool, typer.Option("--check", help="Only check encryption status, don't encrypt")
]
_EncryptBackendOpt = Annotated[
    str | None,
    typer.Option(
        "--backend",
        "-b",
        help="Encryption backend to use: dotenvx or sops (defaults to config or dotenvx)",
    ),
]
_EncryptSchemaOpt = Annotated[
    str | None, typer.Option("--schema", "-s", help="Schema for sensitive field detection")
]
_EncryptServiceDirOpt = Annotated[
    Path | None, typer.Option("--service-dir", "-d", help="Service directory for imports")
]
_EncryptAgeOpt = Annotated[
    str | None, typer.Option("--age", help="Age public key(s) for SOPS encryption")
]
_EncryptKmsOpt = Annotated[
    str | None, typer.Option("--kms", help="AWS KMS key ARN for SOPS encryption")
]
_EncryptGcpKmsOpt = Annotated[
    str | None, typer.Option("--gcp-kms", help="GCP KMS resource ID for SOPS encryption")
]
_EncryptAzureKvOpt = Annotated[
    str | None, typer.Option("--azure-kv", help="Azure Key Vault key URL for SOPS encryption")
]
_EncryptSopsConfigOpt = Annotated[
    Path | None, typer.Option("--sops-config", help="Path to .sops.yaml config for SOPS")
]
_EncryptAgeKeyOpt = Annotated[
    Path | None, typer.Option("--age-key-file", help="Path to age private key file for SOPS")
]
_DeprecatedVerifyVaultOpt = Annotated[
    bool,
    typer.Option(
        "--verify-vault",
        help="(Deprecated) Use `envdrift decrypt --verify-vault` instead",
        hidden=True,
    ),
]
_DeprecatedVaultProviderOpt = Annotated[
    str | None,
    typer.Option(
        "--provider", "-p", help="(Deprecated) Use with decrypt --verify-vault", hidden=True
    ),
]
_DeprecatedVaultUrlOpt = Annotated[
    str | None,
    typer.Option("--vault-url", help="(Deprecated) Use with decrypt --verify-vault", hidden=True),
]
_DeprecatedVaultRegionOpt = Annotated[
    str | None,
    typer.Option("--region", help="(Deprecated) Use with decrypt --verify-vault", hidden=True),
]
_DeprecatedVaultSecretOpt = Annotated[
    str | None,
    typer.Option("--secret", help="(Deprecated) Use with decrypt --verify-vault", hidden=True),
]

ENCRYPT_HELP_EPILOG = """Backend selection:
  Without --backend, envdrift uses envdrift.toml/pyproject.toml and then falls back to dotenvx.

Pre-commit:
  --check accepts multiple files so pass_filenames: true hooks can check one staged batch.

Examples:
  envdrift encrypt
  envdrift encrypt --backend sops
  envdrift encrypt --check .env.production .env.staging
  envdrift encrypt -b sops --age AGE_PUBLIC_KEY
  envdrift encrypt --sops-config .sops.yaml
"""


def encrypt_cmd(
    env_files: _EncryptFilesArg = None,
    check: _EncryptCheckOpt = False,
    backend: _EncryptBackendOpt = None,
    schema: _EncryptSchemaOpt = None,
    service_dir: _EncryptServiceDirOpt = None,
    age_recipients: _EncryptAgeOpt = None,
    kms_arn: _EncryptKmsOpt = None,
    gcp_kms: _EncryptGcpKmsOpt = None,
    azure_kv: _EncryptAzureKvOpt = None,
    sops_config_file: _EncryptSopsConfigOpt = None,
    age_key_file: _EncryptAgeKeyOpt = None,
    verify_vault: _DeprecatedVerifyVaultOpt = False,
    vault_provider: _DeprecatedVaultProviderOpt = None,
    vault_url: _DeprecatedVaultUrlOpt = None,
    vault_region: _DeprecatedVaultRegionOpt = None,
    vault_secret: _DeprecatedVaultSecretOpt = None,
) -> None:
    """Check encryption status or encrypt one or more .env files.

    Uses the configured backend (dotenvx by default) unless --backend selects
    SOPS. --check reports every file without modifying it and exits nonzero
    when the detector recommends blocking a commit.
    """
    _execute_encrypt_command(
        _EncryptCommandRequest(
            env_files=env_files,
            check=check,
            backend=backend,
            schema=schema,
            service_dir=service_dir,
            age_recipients=age_recipients,
            kms_arn=kms_arn,
            gcp_kms=gcp_kms,
            azure_kv=azure_kv,
            sops_config_file=sops_config_file,
            age_key_file=age_key_file,
            verify_vault=verify_vault,
            vault_provider=vault_provider,
            vault_url=vault_url,
            vault_region=vault_region,
            vault_secret=vault_secret,
        )
    )


def _private_key_var_name_for(env_file: Path) -> str:
    """Derive dotenvx's private-key variable name from the env file name.

    ``.env`` -> ``DOTENV_PRIVATE_KEY``; ``.env.<env>`` ->
    ``DOTENV_PRIVATE_KEY_<ENV>`` — exactly dotenvx's own derivation, shared
    with the encrypt seam (:func:`~envdrift.integrations.dotenvx_keys.dotenvx_key_names`):
    at most two parts after ``.env.`` count, so ``.env.prod.eu.west`` is
    ``DOTENV_PRIVATE_KEY_PROD_EU``. ``Path.stem`` strips only the LAST
    suffix, so the previous ``env_file.stem`` was always ``".env"`` for
    ``.env.<env>`` files and every raw vault value collapsed to the
    PRODUCTION default, false-failing a CORRECT bare key for any other
    environment (#473).
    """
    from envdrift.integrations.dotenvx_keys import dotenvx_key_names

    return dotenvx_key_names(env_file)[1]


def _verify_decryption_with_vault(
    env_file: Path,
    provider: str,
    vault_url: str | None,
    region: str | None,
    project_id: str | None,
    secret_name: str,
    ci: bool = False,
    auto_install: bool = False,
    config_path: Path | None = None,
) -> bool:
    """
    Verify that a vault-stored private key can decrypt the given .env file.

    Performs a non-destructive check by fetching the secret named `secret_name` from the specified vault provider, injecting the retrieved key into an isolated environment, and attempting to decrypt a temporary copy of `env_file` using the dotenvx integration. Prints user-facing status and remediation guidance; does not modify the original file.

    Parameters:
        env_file (Path): Path to the .env file to test decryption for.
        provider (str): Vault provider identifier (e.g., "azure", "aws", "hashicorp", "gcp").
        vault_url (str | None): Vault endpoint URL when required by the provider (e.g., Azure or HashiCorp); may be None for providers that do not require it.
        region (str | None): Region identifier for providers that require it (e.g., AWS); may be None.
        project_id (str | None): GCP project ID for Secret Manager.
        secret_name (str): Name of the secret in the vault that contains the private key (or an environment-style value like "DOTENV_PRIVATE_KEY_ENV=key").
        config_path (Path | None): Resolved TOML config path to preserve in the repair hint when known.

    Returns:
        bool: `True` if the vault key decrypts every encrypted value of a temporary copy of
        `env_file`, `False` otherwise, including when the file holds no encrypted value: then no
        key was tested (#1023).
    """
    import os
    import shutil
    import tempfile

    from envdrift.vault import get_vault_client

    if not ci:
        console.print()
        console.print("[bold]Vault Key Verification[/bold]")
        # The secret name and the paths below are printed as they are.
        console.print(Text(f"Provider: {provider} | Secret: {secret_name}", style="dim"))

    vault_client = None
    try:
        # Create vault client
        vault_kwargs: dict = {}
        if provider == "azure":
            vault_kwargs["vault_url"] = vault_url
        elif provider == "aws":
            vault_kwargs["region"] = region or "us-east-1"
        elif provider == "hashicorp":
            vault_kwargs["url"] = vault_url
        elif provider == "gcp":
            vault_kwargs["project_id"] = project_id

        vault_client = get_vault_client(provider, **vault_kwargs)
        vault_client.ensure_authenticated()

        # Fetch private key from vault
        if not ci:
            console.print("[dim]Fetching private key from vault...[/dim]")
        private_key = vault_client.get_secret(secret_name)

        # SecretValue can be truthy even if value is empty; check both
        if not private_key or (hasattr(private_key, "value") and not private_key.value):
            print_error(f"Secret '{secret_name}' is empty in vault")
            return False

        # Extract the actual value from SecretValue object
        # The vault client returns a SecretValue with .value attribute
        if hasattr(private_key, "value"):
            private_key_str = private_key.value
        elif isinstance(private_key, str):
            private_key_str = private_key
        else:
            private_key_str = str(private_key)

        if not ci:
            console.print("[dim]Private key retrieved successfully[/dim]")

        # Try to decrypt using the vault key
        if not ci:
            console.print("[dim]Testing decryption with vault key...[/dim]")

        from envdrift.integrations.dotenvx import DotenvxError, DotenvxWrapper

        dotenvx = DotenvxWrapper(auto_install=auto_install)
        if not dotenvx.is_installed():
            print_error("dotenvx is not installed - cannot verify decryption")
            return False

        # The vault stores secrets in "DOTENV_PRIVATE_KEY_ENV=key" format.
        # Normalize exactly like the sync engine and `lock --verify-vault`
        # (#356/#413): strip whitespace, one layer of quotes, and the
        # DOTENV_PRIVATE_KEY_<SUFFIX>= prefix. The previous raw split("=", 1)
        # kept the quotes from the dotenvx-style
        # DOTENV_PRIVATE_KEY_PRODUCTION="<hex>" format, so dotenvx received an
        # invalid key and a CORRECT vault key was reported as "CANNOT decrypt"
        # with destructive git-restore advice (#473).
        from envdrift.sync.engine import normalize_vault_key_value

        actual_private_key, vault_suffix = normalize_vault_key_value(private_key_str)
        if vault_suffix is not None:
            # dotenvx resolves the variable from the UPPERCASED environment
            # name it derives from the file name; match that casing.
            key_var_name = f"DOTENV_PRIVATE_KEY_{vault_suffix.upper()}"
        elif actual_private_key.startswith("DOTENV_PRIVATE_KEY="):
            # dotenvx's suffix-less format for a plain `.env` file. Re-run the
            # remainder through the normalizer so a quoted value is dequoted.
            remainder = actual_private_key.split("=", 1)[1]
            actual_private_key, _ = normalize_vault_key_value(remainder)
            key_var_name = "DOTENV_PRIVATE_KEY"
        else:
            # Key is just the raw value: derive the variable name from the
            # env file name exactly like dotenvx does (#473).
            key_var_name = _private_key_var_name_for(env_file)

        # Build a clean environment so dotenvx cannot fall back to stray keys
        dotenvx_env = {
            k: v for k, v in os.environ.items() if not k.startswith("DOTENV_PRIVATE_KEY")
        }
        dotenvx_env.pop("DOTENV_KEY", None)
        dotenvx_env[key_var_name] = actual_private_key

        # Work inside an isolated temp directory with only the vault key
        with tempfile.TemporaryDirectory(prefix=".envdrift-verify-") as temp_dir:
            temp_dir_path = Path(temp_dir)
            tmp_path = temp_dir_path / env_file.name  # Preserve filename for key naming

            # Copy the env file into the isolated directory byte-for-byte; the
            # vault key is injected via the environment. A text-mode copy
            # (read_text/write_text) would decode with the platform-default
            # encoding (cp1252 on Windows) and translate newlines, so the temp
            # copy would not be byte-identical to the original (#454).
            shutil.copyfile(env_file, tmp_path)

            try:
                # Decrypts the ciphertexts and discards them: nothing is written or
                # evaluated, and the count says whether any key was tested at all.
                decrypted = dotenvx.check_decryption(
                    tmp_path,
                    env_keys_file=None,
                    env=dotenvx_env,
                    cwd=temp_dir_path,
                )
                if not decrypted:
                    # Nothing to decrypt tests no key: a plaintext file, or one that
                    # dotenvx decrypted and that keeps its public-key header, passed
                    # with any vault value at all (#1023).
                    print_error(
                        f"✗ {env_file} holds no encrypted value, so the vault key could "
                        "not be verified. Encrypt the file, or run --verify-vault on the "
                        "encrypted version of it."
                    )
                    return False
                print_success("✓ Vault key can decrypt this file - keys are in sync!")
                return True
            except DotenvxError as e:
                print_error("✗ Vault key CANNOT decrypt this file!")
                console.print(Text(f"Error: {e}", style="red"))
                console.print()
                console.print(
                    "[yellow]This means the file was encrypted with a DIFFERENT key.[/yellow]"
                )
                console.print("[yellow]The team's shared vault key won't work![/yellow]")
                console.print()
                console.print("[bold]To fix:[/bold]")
                # Each value is one word for the user's shell, so the commands run as
                # printed: an unquoted path with a space split in two (#1000). No command's
                # line is broken at the terminal's width, which cut it short when copied. git
                # reads the path literally: as a pathspec, a name with `*` restored other files.
                file_word = path_word(env_file)
                console.print(
                    Text(
                        f"  1. Restore the encrypted file: git --literal-pathspecs restore {file_word}"
                    ),
                    soft_wrap=True,
                )

                # Construct sync command with the same provider options
                sync_cmd = "envdrift sync --force"
                if config_path:
                    sync_cmd += f" -c {path_word(config_path)}"
                sync_cmd += f" -p {shell_word(provider)}"
                if vault_url:
                    sync_cmd += f" --vault-url {shell_word(vault_url)}"
                if region:
                    sync_cmd += f" --region {shell_word(region)}"
                if project_id:
                    sync_cmd += f" --project-id {shell_word(project_id)}"
                console.print(Text(f"  2. Restore vault key locally: {sync_cmd}"), soft_wrap=True)

                console.print(
                    Text(f"  3. Re-encrypt with the vault key: envdrift encrypt {file_word}"),
                    soft_wrap=True,
                )
                # A Windows shell still changes `%NAME%` or `$NAME` in a double-quoted word.
                note = expansion_note(file_word, sync_cmd)
                if note:
                    console.print(Text(f"  Note:{note}"))
                return False

    except SecretNotFoundError:
        # Name the AWS region that was searched (#487). Read it from the
        # constructed client (mirrors vault_pull) so the message reflects the
        # region the client actually used, instead of a hardcoded fallback
        # that could silently drift from the construction default above.
        region_note = ""
        if provider == "aws":
            client_region = getattr(vault_client, "region", None)
            if client_region:
                region_note = f" (region {client_region})"
        print_error(f"Secret '{secret_name}' not found in vault{region_note}")
        return False
    except VaultError as e:
        print_error(f"Vault error: {e}")
        return False
    except ImportError as e:
        print_error(f"Import error: {e}", soft_wrap=True)
        return False
    except Exception as e:
        import logging
        import traceback

        logging.debug("Unexpected vault verification error:\n%s", traceback.format_exc())
        print_error(f"Unexpected error during vault verification: {e}")
        return False


def _report_decrypt_result(result: EncryptionResult, env_file: Path, backend_name: str) -> None:
    """Print a decrypt outcome and exit nonzero on failure.

    Distinguishes a real decryption from an honest no-op (``changed=False`` — e.g.
    a file with no encrypted values) so the message is accurate instead of a
    misleading "Decrypted".
    """
    if not result.success:
        print_error(result.message)
        raise typer.Exit(code=1)
    if result.changed:
        print_success(f"Decrypted {env_file} using {backend_name}")
    else:
        print_warning(result.message)


def decrypt_cmd(
    env_file: Annotated[Path, typer.Argument(help="Path to encrypted .env file")] = Path(".env"),
    backend: Annotated[
        str | None,
        typer.Option(
            "--backend",
            "-b",
            help="Encryption backend: dotenvx, sops (auto-detects or uses config if not specified)",
        ),
    ] = None,
    sops_config_file: Annotated[
        Path | None,
        typer.Option("--sops-config", help="Path to .sops.yaml config for SOPS"),
    ] = None,
    age_key_file: Annotated[
        Path | None,
        typer.Option("--age-key-file", help="Path to age private key file for SOPS"),
    ] = None,
    verify_vault: Annotated[
        bool,
        typer.Option(
            "--verify-vault", help="Verify vault key can decrypt without modifying the file"
        ),
    ] = False,
    ci: Annotated[
        bool,
        typer.Option("--ci", help="CI mode: non-interactive; exits non-zero on errors"),
    ] = False,
    vault_provider: Annotated[
        str | None,
        typer.Option("--provider", "-p", help="Vault provider: azure, aws, hashicorp, gcp"),
    ] = None,
    vault_url: Annotated[
        str | None,
        typer.Option("--vault-url", help="Vault URL (Azure/HashiCorp)"),
    ] = None,
    vault_region: Annotated[
        str | None,
        typer.Option("--region", help="AWS region"),
    ] = None,
    vault_project_id: Annotated[
        str | None,
        typer.Option("--project-id", help="GCP project ID (Secret Manager)"),
    ] = None,
    vault_secret: Annotated[
        str | None,
        typer.Option("--secret", help="Vault secret name for the private key"),
    ] = None,
) -> None:
    """
    Decrypt an encrypted .env file.

    Supports multiple encryption backends:
    - dotenvx: Uses dotenvx CLI for decryption
    - sops: Uses Mozilla SOPS for decryption

    If --backend is not specified, the backend will be auto-detected based on
    the file content. When auto-detection fails, envdrift falls back to the
    configured backend or dotenvx.

    Examples:
        envdrift decrypt                     # Auto-detect backend
        envdrift decrypt --backend sops      # Force SOPS decryption
        envdrift decrypt --verify-vault ...  # Verify vault key (dotenvx only)

    Parameters:
        env_file (Path): Path to the encrypted .env file to operate on.
        backend (str | None): Encryption backend to use (dotenvx or sops).
        sops_config_file (Path | None): Path to .sops.yaml when using SOPS.
        age_key_file (Path | None): Path to age private key file for SOPS.
        verify_vault (bool): If true, perform a vault-based verification instead of local decryption.
        ci (bool): CI mode (non-interactive); affects exit behavior for errors.
        vault_provider (str | None): Vault provider identifier; supported values include "azure", "aws", "hashicorp", and "gcp". Required when --verify-vault is used.
        vault_url (str | None): Vault URL required for providers that need it (Azure and HashiCorp) when verifying with a vault key.
        vault_region (str | None): AWS region when using the AWS provider for vault verification.
        vault_project_id (str | None): GCP project ID when using the GCP provider for vault verification.
        vault_secret (str | None): Name of the vault secret that holds the private key; required when --verify-vault is used.
    """
    if not env_file.exists():
        print_error(f"ENV file not found: {env_file}")
        raise typer.Exit(code=1)
    if not env_file.is_file():
        print_error(f"Not a file: {env_file}")
        raise typer.Exit(code=1)

    _refuse_companion_target(env_file, "decrypt")

    envdrift_config, config_path = _load_encryption_config()
    encryption_config = getattr(envdrift_config, "encryption", None)

    from envdrift.integrations.hook_check import ensure_git_hook_setup

    hook_errors = ensure_git_hook_setup(config=envdrift_config, config_path=config_path)
    if hook_errors:
        for error in hook_errors:
            # An error can name what to install (pip install pyyaml): never broken (#1101).
            print_error(error, soft_wrap=True)
        raise typer.Exit(code=1)

    # Auto-detect backend if not specified
    if backend is None:
        detector = EncryptionDetector()
        detected = detector.detect_backend_for_file(env_file)
        if detected:
            backend = detected
            console.print(f"[dim]Auto-detected encryption backend: {backend}[/dim]")
        else:
            backend = encryption_config.backend if encryption_config else "dotenvx"

    # Validate backend
    try:
        backend_enum = EncryptionProvider(backend.lower())
    except ValueError:
        print_error(f"Unknown encryption backend: {backend}")
        print_error("Supported backends: dotenvx, sops")
        raise typer.Exit(code=1) from None

    if encryption_config and backend_enum == EncryptionProvider.SOPS:
        if sops_config_file is None:
            sops_config_file = _resolve_config_path(
                config_path,
                encryption_config.sops_config_file,
            )
        if age_key_file is None:
            age_key_file = _resolve_config_path(
                config_path,
                encryption_config.sops_age_key_file,
            )

    if verify_vault:
        # Vault verification currently only works with dotenvx
        if backend_enum != EncryptionProvider.DOTENVX:
            print_error("Vault verification is only supported with dotenvx backend")
            raise typer.Exit(code=1)

        if not vault_provider:
            print_error("--verify-vault requires --provider")
            raise typer.Exit(code=1)
        if not vault_secret:
            print_error("--verify-vault requires --secret (vault secret name)")
            raise typer.Exit(code=1)

        from envdrift.cli_commands.vault_helpers import (
            VaultConnectionOptions,
            resolve_vault_settings,
        )

        vault_settings = resolve_vault_settings(
            VaultConnectionOptions(
                config=config_path,
                provider=vault_provider,
                vault_url=vault_url,
                region=vault_region,
                project_id=vault_project_id,
            ),
            envdrift_config,
        )

        vault_check_passed = _verify_decryption_with_vault(
            env_file=env_file,
            provider=vault_settings.provider,
            vault_url=vault_settings.vault_url,
            region=vault_settings.region,
            project_id=vault_settings.project_id,
            secret_name=vault_secret,
            ci=ci,
            auto_install=encryption_config.dotenvx_auto_install if encryption_config else False,
            config_path=config_path,
        )
        if not vault_check_passed:
            raise typer.Exit(code=1)

        console.print("[dim]Vault verification completed. Original file was not decrypted.[/dim]")
        console.print("[dim]Run without --verify-vault to decrypt the file locally.[/dim]")
        return

    # Decrypt using the selected backend
    try:
        backend_config: dict[str, object] = {}
        if encryption_config and backend_enum == EncryptionProvider.DOTENVX:
            backend_config["auto_install"] = encryption_config.dotenvx_auto_install
        if backend_enum == EncryptionProvider.SOPS:
            if encryption_config:
                backend_config["auto_install"] = encryption_config.sops_auto_install
            if sops_config_file:
                backend_config["config_file"] = sops_config_file
            if age_key_file:
                backend_config["age_key_file"] = age_key_file

        encryption_backend = get_encryption_backend(backend_enum, **backend_config)

        if not encryption_backend.is_installed():
            _report_not_installed(encryption_backend)
            raise typer.Exit(code=1)

        result = encryption_backend.decrypt(env_file)
        _report_decrypt_result(result, env_file, encryption_backend.name)

    except EncryptionNotFoundError as e:
        print_error(str(e))
        raise typer.Exit(code=1) from None
    except EncryptionBackendError as e:
        print_error(f"Decryption failed: {e}")
        raise typer.Exit(code=1) from None

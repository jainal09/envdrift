"""Integration tests for dotenvx and SOPS encryption flows."""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHONPATH = str(REPO_ROOT / "src")

AGE_PUBLIC_KEY = "age1c89jtrvyl72y0muvdp5lm3jpemvc2gr303up4g37tuq4uftcku3q4svqau"
AGE_PRIVATE_KEY = "AGE-SECRET-KEY-1HGE3ZE9NPEN5R76LVKKJ2Z3G9TYZJLW84P2CHAF6UGL43R7TWPUSZ89MK6"


def _run_envdrift(args: list[str], *, cwd: Path, env: dict[str, str], check: bool = True):
    cmd = [sys.executable, "-m", "envdrift.cli", *args]
    result = subprocess.run(  # nosec B603
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            "envdrift failed\n"
            f"cmd: {' '.join(cmd)}\n"
            f"cwd: {cwd}\n"
            f"stdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
    return result


@pytest.fixture(scope="session")
def integration_env(tmp_path_factory):
    base_dir = tmp_path_factory.mktemp("envdrift-integration")
    venv_dir = base_dir / ".venv"
    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    bin_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["VIRTUAL_ENV"] = str(venv_dir)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["PYTHONPATH"] = f"{PYTHONPATH}{os.pathsep}{env.get('PYTHONPATH', '')}"

    return {"base_dir": base_dir, "env": env}


@pytest.mark.integration
def test_dotenvx_encrypt_decrypt_roundtrip(integration_env):
    work_dir = integration_env["base_dir"] / "dotenvx"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    env_file = work_dir / ".env.dotenvx"
    env_file.write_text(
        textwrap.dedent(
            """\
            API_URL=https://example.com
            API_KEY=supersecret
            DEBUG=true
            PORT=3000
            """
        )
    )

    config = textwrap.dedent(
        """\
        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    result = _run_envdrift(
        ["encrypt", env_file.name, "--check"],
        cwd=work_dir,
        env=env,
        check=False,
    )
    assert result.returncode == 1

    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    encrypted = env_file.read_text()
    assert "encrypted:" in encrypted
    assert "DOTENV_PUBLIC_KEY" in encrypted

    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)
    decrypted = env_file.read_text()
    assert "API_KEY=supersecret" in decrypted
    assert "encrypted:" not in decrypted


@pytest.mark.integration
def test_sops_encrypt_decrypt_roundtrip(integration_env):
    work_dir = integration_env["base_dir"] / "sops"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    env_file = work_dir / ".env.sops"
    env_file.write_text(
        textwrap.dedent(
            """\
            DB_USER=admin
            DB_PASSWORD=hunter2
            """
        )
    )

    (work_dir / "age.key").write_text(
        textwrap.dedent(
            f"""\
            # created: 2026-01-01T23:59:46-05:00
            # public key: {AGE_PUBLIC_KEY}
            {AGE_PRIVATE_KEY}
            """
        )
    )

    (work_dir / ".sops.yaml").write_text(
        textwrap.dedent(
            f"""\
            creation_rules:
              - path_regex: \\.env\\.sops$
                age: {AGE_PUBLIC_KEY}
            """
        )
    )

    config = textwrap.dedent(
        f"""\
        [encryption]
        backend = "sops"

        [encryption.sops]
        auto_install = true
        config_file = ".sops.yaml"
        age_key_file = "age.key"
        age_recipients = "{AGE_PUBLIC_KEY}"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    _run_envdrift(["encrypt", env_file.name, "--backend", "sops"], cwd=work_dir, env=env)
    encrypted = env_file.read_text()
    assert "ENC[" in encrypted

    check_result = _run_envdrift(
        ["encrypt", env_file.name, "--backend", "sops", "--check"],
        cwd=work_dir,
        env=env,
        check=False,
    )
    assert check_result.returncode == 0

    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)
    decrypted = env_file.read_text()
    assert "DB_PASSWORD=hunter2" in decrypted
    assert "ENC[" not in decrypted


@pytest.mark.integration
def test_sops_check_calls_a_file_encrypted_for_key_groups_fully_encrypted(integration_env):
    """``encrypt --check`` leaves out the metadata of SOPS's Shamir key groups.

    With ``key_groups`` in ``.sops.yaml``, sops records each group's recipient one level
    deeper, as ``sops_key_groups__list_N__map_age__...``. Those lines were counted as
    plaintext variables, so ``--check`` said "partially encrypted" (Plaintext: 4).
    """
    work_dir = integration_env["base_dir"] / "sops-key-groups"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    # The session fixture copied os.environ before the autouse fixture strips CI's
    # FORCE_COLOR, which colors the counts this test reads (as _deterministic_child_env says).
    env.pop("FORCE_COLOR", None)
    env["NO_COLOR"] = "1"
    second_recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
    (work_dir / ".sops.yaml").write_text(
        textwrap.dedent(
            f"""\
            creation_rules:
              - path_regex: \\.env\\.production$
                shamir_threshold: 2
                key_groups:
                  - age: [{AGE_PUBLIC_KEY}]
                  - age: [{second_recipient}]
            """
        )
    )
    (work_dir / "envdrift.toml").write_text(
        textwrap.dedent(
            """\
            [encryption]
            backend = "sops"

            [encryption.sops]
            auto_install = true
            config_file = ".sops.yaml"
            """
        )
    )
    env_file = work_dir / ".env.production"
    env_file.write_text("DB_USER=admin\nDB_PASSWORD=hunter2\n")

    _run_envdrift(["encrypt", env_file.name, "--backend", "sops"], cwd=work_dir, env=env)
    assert "sops_key_groups__list_1__map_age__list_0__map_recipient=" in env_file.read_text()

    check = _run_envdrift(
        ["encrypt", env_file.name, "--backend", "sops", "--check"], cwd=work_dir, env=env
    )

    output = " ".join(check.stdout.split())
    assert "File is fully encrypted" in output, output
    assert "Plaintext: 0" in output, output


def _write_sops_age_setup(work_dir: Path, *, path_regex: str) -> None:
    """Write age.key and .sops.yaml for a SOPS+age workspace."""
    (work_dir / "age.key").write_text(
        textwrap.dedent(
            f"""\
            # created: 2026-01-01T23:59:46-05:00
            # public key: {AGE_PUBLIC_KEY}
            {AGE_PRIVATE_KEY}
            """
        )
    )
    (work_dir / ".sops.yaml").write_text(
        textwrap.dedent(
            f"""\
            creation_rules:
              - path_regex: {path_regex}
                age: {AGE_PUBLIC_KEY}
            """
        )
    )


def _scrub_cloud_credentials(env: dict[str, str]) -> None:
    """Remove cloud credential/identity hints so provider auth fails fast.

    Without this, DefaultAzureCredential (and similar chains) may probe managed
    identity / workload identity endpoints and make these tests environment-sensitive
    in CI runners that have such identities configured.
    """
    for var in (
        # Azure DefaultAzureCredential chain
        "AZURE_CLIENT_ID",
        "AZURE_TENANT_ID",
        "AZURE_CLIENT_SECRET",
        "AZURE_CLIENT_CERTIFICATE_PATH",
        "AZURE_FEDERATED_TOKEN_FILE",
        "IDENTITY_ENDPOINT",
        "MSI_ENDPOINT",
        "IMDS_ENDPOINT",
        "AZURE_POD_IDENTITY_AUTHORITY_HOST",
        # HashiCorp Vault
        "VAULT_TOKEN",
        "VAULT_ADDR",
    ):
        env.pop(var, None)


@pytest.mark.integration
def test_sops_lock_and_pull_roundtrip(integration_env):
    """The playground flow: `lock` encrypts and `pull --skip-sync` decrypts SOPS files.

    `lock`/`pull` are the Vault Sync family, so they require a `[vault.sync]` section
    even for SOPS. `lock --force` never contacts the vault, and `pull --skip-sync`
    skips the (dotenvx-only) key-sync step, so this runs with a dummy vault URL and
    no cloud credentials.
    """
    work_dir = integration_env["base_dir"] / "sops-lock-pull"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    # Simulate CI: no cloud credentials available to the vault client.
    _scrub_cloud_credentials(env)

    env_file = work_dir / ".env.production"
    env_file.write_text(
        textwrap.dedent(
            """\
            API_KEY=topsecret
            DEBUG=true
            """
        )
    )

    _write_sops_age_setup(work_dir, path_regex=r"\.env\.production$")

    config = textwrap.dedent(
        f"""\
        [encryption]
        backend = "sops"

        [encryption.sops]
        auto_install = true
        config_file = ".sops.yaml"
        age_key_file = "age.key"
        age_recipients = "{AGE_PUBLIC_KEY}"

        [vault]
        provider = "azure"

        [vault.azure]
        vault_url = "https://dummy.vault.azure.net/"

        [vault.sync]
        default_vault_name = "dummy"

        [[vault.sync.mappings]]
        secret_name = "unused-for-sops"
        folder_path = "."
        environment = "production"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # lock encrypts the SOPS file in place (no vault contact).
    _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)
    locked = env_file.read_text()
    assert "ENC[" in locked
    assert "API_KEY=topsecret" not in locked

    # pull --skip-sync decrypts via the SOPS backend (no secrets API call).
    _run_envdrift(["pull", "--skip-sync"], cwd=work_dir, env=env)
    pulled = env_file.read_text()
    assert "API_KEY=topsecret" in pulled
    assert "ENC[" not in pulled


@pytest.mark.integration
def test_dotenvx_lock_pull_custom_env_files_use_canonical_keys(integration_env):
    """Custom vault.sync env_file names keep key names based on environment."""
    work_dir = integration_env["base_dir"] / "dotenvx-custom-lock-pull"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    _scrub_cloud_credentials(env)

    postgres_dir = work_dir / "postgresql"
    postgres_dir.mkdir()
    postgres_env = postgres_dir / "postgresql.env"
    postgres_env.write_text("POSTGRES_PASSWORD=topsecret\n")

    dotnet_dir = work_dir / "dotnet-service-template"
    dotnet_dir.mkdir()
    dotnet_env = dotnet_dir / "dotnet-service-template.env.sqa"
    dotnet_env.write_text("API_KEY=service-secret\n")

    config = textwrap.dedent(
        """\
        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true

        [vault]
        provider = "azure"

        [vault.azure]
        vault_url = "https://dummy.vault.azure.net/"

        [vault.sync]
        default_vault_name = "dummy"

        [[vault.sync.mappings]]
        secret_name = "postgres-key"
        folder_path = "postgresql"
        environment = "production"
        env_file = "postgresql.env"

        [[vault.sync.mappings]]
        secret_name = "dotnet-key"
        folder_path = "dotnet-service-template"
        environment = "sqa"
        env_file = "dotnet-service-template.env.sqa"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)

    postgres_locked = postgres_env.read_text()
    assert "encrypted:" in postgres_locked
    assert "POSTGRES_PASSWORD=topsecret" not in postgres_locked
    assert "DOTENV_PUBLIC_KEY_PRODUCTION" in postgres_locked
    assert "postgresql.env" not in postgres_locked

    postgres_keys = (postgres_dir / ".env.keys").read_text()
    postgres_private_keys = [
        line for line in postgres_keys.splitlines() if line.startswith("DOTENV_PRIVATE_KEY_")
    ]
    assert len(postgres_private_keys) == 1
    assert postgres_private_keys[0].startswith("DOTENV_PRIVATE_KEY_PRODUCTION=")

    dotnet_locked = dotnet_env.read_text()
    assert "encrypted:" in dotnet_locked
    assert "API_KEY=service-secret" not in dotnet_locked
    assert "DOTENV_PUBLIC_KEY_SQA" in dotnet_locked
    assert "dotnet-service-template.env.sqa" not in dotnet_locked

    dotnet_keys = (dotnet_dir / ".env.keys").read_text()
    dotnet_private_keys = [
        line for line in dotnet_keys.splitlines() if line.startswith("DOTENV_PRIVATE_KEY_")
    ]
    assert len(dotnet_private_keys) == 1
    assert dotnet_private_keys[0].startswith("DOTENV_PRIVATE_KEY_SQA=")

    _run_envdrift(["pull", "--skip-sync"], cwd=work_dir, env=env)

    assert "POSTGRES_PASSWORD=topsecret" in postgres_env.read_text()
    assert "encrypted:" not in postgres_env.read_text()
    assert "API_KEY=service-secret" in dotnet_env.read_text()
    assert "encrypted:" not in dotnet_env.read_text()


@pytest.mark.integration
def test_sops_lock_pull_require_vault_sync_config(integration_env):
    """`lock`/`pull` are the Vault Sync family and fail fast without `[vault.sync]`.

    This guards the documented behavior that the SOPS path for these commands needs
    a `[vault.sync]` section (whereas plain `encrypt`/`decrypt` do not).
    """
    work_dir = integration_env["base_dir"] / "sops-no-sync"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=topsecret\n")
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.production$")

    # No [vault] / [vault.sync] sections.
    (work_dir / "envdrift.toml").write_text(
        textwrap.dedent(
            f"""\
            [encryption]
            backend = "sops"

            [encryption.sops]
            auto_install = true
            config_file = ".sops.yaml"
            age_key_file = "age.key"
            age_recipients = "{AGE_PUBLIC_KEY}"
            """
        )
    )

    lock_result = _run_envdrift(["lock", "--force"], cwd=work_dir, env=env, check=False)
    assert lock_result.returncode != 0
    assert "No sync configuration found" in (lock_result.stdout + lock_result.stderr)

    pull_result = _run_envdrift(["pull", "--skip-sync"], cwd=work_dir, env=env, check=False)
    assert pull_result.returncode != 0
    assert "No sync configuration found" in (pull_result.stdout + pull_result.stderr)


@pytest.mark.integration
def test_sops_plain_pull_runs_dotenvx_key_sync_step(integration_env):
    """Plain `pull` (no --skip-sync) runs the dotenvx-only key-sync step and fails
    for a SOPS project, even with a valid `[vault.sync]` section.

    This guards the documented behavior that SOPS users must use `pull --skip-sync`
    (or plain `encrypt`/`decrypt`). A HashiCorp provider with no `VAULT_TOKEN` makes
    the key-sync step fail fast and deterministically, with no network probing.
    """
    work_dir = integration_env["base_dir"] / "sops-plain-pull"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    _scrub_cloud_credentials(env)

    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=topsecret\n")
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.production$")

    config = textwrap.dedent(
        f"""\
        [encryption]
        backend = "sops"

        [encryption.sops]
        auto_install = true
        config_file = ".sops.yaml"
        age_key_file = "age.key"
        age_recipients = "{AGE_PUBLIC_KEY}"

        [vault]
        provider = "hashicorp"

        [vault.hashicorp]
        url = "http://127.0.0.1:1"

        [vault.sync]
        default_vault_name = "dummy"

        [[vault.sync.mappings]]
        secret_name = "unused-for-sops"
        folder_path = "."
        environment = "production"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    result = _run_envdrift(["pull"], cwd=work_dir, env=env, check=False)
    assert result.returncode != 0
    combined = result.stdout + result.stderr
    # It reaches the dotenvx key-sync step (which SOPS does not use) and fails there.
    assert "Syncing keys from vault" in combined
    assert "Sync failed" in combined
    # The file was never touched (still plaintext, never decrypted).
    assert env_file.read_text() == "API_KEY=topsecret\n"


@pytest.mark.integration
def test_dotenvx_smart_encryption_skips_unchanged(integration_env):
    """Smart encryption should restore from git when content is unchanged.

    This tests the fix for dotenvx's non-deterministic encryption (ECIES)
    which produces different ciphertext each time, causing unnecessary git noise.
    """
    work_dir = integration_env["base_dir"] / "dotenvx-smart"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    # Initialize git repo
    subprocess.run(["git", "init"], cwd=work_dir, capture_output=True, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@test.com"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )

    # Create env file
    env_file = work_dir / ".env.production"
    env_file.write_text(
        textwrap.dedent(
            """\
            API_URL=https://example.com
            SECRET_KEY=mysupersecretkey123
            DEBUG=false
            """
        )
    )

    # Create config with smart_encryption enabled
    config = textwrap.dedent(
        """\
        [encryption]
        backend = "dotenvx"
        smart_encryption = true

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Encrypt the file
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    encrypted_content_v1 = env_file.read_text()
    assert "encrypted:" in encrypted_content_v1

    # Commit the encrypted file to git
    subprocess.run(
        ["git", "add", ".env.production", "envdrift.toml"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )

    # Decrypt the file (simulating `envdrift pull`)
    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)
    decrypted_content = env_file.read_text()
    assert "SECRET_KEY=mysupersecretkey123" in decrypted_content
    assert "encrypted:" not in decrypted_content

    # Now re-encrypt WITHOUT changing the content
    # The smart encryption should detect the content is unchanged
    # and restore the original encrypted file from git
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    encrypted_content_v2 = env_file.read_text()

    # The encrypted content should be IDENTICAL to v1 (restored from git)
    # If smart encryption works, the file should not have changed
    assert encrypted_content_v2 == encrypted_content_v1, (
        "Smart encryption should restore original encrypted file when content unchanged. "
        "Got different ciphertext, meaning file was re-encrypted instead of restored."
    )

    # Verify git shows no changes
    result = subprocess.run(
        ["git", "status", "--porcelain", ".env.production"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == "", (
        f"File should have no git changes after smart encryption, but got: {result.stdout}"
    )


@pytest.mark.integration
def test_sops_smart_encryption_skips_unchanged(integration_env):
    """Smart encryption should work for sops as well.

    SOPS also produces non-deterministic output (different IV/mac) each time.
    """
    work_dir = integration_env["base_dir"] / "sops-smart"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    # Initialize git repo
    subprocess.run(["git", "init"], cwd=work_dir, capture_output=True, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@test.com"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )

    # Setup sops keys
    (work_dir / "age.key").write_text(
        textwrap.dedent(
            f"""\
            # created: 2026-01-01T23:59:46-05:00
            # public key: {AGE_PUBLIC_KEY}
            {AGE_PRIVATE_KEY}
            """
        )
    )

    (work_dir / ".sops.yaml").write_text(
        textwrap.dedent(
            f"""\
            creation_rules:
              - path_regex: \\.env\\.sops$
                age: {AGE_PUBLIC_KEY}
            """
        )
    )

    # Create env file
    env_file = work_dir / ".env.sops"
    env_file.write_text("TEST_VAR=original_value")

    # Create config with smart_encryption enabled
    config = textwrap.dedent(
        f"""\
        [encryption]
        backend = "sops"
        smart_encryption = true

        [encryption.sops]
        auto_install = true
        config_file = ".sops.yaml"
        age_key_file = "age.key"
        age_recipients = "{AGE_PUBLIC_KEY}"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Encrypt
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    encrypted_content_v1 = env_file.read_text()
    assert "ENC[" in encrypted_content_v1

    # Commit
    subprocess.run(
        ["git", "add", ".env.sops", "envdrift.toml", ".sops.yaml", "age.key"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )

    # Decrypt
    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)
    decrypted_content = env_file.read_text()
    assert "TEST_VAR=original_value" in decrypted_content
    assert "ENC[" not in decrypted_content

    # Re-encrypt
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    encrypted_content_v2 = env_file.read_text()

    # Should be identical (restored from git)
    assert encrypted_content_v2 == encrypted_content_v1, (
        "Smart encryption should restore sops file when content unchanged."
    )

    # Verify git status clean
    result = subprocess.run(
        ["git", "status", "--porcelain", ".env.sops"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == ""


@pytest.mark.integration
def test_partial_push_updates_gitignore(integration_env):
    work_dir = integration_env["base_dir"] / "partial-gitignore"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    subprocess.run(["git", "init"], cwd=work_dir, capture_output=True, check=True)

    (work_dir / ".env.production.clear").write_text("APP_VERSION=1.2.3\n")
    (work_dir / ".env.production.secret").write_text("SECRET=encrypted:dummy\n")

    config = textwrap.dedent(
        """\
        [partial_encryption]
        enabled = true

        [[partial_encryption.environments]]
        name = "production"
        clear_file = ".env.production.clear"
        secret_file = ".env.production.secret"
        combined_file = ".env.production"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    _run_envdrift(["push", "--env", "production"], cwd=work_dir, env=env)

    gitignore_path = work_dir / ".gitignore"
    assert gitignore_path.exists()
    entries = gitignore_path.read_text().splitlines()
    assert ".env.production" in entries


@pytest.mark.integration
def test_partial_push_respects_existing_gitignore(integration_env):
    work_dir = integration_env["base_dir"] / "partial-gitignore-existing"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    subprocess.run(["git", "init"], cwd=work_dir, capture_output=True, check=True)

    (work_dir / ".env.production.clear").write_text("APP_VERSION=1.2.3\n")
    (work_dir / ".env.production.secret").write_text("SECRET=encrypted:dummy\n")
    gitignore_path = work_dir / ".gitignore"
    gitignore_path.write_text(".env.*\n")

    config = textwrap.dedent(
        """\
        [partial_encryption]
        enabled = true

        [[partial_encryption.environments]]
        name = "production"
        clear_file = ".env.production.clear"
        secret_file = ".env.production.secret"
        combined_file = ".env.production"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    _run_envdrift(["push", "--env", "production"], cwd=work_dir, env=env)

    assert gitignore_path.read_text() == ".env.*\n"


@pytest.mark.integration
def test_pull_skips_partial_combined_files(integration_env):
    pytest.importorskip("boto3")

    work_dir = integration_env["base_dir"] / "pull-partial-skip"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    service_dir = work_dir / "service"
    service_dir.mkdir()
    (service_dir / ".env.production").write_text("APP_VERSION=1\n")

    config = textwrap.dedent(
        """\
        [vault]
        provider = "aws"

        [vault.sync]
        [[vault.sync.mappings]]
        secret_name = "dummy-secret"
        folder_path = "service"

        [partial_encryption]
        enabled = true

        [[partial_encryption.environments]]
        name = "production"
        clear_file = "service/.env.production.clear"
        secret_file = "service/.env.production.secret"
        combined_file = "service/.env.production"

        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    result = _run_envdrift(
        ["pull", "--config", "envdrift.toml", "--skip-sync"],
        cwd=work_dir,
        env=env,
    )

    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    assert "skipped (partial encryption combined file)" in output


@pytest.mark.integration
def test_full_lock_pull_merge_cycle(integration_env):
    """Integration test for the complete lock -> pull --merge -> lock cycle.

    This tests:
    1. lock --all encrypts .secret files
    2. pull --merge --skip-sync decrypts and creates combined files
    3. lock --all re-encrypts and deletes combined files

    Note: Uses --skip-sync to avoid needing actual vault connectivity.
    The encryption/decryption happens locally using .env.keys files.
    """
    pytest.importorskip("azure.identity", reason="Azure SDK not installed")
    pytest.importorskip("azure.keyvault.secrets", reason="Azure Key Vault SDK not installed")
    work_dir = integration_env["base_dir"] / "lock-pull-merge-cycle"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    # Create partial encryption structure
    service_dir = work_dir / "service"
    service_dir.mkdir()

    # Create .clear file (non-sensitive vars)
    clear_file = service_dir / ".env.prod.clear"
    clear_file.write_text(
        textwrap.dedent(
            """\
            APP_NAME=myapp
            DEBUG=false
            LOG_LEVEL=info
            """
        )
    )

    # Create .secret file (sensitive vars - plaintext initially)
    secret_file = service_dir / ".env.prod.secret"
    secret_file.write_text(
        textwrap.dedent(
            """\
            API_KEY=super_secret_key
            DATABASE_URL=postgres://user:pass@localhost/db
            JWT_SECRET=my_jwt_secret
            """
        )
    )

    # Create config with vault section (required by lock command, but we use --skip-sync)
    config = textwrap.dedent(
        f"""\
        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true

        [vault]
        provider = "azure"

        [vault.azure]
        vault_url = "https://fake-vault.vault.azure.net/"

        [vault.sync]
        [[vault.sync.mappings]]
        secret_name = "test-key"
        folder_path = "{service_dir.as_posix()}"
        environment = "prod"

        [partial_encryption]
        enabled = true

        [[partial_encryption.environments]]
        name = "prod"
        clear_file = "{clear_file.as_posix()}"
        secret_file = "{secret_file.as_posix()}"
        combined_file = "{(service_dir / ".env.prod").as_posix()}"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Create empty .env.keys (dotenvx will populate on first encrypt)
    keys_file = service_dir / ".env.keys"
    keys_file.write_text("")

    # === Step 1: lock --all - encrypt the .secret file ===
    # Note: No --skip-verify needed, lock encrypts locally without vault check by default
    result = _run_envdrift(
        ["lock", "--all", "--force", "--config", "envdrift.toml"],
        cwd=work_dir,
        env=env,
    )
    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    assert "encrypted" in output.lower(), f"Expected 'encrypted' in output: {output}"

    # Verify .secret file is encrypted
    secret_content = secret_file.read_text()
    assert "=encrypted:" in secret_content, "Secret file should contain encrypted values"

    # Verify combined file does not exist yet
    combined_file = service_dir / ".env.prod"
    assert not combined_file.exists(), "Combined file should not exist after lock"

    # === Step 2: pull --merge --skip-sync - decrypt and create combined file ===
    result = _run_envdrift(
        ["pull", "--merge", "--skip-sync", "--force", "--config", "envdrift.toml"],
        cwd=work_dir,
        env=env,
    )
    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    assert "merged" in output.lower(), f"Expected 'merged' in output: {output}"

    # Verify combined file exists and has decrypted content
    assert combined_file.exists(), "Combined file should exist after pull --merge"
    combined_content = combined_file.read_text()

    # Check that combined file has content from both .clear and .secret
    assert "APP_NAME=myapp" in combined_content, "Combined should have clear vars"
    assert "DEBUG=false" in combined_content, "Combined should have clear vars"
    assert "API_KEY=" in combined_content, "Combined should have secret vars"
    assert "DATABASE_URL=" in combined_content, "Combined should have secret vars"
    # Verify it's decrypted (no encrypted: prefix)
    assert "=encrypted:" not in combined_content, "Combined file should be decrypted"

    # === Step 3: lock --all again - re-encrypt and delete combined file ===
    result = _run_envdrift(
        ["lock", "--all", "--force", "--config", "envdrift.toml"],
        cwd=work_dir,
        env=env,
    )
    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    assert "deleted" in output.lower(), f"Expected 'deleted' in output: {output}"

    # Verify combined file is deleted
    assert not combined_file.exists(), "Combined file should be deleted after lock --all"

    # Verify .secret file is encrypted again
    secret_content = secret_file.read_text()
    assert "=encrypted:" in secret_content, "Secret file should be encrypted after lock"


# --- Vault-sync auto-detection of custom dotenv filenames (end-to-end) ---

# Each tuple: (folder, filename, environment-or-None, plaintext, canonical key suffix).
# Covers every auto-detected convention with NO `env_file` configured:
#   postgresql.env           -> <prefix>.env       (default -> production)
#   svc.env.docker           -> <prefix>.env.<env> (suffix)
#   app-local.env            -> <prefix>-<env>.env  (infix)
_CUSTOM_FILENAME_CASES = [
    ("secrets/postgresql", "postgresql.env", None, "DB_PASSWORD=pgsecret", "PRODUCTION"),
    ("secrets/svc", "svc.env.docker", "docker", "TOKEN=dockersecret", "DOCKER"),
    ("secrets/app", "app-local.env", "local", "APP_KEY=localsecret", "LOCAL"),
]


def _write_custom_filename_project(work_dir: Path) -> None:
    """Lay down plaintext custom-named env files plus an envdrift.toml with no env_file."""
    mappings = []
    for folder, filename, environment, plaintext, _suffix in _CUSTOM_FILENAME_CASES:
        (work_dir / folder).mkdir(parents=True, exist_ok=True)
        (work_dir / folder / filename).write_text(plaintext + "\n")
        env_line = f'\nenvironment = "{environment}"' if environment else ""
        mappings.append(
            textwrap.dedent(
                f"""\
                [[vault.sync.mappings]]
                secret_name = "{folder.replace("/", "-")}-key"
                folder_path = "{folder}"{env_line}
                """
            )
        )
    config = (
        textwrap.dedent(
            """\
            [encryption]
            backend = "dotenvx"

            [encryption.dotenvx]
            auto_install = true

            [vault]
            provider = "azure"

            [vault.azure]
            vault_url = "https://example.vault.azure.net/"

            [vault.sync]
            """
        )
        + "\n"
        + "\n".join(mappings)
    )
    (work_dir / "envdrift.toml").write_text(config)


@pytest.mark.integration
def test_lock_autodetects_custom_dotenv_filenames(integration_env):
    """`lock` auto-detects custom filenames and writes CANONICAL dotenvx keys.

    Regression guard for vault-sync: without `env_file`, services named
    `postgresql.env` / `svc.env.docker` / `app-local.env` must be detected,
    encrypted, and have their `.env.keys` carry `DOTENV_PRIVATE_KEY_<ENV>` derived
    from the mapping environment — not the non-canonical name dotenvx derives from
    the filename (e.g. `DOTENV_PRIVATE_KEY_POSTGRESQLPRODUCTION`).
    """
    work_dir = integration_env["base_dir"] / "vault-sync-custom"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    _write_custom_filename_project(work_dir)

    # check=True asserts a clean exit (no "No .env file found" skips, no errors).
    result = _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)
    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    assert "Encrypted: 3" in output, output

    for folder, filename, _env, _plain, suffix in _CUSTOM_FILENAME_CASES:
        encrypted = (work_dir / folder / filename).read_text()
        assert "encrypted:" in encrypted, f"{filename} should be encrypted"
        assert f"DOTENV_PUBLIC_KEY_{suffix}" in encrypted, f"{filename} public key not canonical"

        keys = (work_dir / folder / ".env.keys").read_text()
        private_keys = [
            line.split("=", 1)[0]
            for line in keys.splitlines()
            if line.startswith("DOTENV_PRIVATE_KEY_")
        ]
        # Exactly one private key, and it is the canonical DOTENV_PRIVATE_KEY_<ENV>.
        assert private_keys == [f"DOTENV_PRIVATE_KEY_{suffix}"], (
            f"{folder}/.env.keys has non-canonical key(s): {private_keys}"
        )


@pytest.mark.integration
def test_lock_custom_filename_decrypt_roundtrip(integration_env):
    """A custom-named file locked via auto-detection decrypts back to plaintext.

    Proves the normalized canonical key in `.env.keys` actually decrypts the file,
    despite dotenvx deriving its key name from the (custom) filename.
    """
    work_dir = integration_env["base_dir"] / "vault-sync-roundtrip"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    _write_custom_filename_project(work_dir)
    _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)

    for folder, filename, _env, plaintext, _suffix in _CUSTOM_FILENAME_CASES:
        target = f"{folder}/{filename}"
        assert "encrypted:" in (work_dir / target).read_text()

        _run_envdrift(["decrypt", target], cwd=work_dir, env=env)

        decrypted = (work_dir / target).read_text()
        assert plaintext in decrypted, f"{target} did not round-trip to {plaintext!r}"
        assert "encrypted:" not in decrypted


# --------------------------------------------------------------------------- #
# #475: CLI-level truthfulness (real envdrift subprocess + real sops/dotenvx)
# --------------------------------------------------------------------------- #


def _sops_encryption_section(age_recipients: str) -> str:
    """The [encryption]/[encryption.sops] TOML block shared by the sops helpers,
    so the two config writers cannot drift as the schema evolves."""
    return textwrap.dedent(
        f"""\
        [encryption]
        backend = "sops"

        [encryption.sops]
        auto_install = true
        config_file = ".sops.yaml"
        age_key_file = "age.key"
        age_recipients = "{age_recipients}"
        """
    )


def _write_sops_toml(work_dir: Path) -> None:
    (work_dir / "envdrift.toml").write_text(
        _sops_encryption_section(AGE_PUBLIC_KEY),
        encoding="utf-8",
    )


@pytest.mark.integration
def test_sops_encrypt_cli_truthful_on_plaintext_leak(integration_env):
    """Regression for #475: `envdrift encrypt` must not print "[OK] Encrypted"
    and exit 0 while a newly appended plaintext secret stays unencrypted in a
    SOPS-metadata-bearing file. The honest no-op re-run keeps exit 0 but says
    "already encrypted", not "Encrypted"."""
    work_dir = integration_env["base_dir"] / "sops-475-leak"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    env_file = work_dir / ".env.sops475"
    env_file.write_text("DB_PASSWORD=hunter2\n", encoding="utf-8")
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.sops475$")
    _write_sops_toml(work_dir)

    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    assert "ENC[" in env_file.read_text(encoding="utf-8")

    # Honest idempotent re-run: exit 0 but no "Encrypted" success banner.
    rerun = _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    rerun_out = " ".join((rerun.stdout + rerun.stderr).split())
    assert "already encrypted" in rerun_out.lower()

    # Append a new plaintext secret; the next encrypt must fail loudly.
    with env_file.open("a", encoding="utf-8") as fh:
        fh.write("NEW_SECRET=plaintextleak999\n")

    leak = _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env, check=False)
    leak_out = " ".join((leak.stdout + leak.stderr).split())

    assert leak.returncode != 0, (
        f"encrypt exited 0 while plaintext survived:\n{leak.stdout}\n{leak.stderr}"
    )
    assert "NEW_SECRET" in leak_out
    assert "plaintext" in leak_out.lower()
    # The secret is indeed still on disk in plaintext (the hazard being reported).
    assert "NEW_SECRET=plaintextleak999" in env_file.read_text(encoding="utf-8")


@pytest.mark.integration
def test_sops_encrypt_cli_refuses_double_encrypting_dotenvx_file(integration_env):
    """Regression for #475: with a dotenvx-encrypted file and `backend = "sops"`
    configured, `envdrift encrypt` must refuse instead of silently nesting SOPS
    over dotenvx (which bricks decrypt auto-detection)."""
    work_dir = integration_env["base_dir"] / "sops-475-nesting"
    work_dir.mkdir()
    env = integration_env["env"].copy()

    env_file = work_dir / ".env.nest475"
    env_file.write_text("API_KEY=supersecret\n", encoding="utf-8")
    (work_dir / "envdrift.toml").write_text(
        textwrap.dedent(
            """\
            [encryption]
            backend = "dotenvx"

            [encryption.dotenvx]
            auto_install = true
            """
        ),
        encoding="utf-8",
    )

    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    dotenvx_snapshot = env_file.read_text(encoding="utf-8")
    assert "encrypted:" in dotenvx_snapshot

    # Switch the configured backend to sops (with valid age material).
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.nest475$")
    _write_sops_toml(work_dir)

    nested = _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env, check=False)
    nested_out = " ".join((nested.stdout + nested.stderr).split())

    assert nested.returncode != 0, (
        f"encrypt exited 0 while double-encrypting:\n{nested.stdout}\n{nested.stderr}"
    )
    assert "dotenvx" in nested_out.lower()
    # The file was NOT sops-encrypted on top of dotenvx.
    content = env_file.read_text(encoding="utf-8")
    assert "ENC[AES256_GCM," not in content
    assert "DOTENV_PUBLIC_KEY" in content


@pytest.mark.integration
def test_sops_lock_fails_on_surviving_plaintext(integration_env):
    """Regression for #475: `envdrift lock` must not bless a SOPS file "ready to
    commit" while a newly appended plaintext value survives in it."""
    work_dir = integration_env["base_dir"] / "sops-475-lock"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    _scrub_cloud_credentials(env)

    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=topsecret\n", encoding="utf-8")
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.production$")

    (work_dir / "envdrift.toml").write_text(
        textwrap.dedent(
            f"""\
            [encryption]
            backend = "sops"

            [encryption.sops]
            auto_install = true
            config_file = ".sops.yaml"
            age_key_file = "age.key"
            age_recipients = "{AGE_PUBLIC_KEY}"

            [vault]
            provider = "azure"

            [vault.azure]
            vault_url = "https://dummy.vault.azure.net/"

            [vault.sync]
            default_vault_name = "dummy"

            [[vault.sync.mappings]]
            secret_name = "unused-for-sops"
            folder_path = "."
            environment = "production"
            """
        ),
        encoding="utf-8",
    )

    _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)
    assert "ENC[" in env_file.read_text(encoding="utf-8")

    # A teammate appends a plaintext secret after the lock.
    with env_file.open("a", encoding="utf-8") as fh:
        fh.write("NEW_SECRET=plaintextleak999\n")

    relock = _run_envdrift(["lock", "--force"], cwd=work_dir, env=env, check=False)
    relock_out = " ".join((relock.stdout + relock.stderr).split())

    assert relock.returncode != 0, (
        f"lock blessed a file with surviving plaintext:\n{relock.stdout}\n{relock.stderr}"
    )
    assert "plaintext" in relock_out.lower()
    assert "ready to commit" not in relock_out.lower()


def _write_sops_vault_sync_toml(work_dir: Path, *, age_recipients: str) -> None:
    """envdrift.toml with SOPS encryption plus the [vault.sync] section that
    `lock`/`pull` require (dummy vault, never contacted with --force/--skip-sync)."""
    (work_dir / "envdrift.toml").write_text(
        _sops_encryption_section(age_recipients)
        + textwrap.dedent(
            """\

            [vault]
            provider = "azure"

            [vault.azure]
            vault_url = "https://dummy.vault.azure.net/"

            [vault.sync]
            default_vault_name = "dummy"

            [[vault.sync.mappings]]
            secret_name = "unused-for-sops"
            folder_path = "."
            environment = "production"
            """
        ),
        encoding="utf-8",
    )


@pytest.mark.integration
def test_sops_pull_fails_loudly_on_surviving_plaintext(integration_env):
    """Regression for #475 (decrypt direction): `envdrift pull` over a mixed SOPS
    file (metadata + a plaintext value appended after encryption) must fail
    loudly via sops, not print "skipped (not encrypted)" and exit 0 while the
    file's values are still ciphertext."""
    work_dir = integration_env["base_dir"] / "sops-475-pull-mixed"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    _scrub_cloud_credentials(env)

    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=topsecret\n", encoding="utf-8")
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.production$")
    _write_sops_vault_sync_toml(work_dir, age_recipients=AGE_PUBLIC_KEY)

    _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)
    assert "ENC[" in env_file.read_text(encoding="utf-8")

    # A teammate appends a plaintext secret after the lock.
    with env_file.open("a", encoding="utf-8") as fh:
        fh.write("NEW_SECRET=plaintextleak999\n")
    mixed_snapshot = env_file.read_text(encoding="utf-8")

    pulled = _run_envdrift(["pull", "--skip-sync"], cwd=work_dir, env=env, check=False)
    pulled_out = " ".join((pulled.stdout + pulled.stderr).split())

    assert pulled.returncode != 0, (
        f"pull silently skipped a mixed SOPS file:\n{pulled.stdout}\n{pulled.stderr}"
    )
    # The old behavior printed the factually wrong "skipped (not encrypted)".
    assert "skipped (not encrypted)" not in pulled_out
    assert "error" in pulled_out.lower()
    # The mixed file is left as-is: still ciphertext + the plaintext leak,
    # never half-decrypted.
    assert env_file.read_text(encoding="utf-8") == mixed_snapshot


@pytest.mark.integration
def test_sops_lock_fails_on_missing_requested_recipient(integration_env):
    """Regression for #475 (lock direction): adding a recipient to
    ``age_recipients`` in envdrift.toml and re-running `envdrift lock` must fail
    loudly while the file's SOPS metadata does not include the new key —
    "ready to commit" would mean the new teammate silently never got access."""
    work_dir = integration_env["base_dir"] / "sops-475-lock-recipient"
    work_dir.mkdir()
    env = integration_env["env"].copy()
    _scrub_cloud_credentials(env)

    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=topsecret\n", encoding="utf-8")
    _write_sops_age_setup(work_dir, path_regex=r"\.env\.production$")
    _write_sops_vault_sync_toml(work_dir, age_recipients=AGE_PUBLIC_KEY)

    _run_envdrift(["lock", "--force"], cwd=work_dir, env=env)
    locked = env_file.read_text(encoding="utf-8")
    assert "ENC[" in locked

    # The team adds a new recipient in envdrift.toml (the documented flow); the
    # file's metadata still only records the original key. Valid-format age key,
    # never used to decrypt anything.
    new_recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
    _write_sops_vault_sync_toml(work_dir, age_recipients=f"{AGE_PUBLIC_KEY},{new_recipient}")

    relock = _run_envdrift(["lock", "--force"], cwd=work_dir, env=env, check=False)
    relock_out = " ".join((relock.stdout + relock.stderr).split())

    assert relock.returncode != 0, (
        f"lock blessed a file whose metadata is missing a requested recipient:\n"
        f"{relock.stdout}\n{relock.stderr}"
    )
    assert "recipient" in relock_out.lower()
    assert new_recipient in relock_out
    assert "ready to commit" not in relock_out.lower()
    # Metadata untouched: lock must not silently rewrite the encrypted file.
    assert env_file.read_text(encoding="utf-8") == locked

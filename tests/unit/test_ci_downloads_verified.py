"""CI checks each binary it downloads against the checksums its release publishes (#932).

envdrift's own installers verify every download for users (#490). CI ran unverified binaries:

- the Integration Tests job piped ``https://dotenvx.sh`` into ``sh``, and fetched sops with a
  bare ``curl``. It now installs both with envdrift's own installers, as it does trufflehog.
- the same job piped gitleaks, Trivy and Infisical from ``curl`` into ``tar``, and fetched
  Talisman with a bare ``curl`` (#931). It installs them with envdrift's own installers too.
- ``.github/scripts/install_test_binaries.py``, which the cross-platform workflow runs on Linux,
  macOS and Windows, checked nothing. It is standalone by design, so it checks each download
  itself, before anything reaches its bin directory.

The workflow tests parse the real workflow; the script is the real script, with its network
calls answered by the test.
"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _REPO_ROOT / ".github" / "scripts" / "install_test_binaries.py"
# What the test serves as each download.
_PAYLOAD = b"a sops binary"


def _steps(workflow: str) -> dict[str, str]:
    """The ``run`` script of each named step of ``workflow``."""
    data = yaml.safe_load((_REPO_ROOT / ".github" / "workflows" / workflow).read_text())
    return {
        step["name"]: step.get("run", "")
        for job in data["jobs"].values()
        for step in job.get("steps", [])
        if "name" in step
    }


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("install_test_binaries", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("step", "installer"),
    [("Install dotenvx", "DotenvxInstaller"), ("Install sops", "SopsInstaller")],
)
def test_the_integration_job_installs_dotenvx_and_sops_with_verifying_installers(
    step: str, installer: str
) -> None:
    run = _steps("integration-tests.yml")[step]

    assert installer in run
    assert "curl" not in run, run


@pytest.mark.parametrize(
    "installer", ["GitleaksInstaller", "TalismanInstaller", "TrivyInstaller", "InfisicalInstaller"]
)
def test_the_integration_job_verifies_each_scanner_it_downloads(installer: str) -> None:
    """The step piped each download from ``curl`` into ``tar``, unchecked (#931)."""
    run = _steps("integration-tests.yml")[
        "Install secret scanners (gitleaks, talisman, trivy, infisical)"
    ]

    assert installer in run
    assert "curl" not in run, run


class TestCrossPlatformScript:
    """``install_test_binaries.py`` installs a download only once its checksum matches."""

    @staticmethod
    def _install(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, binary: str, published: str
    ) -> Path:
        """Install ``binary`` from a download of ``_PAYLOAD``; its release publishes ``published``.

        Returns the path the binary is installed at.
        """
        script = _script()
        entry = next(tool for tool in script.TOOLS if tool[0] == binary)
        monkeypatch.setattr(script, "_download", lambda url, dest: dest.write_bytes(_PAYLOAD))
        monkeypatch.setattr(script, "_fetch_text", lambda url: published)
        script._install_tool(tmp_path, *entry)
        return tmp_path / (f"{binary}.exe" if script.IS_WIN else binary)

    @staticmethod
    def _asset(binary: str) -> str:
        script = _script()
        entry = next(tool for tool in script.TOOLS if tool[0] == binary)
        urls = script.CONST[entry[1]]
        return Path(urls[script._platform_key(urls)].format(version=script.CONST[entry[2]])).name

    def test_a_download_that_matches_its_checksum_is_installed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        digest = hashlib.sha256(_PAYLOAD).hexdigest()
        published = f"{'0' * 64}  other.bin\n{digest}  {self._asset('sops')}\n"

        installed = self._install(tmp_path, monkeypatch, "sops", published)

        assert installed.read_bytes() == _PAYLOAD

    @pytest.mark.parametrize("binary", ["sops", "dotenvx"])
    def test_a_download_that_does_not_match_is_not_installed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, binary: str
    ) -> None:
        """A raw binary (sops) went straight to its place on PATH; an archive (dotenvx) too."""
        published = f"{'0' * 64}  {self._asset(binary)}\n"

        with pytest.raises(RuntimeError, match="checksum mismatch"):
            self._install(tmp_path, monkeypatch, binary, published)

        assert not (tmp_path / binary).exists()
        assert not (tmp_path / f"{binary}.exe").exists()

    def test_a_download_its_release_publishes_no_checksum_for_is_not_installed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(RuntimeError, match="no checksum"):
            self._install(tmp_path, monkeypatch, "sops", f"{'0' * 64}  other.bin\n")

        assert not (tmp_path / "sops").exists()

    @pytest.mark.parametrize(
        "line", ["{digest}  {asset}", "{digest} *{asset}", "{digest}  ./dist/{asset}"]
    )
    def test_each_sha256sum_line_form_is_read(self, line: str) -> None:
        digest = "ab" * 32

        assert _script()._expected_sha256(
            line.format(digest=digest, asset="a.tar.gz"), "a.tar.gz"
        ) == (digest)

    def test_each_tool_and_platform_has_a_checksums_file(self) -> None:
        script = _script()
        for binary, urls_key, version_key in script.TOOLS:
            for key in script.CONST[urls_key]:
                url = script._checksums_url(binary, key, script.CONST[version_key])
                assert url.startswith("https://"), (binary, key, url)

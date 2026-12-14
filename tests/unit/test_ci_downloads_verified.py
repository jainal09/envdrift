"""CI checks each binary it downloads against the checksums its release publishes (#932).

envdrift's own installers verify every download for users (#490). CI ran unverified binaries:

- the Integration Tests job piped ``https://dotenvx.sh`` into ``sh``, and fetched sops with a
  bare ``curl``. It now installs both with envdrift's own installers, as it does trufflehog.
- the same job piped gitleaks, Trivy and Infisical from ``curl`` into ``tar``, and fetched
  Talisman with a bare ``curl`` (#931). It installs them with envdrift's own installers too.
- ``.github/scripts/install_test_binaries.py``, which the cross-platform workflow runs on Linux,
  macOS and Windows, checked nothing. It is standalone by design, so it checks each download
  itself, before anything reaches its bin directory.
- the Integration Tests job did not install Kingfisher, whose releases publish no checksums
  file (#931). The script installs it there, once the download has the SHA-256 that the
  provenance file of its release gives for it.

The workflow tests parse the real workflow; the script is the real script, with its network
calls answered by the test.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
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


def test_the_integration_job_installs_kingfisher_with_the_verifying_script() -> None:
    """No step installed Kingfisher, so its real-binary tests skipped in every run (#931)."""
    run = _steps("integration-tests.yml")["Install Kingfisher"]

    assert "install_test_binaries.py kingfisher" in run
    assert "curl" not in run, run


def _provenance(asset: str, digest: str) -> str:
    """A release's provenance file, as Kingfisher's: a bundle whose statement names ``asset``."""
    subjects = [
        {"name": "other.tgz", "digest": {"sha256": "1" * 64}},
        {"name": asset, "digest": {"sha256": digest}},
    ]
    payload = base64.b64encode(json.dumps({"subject": subjects}).encode()).decode()
    return json.dumps({"dsseEnvelope": {"payload": payload}}) + "\n"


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
        entry = next(tool for tool in (*script.TOOLS, *script.ON_REQUEST) if tool[0] == binary)
        monkeypatch.setattr(script, "_download", lambda url, dest: dest.write_bytes(_PAYLOAD))
        monkeypatch.setattr(script, "_fetch_text", lambda url: published)
        script._install_tool(tmp_path, *entry)
        return tmp_path / (f"{binary}.exe" if script.IS_WIN else binary)

    @staticmethod
    def _asset(binary: str) -> str:
        script = _script()
        entry = next(tool for tool in (*script.TOOLS, *script.ON_REQUEST) if tool[0] == binary)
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

    def test_kingfisher_is_checked_against_the_provenance_file_of_its_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        script = _script()
        asset, digest = self._asset("kingfisher"), "ab" * 32
        monkeypatch.setattr(script, "_fetch_text", lambda url: _provenance(asset, digest))
        urls = script.CONST["kingfisher_download_urls"]

        published = script._published_checksums(
            "kingfisher", script._platform_key(urls), script.CONST["kingfisher_version"]
        )

        assert script._expected_sha256(published, asset) == digest

    @pytest.mark.parametrize(
        ("named", "error"),
        [(True, "checksum mismatch"), (False, "no checksum")],
        ids=["another-digest", "not-named"],
    )
    def test_a_kingfisher_download_its_provenance_does_not_vouch_for_is_not_installed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: bool, error: str
    ) -> None:
        asset = self._asset("kingfisher") if named else "another.tgz"

        with pytest.raises(RuntimeError, match=error):
            self._install(tmp_path, monkeypatch, "kingfisher", _provenance(asset, "0" * 64))

        assert not (tmp_path / "kingfisher").exists()
        assert not (tmp_path / "kingfisher.exe").exists()

    def test_kingfisher_is_installed_only_when_named(self) -> None:
        """The cross-platform job, which names no tool, keeps installing its default set."""
        script = _script()

        assert script._requested_tools([]) == script.TOOLS
        assert "kingfisher" not in [tool[0] for tool in script.TOOLS]
        assert [tool[0] for tool in script._requested_tools(["kingfisher"])] == ["kingfisher"]

    def test_a_tool_name_the_script_does_not_know_fails(self) -> None:
        with pytest.raises(SystemExit, match="unknown tool: no-such-tool"):
            _script()._requested_tools(["no-such-tool"])

    def test_each_tool_and_platform_has_a_checksums_file(self) -> None:
        script = _script()
        for binary, urls_key, version_key in script.TOOLS:
            for key in script.CONST[urls_key]:
                url = script._checksums_url(binary, key, script.CONST[version_key])
                assert url.startswith("https://"), (binary, key, url)

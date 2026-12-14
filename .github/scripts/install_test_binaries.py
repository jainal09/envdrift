#!/usr/bin/env python3
"""Install the external CLI binaries the integration tests drive, cross-platform.

Reads pinned versions + download URLs from ``src/envdrift/constants.json`` (the
single source of truth, kept current by Renovate — no hardcoded versions here)
and installs each tool into a per-user bin directory, which it appends to
``GITHUB_PATH`` so later steps and the test subprocesses find them on ``PATH``.

Works on Linux, macOS and Windows. Standalone (no ``envdrift`` import) so the
production installer's own cross-platform behaviour is exercised by *its* tests,
not entangled with the feature tests this enables.

Each download is checked against the SHA-256 its release publishes, from the
``<tool>_checksums_url`` (or per-platform ``<tool>_checksums_urls``) that
``constants.json`` names, before anything reaches the bin directory (#932). A
binary that does not match is not installed. Kingfisher publishes no checksums
file, so its SHA-256 is read from the provenance file of its release
(``kingfisher_provenance_url``).

Tools named on the command line are installed instead of the default set:
``install_test_binaries.py kingfisher`` is how the Integration Tests job gets
Kingfisher, which envdrift itself installs only with Homebrew (#931).

Resilient by design: each tool installs independently and a failure is logged
and skipped (it becomes a real finding — the test that needs it then skips for an
honest "binary absent" reason) rather than aborting every other tool's install.
Exit code is non-zero only if *nothing* installed, so the workflow surfaces a
total failure but tolerates a partial one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CONST = json.loads((REPO / "src" / "envdrift" / "constants.json").read_text(encoding="utf-8"))
IS_WIN = sys.platform == "win32"

# (binary name, URL-map key in constants.json, version key in constants.json)
TOOLS: list[tuple[str, str, str]] = [
    ("dotenvx", "download_urls", "dotenvx_version"),
    ("sops", "sops_download_urls", "sops_version"),
    ("gitleaks", "gitleaks_download_urls", "gitleaks_version"),
    ("trufflehog", "trufflehog_download_urls", "trufflehog_version"),
    ("talisman", "talisman_download_urls", "talisman_version"),
    ("trivy", "trivy_download_urls", "trivy_version"),
    ("infisical", "infisical_download_urls", "infisical_version"),
]
# Installed only when named on the command line.
ON_REQUEST: list[tuple[str, str, str]] = [
    ("kingfisher", "kingfisher_download_urls", "kingfisher_version"),
]


def _platform_key(urls: dict[str, str]) -> str:
    osname = {"linux": "linux", "darwin": "darwin", "win32": "windows"}[sys.platform]
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    key = f"{osname}_{arch}"
    # Fall back to amd64 when a tool publishes no arm64 build for this OS.
    if key not in urls and arch == "arm64":
        key = f"{osname}_amd64"
    return key


def _download(url: str, dest: Path) -> None:
    print(f"    GET {url}")
    urllib.request.urlretrieve(url, dest)


def _fetch_text(url: str) -> str:
    print(f"    GET {url}")
    # The URL is an https template from constants.json, as for the downloads.
    with urllib.request.urlopen(url, timeout=60) as response:  # nosec B310
        return response.read().decode("utf-8")


def _checksums_url(binary: str, key: str, version: str) -> str:
    """The checksums file the release publishes for the tool's platform ``key`` build.

    The keys envdrift's own installers read: ``<tool>_checksums_urls`` where a tool
    publishes one file per platform (Infisical's macOS builds), else ``<tool>_checksums_url``.
    """
    template = (
        CONST.get(f"{binary}_checksums_urls", {}).get(key) or CONST[f"{binary}_checksums_url"]
    )
    return template.format(version=version)


def _provenance_checksums(provenance: str) -> str:
    """``sha256sum``-style lines for the assets a release's provenance file names.

    Each line of the file is a Sigstore bundle, whose in-toto statement names every asset of
    the release with its SHA-256. Only those digests are read, not the signature: this is the
    check a checksums file gives.
    """
    lines = []
    for bundle in provenance.splitlines():
        payload = json.loads(bundle)["dsseEnvelope"]["payload"]
        for subject in json.loads(base64.b64decode(payload))["subject"]:
            lines.append(f"{subject['digest']['sha256']}  {subject['name']}")
    return "\n".join(lines)


def _published_checksums(binary: str, key: str, version: str) -> str:
    """The ``sha256sum``-style lines the tool's release publishes for its ``key`` build."""
    provenance_url = CONST.get(f"{binary}_provenance_url")
    if provenance_url:
        return _provenance_checksums(_fetch_text(provenance_url.format(version=version)))
    return _fetch_text(_checksums_url(binary, key, version))


def _expected_sha256(checksums: str, asset: str) -> str:
    """The SHA-256 that ``sha256sum``-style ``checksums`` lines give for ``asset``.

    Accepts ``digest  name``, ``digest *name`` and ``digest  ./dir/name``, as envdrift's own
    ``parse_checksums`` does.
    """
    for line in checksums.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            continue
        if parts[1].strip().lstrip("*").replace("\\", "/").rsplit("/", 1)[-1] == asset:
            return parts[0].lower()
    raise RuntimeError(f"its release publishes no checksum for {asset}")


def _verify(path: Path, asset: str, checksums: str) -> None:
    """Fail unless ``path`` has the SHA-256 that ``checksums`` gives for ``asset``."""
    expected = _expected_sha256(checksums, asset)
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError(f"checksum mismatch for {asset}: expected {expected}, got {actual}")
    print(f"    sha256 {actual} verified")


def _make_executable(path: Path) -> None:
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _find_binary(root: Path, binary: str) -> Path:
    """Locate the extracted binary by exact name, then by prefix."""
    target = f"{binary}.exe" if IS_WIN else binary
    for candidate in (target, binary):
        matches = [p for p in root.rglob(candidate) if p.is_file()]
        if matches:
            return matches[0]
    matches = [p for p in root.rglob(f"{binary}*") if p.is_file()]
    if matches:
        return matches[0]
    raise FileNotFoundError(f"{binary!r} not found in extracted archive under {root}")


def _is_within(base: Path, target: Path) -> bool:
    """True if resolved ``target`` stays inside ``base`` (no path traversal)."""
    try:
        target.resolve().relative_to(base.resolve())
    except ValueError:
        return False
    return True


def _safe_extract_tar(tf: tarfile.TarFile, dest: Path) -> None:
    """Extract a tar, rejecting any member that escapes ``dest`` (zip/tar-slip)."""
    for member in tf.getmembers():
        if member.islnk() or member.issym() or not _is_within(dest, dest / member.name):
            raise RuntimeError(f"unsafe path in archive: {member.name!r}")
    try:
        tf.extractall(dest, filter="data")  # 3.12+: blocks traversal/abs/special
    except TypeError:  # Python < 3.12 has no filter= kwarg
        tf.extractall(dest)  # members already validated above


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> None:
    """Extract a zip, rejecting any member that escapes ``dest``."""
    for name in zf.namelist():
        if not _is_within(dest, dest / name):
            raise RuntimeError(f"unsafe path in archive: {name!r}")
    zf.extractall(dest)


def _install_tool(bindir: Path, binary: str, urls_key: str, version_key: str) -> None:
    urls = CONST[urls_key]
    key = _platform_key(urls)
    if key not in urls:
        raise RuntimeError(f"no download URL for platform {key}")
    url = urls[key].format(version=CONST[version_key])
    final_name = f"{binary}.exe" if IS_WIN else binary
    dest = bindir / final_name
    asset = Path(url).name
    # Downloaded beside the bin directory's binaries, under a name no test runs, and checked
    # before any of it is installed: a raw binary went straight to its place on PATH.
    download = bindir / f"_{asset}.download"
    _download(url, download)
    _verify(download, asset, _published_checksums(binary, key, CONST[version_key]))

    if url.endswith((".tar.gz", ".tgz")):
        extract_dir = bindir / f"_{binary}_x"
        with tarfile.open(download) as tf:
            _safe_extract_tar(tf, extract_dir)
        dest.write_bytes(_find_binary(extract_dir, binary).read_bytes())
    elif url.endswith(".zip"):
        extract_dir = bindir / f"_{binary}_x"
        with zipfile.ZipFile(download) as zf:
            _safe_extract_zip(zf, extract_dir)
        dest.write_bytes(_find_binary(extract_dir, binary).read_bytes())
    else:
        # Raw, single-file binary (e.g. sops, talisman).
        download.replace(dest)

    if not IS_WIN:
        _make_executable(dest)
    print(f"    -> {dest}")


def _requested_tools(names: list[str]) -> list[tuple[str, str, str]]:
    """The tools named on the command line, or the default set when none is named."""
    if not names:
        return TOOLS
    known = {tool[0]: tool for tool in (*TOOLS, *ON_REQUEST)}
    unknown = sorted(set(names) - set(known))
    if unknown:
        raise SystemExit(f"unknown tool: {', '.join(unknown)}")
    return [known[name] for name in names]


def main() -> int:
    tools = _requested_tools(sys.argv[1:])
    bindir = Path.home() / ".envdrift-test-bin"
    bindir.mkdir(parents=True, exist_ok=True)
    print(f"platform={sys.platform}/{platform.machine()}  bindir={bindir}\n")

    installed: list[str] = []
    failed: list[str] = []
    for binary, urls_key, version_key in tools:
        print(f"installing {binary} {CONST[version_key]}")
        try:
            _install_tool(bindir, binary, urls_key, version_key)
            installed.append(binary)
        except Exception as exc:
            print(f"    !! FAILED to install {binary}: {exc}")
            failed.append(binary)

    print(f"\ninstalled: {', '.join(installed) or '(none)'}")
    if failed:
        print(f"failed:    {', '.join(failed)}")

    gh_path = os.environ.get("GITHUB_PATH")
    if gh_path and installed:
        with open(gh_path, "a", encoding="utf-8") as fh:
            fh.write(f"{bindir}\n")

    return 0 if installed else 1


if __name__ == "__main__":
    raise SystemExit(main())

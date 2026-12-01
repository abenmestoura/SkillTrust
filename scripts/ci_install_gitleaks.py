"""Install the pinned Gitleaks release for CI (ST-011, ADR-033). Usage: python -I ci_install_gitleaks.py DEST

Downloads the official v8.30.1 archive for this runner, verifies it against
the SHA-256 pinned below (copied from gitleaks_8.30.1_checksums.txt and
checked against the Windows x64 archive on 2026-12-01), extracts only the
executable, prints its path and, on GitHub Actions, exports SKILLTRUST_GITLEAKS
and SKILLTRUST_REQUIRE_GITLEAKS through $GITHUB_ENV. Any mismatch aborts with a non-zero exit.
"""

import hashlib
import io
import os
import platform
import stat
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

VERSION = "8.30.1"
BASE = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}/"
PINNED = {
    ("Linux", "x86_64"): ("gitleaks_8.30.1_linux_x64.tar.gz",
                          "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
    ("Linux", "aarch64"): ("gitleaks_8.30.1_linux_arm64.tar.gz",
                           "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"),
    ("Darwin", "arm64"): ("gitleaks_8.30.1_darwin_arm64.tar.gz",
                          "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"),
    ("Darwin", "x86_64"): ("gitleaks_8.30.1_darwin_x64.tar.gz",
                           "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"),
    ("Windows", "AMD64"): ("gitleaks_8.30.1_windows_x64.zip",
                           "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"),
}
MAX_ARCHIVE = 64 * 1024 * 1024
ATTEMPTS = 3


def fail(message: str) -> None:
    # A GitHub annotation is readable without signing in; the plain line is for local runs.
    print(f"::error title=gitleaks install::{message}")
    sys.exit(message)


def download(url: str) -> bytes:
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read(MAX_ARCHIVE + 1)
            if len(data) > MAX_ARCHIVE:
                fail("archive too large")
            return data
        except (urllib.error.URLError, OSError) as exc:
            if attempt == ATTEMPTS:
                fail(f"download failed after {ATTEMPTS} attempts: {type(exc).__name__}: {exc}")
            time.sleep(5 * attempt)
    raise AssertionError("unreachable")


def main(dest: str) -> int:
    key = (platform.system(), platform.machine())
    if key not in PINNED:
        fail(f"no pinned Gitleaks archive for {key}")
    name, expected = PINNED[key]
    data = download(BASE + name)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        fail(f"checksum mismatch for {name}: {actual}")
    exe_name = "gitleaks.exe" if name.endswith(".zip") else "gitleaks"
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            binary = archive.read(exe_name)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            member = archive.getmember(exe_name)
            if not member.isfile():
                fail("executable is not a regular file in the archive")
            binary = archive.extractfile(member).read()
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, exe_name)
    with open(path, "xb") as fh:
        fh.write(binary)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    path = os.path.abspath(path)
    print(path)
    github_env = os.environ.get("GITHUB_ENV")
    if github_env:  # CI: export the path without capturing stdout, so annotations stay visible
        with open(github_env, "a", encoding="utf-8") as fh:
            fh.write(f"SKILLTRUST_GITLEAKS={path}\nSKILLTRUST_REQUIRE_GITLEAKS=1\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

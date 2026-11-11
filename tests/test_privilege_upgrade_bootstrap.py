"""The privileged bootstrap rejects unsafe input before importing a candidate."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

_DRIVER = """
import os
import runpy
import sys
source = runpy.run_path(sys.argv[1])["ROOT_PROGRAM"]
exec(source.split("\\ntry:\\n    main()", 1)[0])
parent = os.open(sys.argv[2], os.O_PATH | os.O_DIRECTORY)
try:
    print(read_regular(parent, "install-root.py", 1024, (os.getuid(),)).decode())
finally:
    os.close(parent)
"""


def _read(directory: Path) -> subprocess.CompletedProcess[str]:
    bootstrap = (
        Path(__file__).resolve().parents[1] / "privilege/packaging/bootstrap-upgrade.py"
    )
    return subprocess.run(
        ["/usr/bin/python3", "-I", "-c", _DRIVER, str(bootstrap), str(directory)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_bootstrap_reads_only_bounded_regular_stager(tmp_path: Path) -> None:
    installer = tmp_path / "install-root.py"
    installer.write_text("verified bytes")
    installer.chmod(0o600)
    assert _read(tmp_path).stdout == "verified bytes\n"
    installer.write_bytes(b"x" * 1025)
    assert _read(tmp_path).returncode != 0


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "writable", "fifo"])
def test_bootstrap_rejects_unsafe_installer(tmp_path: Path, kind: str) -> None:
    installer = tmp_path / "install-root.py"
    original = tmp_path / "original"
    original.write_text("unsafe bytes")
    original.chmod(0o600)
    if kind == "symlink":
        installer.symlink_to(original)
    elif kind == "hardlink":
        os.link(original, installer)
    elif kind == "fifo":
        os.mkfifo(installer)
    else:
        installer.write_text("unsafe bytes")
        installer.chmod(0o666)
    assert _read(tmp_path).returncode != 0

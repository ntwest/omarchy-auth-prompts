"""Borrowed ordinary-master runtime directory contracts."""

from __future__ import annotations

import os
import stat
from typing import TYPE_CHECKING

import pytest
from privilege_borrowed_ssh import BorrowedSshError, private_runtime_directory

if TYPE_CHECKING:
    from pathlib import Path


def test_borrowed_runtime_creation_makes_each_managed_ancestor_private(
    tmp_path: Path,
) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    runtime.chmod(0o700)
    target = runtime / "m" / "route"

    private_runtime_directory(runtime, target, os.getuid())

    for path in (runtime, runtime / "m", target):
        assert stat.S_IMODE(path.stat(follow_symlinks=False).st_mode) == 0o700
    assert stat.S_IMODE((target / ".nobackup").stat().st_mode) == 0o600


def test_borrowed_runtime_rejects_a_nonprivate_intermediate_ancestor(
    tmp_path: Path,
) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    runtime.chmod(0o700)
    intermediate = runtime / "m"
    intermediate.mkdir(mode=0o755)
    intermediate.chmod(0o755)

    with pytest.raises(BorrowedSshError, match="runtime"):
        private_runtime_directory(runtime, intermediate / "route", os.getuid())

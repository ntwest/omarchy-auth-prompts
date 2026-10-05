"""Shared fixtures: a fake /sys, /dev and /proc tree, and loaders for the hyphenated scripts."""

from __future__ import annotations

import importlib.util
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType

HERE = Path(__file__).resolve().parent
DIALOG = HERE.parent / "polkit-dialog"
sys.path.insert(0, str(DIALOG))

import fido_locks  # noqa: E402

FIDO_DESCRIPTOR = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
KEYBOARD_DESCRIPTOR = bytes([0x05, 0x01, 0x09, 0x06])


def load_script(name: str) -> ModuleType:
    """Import a hyphenated script from polkit-dialog/ as a module."""
    path = DIALOG / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py").replace("-", "_"), path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@dataclass
class FakeSystem:
    root: Path

    @property
    def sys_hidraw(self) -> Path:
        return self.root / "sys/class/hidraw"

    @property
    def dev(self) -> Path:
        return self.root / "dev"

    @property
    def proc(self) -> Path:
        return self.root / "proc"

    def hidraw(self, name: str, descriptor: bytes) -> Path:
        """A /dev/hidrawN stand-in (a regular file) and its sysfs report descriptor."""
        desc = self.sys_hidraw / name / "device/report_descriptor"
        desc.parent.mkdir(parents=True, exist_ok=True)
        desc.write_bytes(descriptor)
        node = self.dev / name
        node.parent.mkdir(parents=True, exist_ok=True)
        node.touch()
        return node

    def lock_key(self, node: Path) -> str:
        """The MAJOR:MINOR:INODE field /proc/locks would print for this file."""
        st = node.stat()
        return f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"

    def process(self, pid: int, comm: str, fds: dict[str, Path | str] | None = None,
                start_ticks: int = 100) -> None:
        d = self.proc / str(pid)
        (d / "fd").mkdir(parents=True, exist_ok=True)
        (d / "comm").write_text(comm + "\n")
        # Field 22 (starttime) is index 19 after the ")" that ends the command name.
        rest = ["S"] + ["0"] * 18 + [str(start_ticks)] + ["0"] * 10
        (d / "stat").write_text(f"{pid} ({comm}) " + " ".join(rest) + "\n")
        for fd, target in (fds or {}).items():
            (d / "fd" / fd).symlink_to(target)


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeSystem:
    system = FakeSystem(tmp_path)
    system.sys_hidraw.mkdir(parents=True)
    system.dev.mkdir(parents=True)
    system.proc.mkdir(parents=True)
    monkeypatch.setattr(fido_locks, "SYSFS_HIDRAW", str(system.sys_hidraw))
    monkeypatch.setattr(fido_locks, "DEV_DIR", str(system.dev))
    monkeypatch.setattr(fido_locks, "PROC", str(system.proc))
    return system

"""What every part of the installer shares: the install layout, the manifest and its atomic writes.

install.py (releases), install_ssh_config.py (the Include line) and install_system.py (the root
half's user-side driver) all import this; it imports none of them.
"""

from __future__ import annotations

import hashlib
import json
import os
import pwd
from dataclasses import dataclass, field
from pathlib import Path
from typing import NotRequired, TypedDict, cast

NAME = "omarchy-auth-prompts"
PYTHON = "/usr/bin/python3"


class InstallError(Exception):
    pass


class SshConfigRecord(TypedDict):
    path: str  # the file written (a symlinked ~/.ssh/config is followed)
    line: str
    hash: str  # the file right after the Include was added
    backup: str  # "" when there was no file
    mode: int


class Manifest(TypedDict):
    v: int
    current: str
    releases: list[str]
    files: dict[str, str]
    dirs: list[str]
    backups: dict[str, str]
    created_dirs: list[str]
    session_env: bool
    ssh_config: NotRequired[SshConfigRecord]


@dataclass
class Layout:
    home: Path
    share: Path = field(init=False)
    releases: Path = field(init=False)
    bin: Path = field(init=False)
    plugins: Path = field(init=False)

    def __post_init__(self) -> None:
        self.share = self.home / ".local/share" / NAME
        self.releases = self.share / "releases"
        self.bin = self.home / ".local/bin"
        self.plugins = self.home / ".config/omarchy/plugins"

    @property
    def current(self) -> Path:
        return self.share / "current"

    @property
    def manifest(self) -> Path:
        return self.share / "manifest.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_bytes(data)
    tmp.chmod(mode)
    tmp.replace(path)


def exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def load_manifest(lay: Layout) -> Manifest | None:
    try:
        data = json.loads(lay.manifest.read_text())
    except OSError, ValueError:
        return None
    return cast("Manifest", data) if isinstance(data, dict) else None


def save_manifest(lay: Layout, m: Manifest) -> None:
    write_atomic(
        lay.manifest, (json.dumps(m, indent=1, sort_keys=True) + "\n").encode(), 0o600
    )


def new_manifest() -> Manifest:
    return {
        "v": 1,
        "current": "",
        "releases": [],
        "files": {},
        "dirs": [],
        "backups": {},
        "created_dirs": [],
        "session_env": False,
    }


def active_release(lay: Layout) -> Path | None:
    m = load_manifest(lay)
    if m is None or not m["current"]:
        return None
    release = lay.releases / m["current"]
    return release if release.is_dir() else None


def guard_home(home: Path) -> None:
    """Tests run with OMARCHY_AUTH_PROMPTS_TEST=1: never let one touch the real home."""
    if os.environ.get("OMARCHY_AUTH_PROMPTS_TEST") == "1":
        real = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        if home.resolve() == real:
            raise InstallError(
                f"test mode: refusing to install into the real home {real}"
            )


def check_safe_paths(lay: Layout) -> None:
    """The rendered ssh `Match ... exec` line quotes these paths: refuse any that would break it."""
    for path in (lay.bin, lay.home / ".ssh/omarchy-auth-prompts.conf"):
        for ch in str(path):
            if (
                ch in "%'\"\\*?["
                or ch.isspace()
                or ord(ch) < 32
                or 127 <= ord(ch) <= 159
            ):
                raise InstallError(
                    f"unsafe character {ch!r} in {path}: it would break the ssh Match "
                    "line (and so every ssh)"
                )

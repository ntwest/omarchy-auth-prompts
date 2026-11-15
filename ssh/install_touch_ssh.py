#!/usr/bin/env python3
"""Persist the public SSH state needed for ntw's touch-only credentials."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Callable

_HOSTNAME: Final = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
_NAMES: Final = frozenset({"config", "authorized_keys", "yubikey-aaguids"})
_HANDLES: Final = (
    "id_ed25519_sk_ntw_touch_0406",
    "id_ed25519_sk_ntw_touch_0407",
    "id_ed25519_sk_ntw_touch_0408",
)
_CLIENT: Final = frozenset({"config", "authorized_keys", "yubikey-aaguids"})
_SERVER: Final = frozenset({"authorized_keys"})


class InstallError(Exception):
    """The public SSH state cannot safely be checked or installed."""


@dataclass(frozen=True)
class Snapshot:
    hostname: str
    files: dict[str, bytes]

    @property
    def is_client(self) -> bool:
        return frozenset(self.files) == _CLIENT


def _regular(path: Path, mode: int | None = None) -> os.stat_result:
    try:
        details = path.lstat()
    except OSError as error:
        raise InstallError(f"missing required file: {path}") from error
    if not stat.S_ISREG(details.st_mode):
        raise InstallError(f"required path is not a regular file: {path}")
    if mode is not None and stat.S_IMODE(details.st_mode) != mode:
        raise InstallError(
            f"required file has mode {stat.S_IMODE(details.st_mode):04o}: {path}"
        )
    return details


def load_snapshot(bundle_root: Path, hostname: str) -> Snapshot:
    """Load exactly one approved snapshot without following symlinks."""
    if _HOSTNAME.fullmatch(hostname) is None:
        raise InstallError("hostname is not safe for a snapshot path")
    directory = bundle_root / hostname
    try:
        details = directory.lstat()
    except OSError as error:
        raise InstallError(f"no SSH snapshot for this machine: {hostname}") from error
    if not stat.S_ISDIR(details.st_mode) or directory.is_symlink():
        raise InstallError(f"SSH snapshot is not a directory: {directory}")
    names: frozenset[str] = frozenset(path.name for path in directory.iterdir())
    if not names.issubset(_NAMES) or names not in (_CLIENT, _SERVER):
        raise InstallError(
            f"SSH snapshot is incomplete or has unexpected files: {directory}"
        )
    files: dict[str, bytes] = {}
    for name in sorted(names):
        path = directory / name
        _regular(path)
        contents = path.read_bytes()
        if not contents:
            raise InstallError(f"SSH snapshot file is empty: {path}")
        files[name] = contents
    return Snapshot(hostname, files)


def _key_fields(line: str) -> tuple[str, str]:
    words = line.split()
    for index, word in enumerate(words):
        if word.startswith(("ssh-", "sk-", "ecdsa-")) and index + 1 < len(words):
            return word, words[index + 1]
    raise InstallError("touch public key has no OpenSSH key fields")


def _fingerprint(fields: tuple[str, str]) -> str:
    try:
        decoded = base64.b64decode(fields[1], validate=True)
    except (ValueError, binascii.Error) as error:
        raise InstallError("touch public key is not valid base64") from error
    return "SHA256:" + base64.b64encode(
        hashlib.sha256(decoded).digest()
    ).decode().rstrip("=")


def _approved_fingerprints(snapshot: Snapshot) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in snapshot.files["authorized_keys"].decode("utf-8").splitlines():
        for handle in _HANDLES:
            if line.rstrip().endswith(f"ntw-touch-{handle[-4:]}"):
                values[handle] = _fingerprint(_key_fields(line))
    if set(values) != set(_HANDLES):
        raise InstallError(
            "SSH snapshot does not contain every approved touch public key"
        )
    return values


def _handle_fingerprint(path: Path) -> str:
    """Read an existing local OpenSSH handle without contacting its authenticator."""
    try:
        result = subprocess.run(
            ("/usr/bin/ssh-keygen", "-y", "-P", "", "-f", str(path)),
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
    except OSError as error:
        raise InstallError(f"cannot read touch key handle: {path}") from error
    if result.returncode != 0:
        raise InstallError(f"cannot read touch key handle: {path}")
    return _fingerprint(_key_fields(result.stdout))


def _client_prerequisites(home: Path, snapshot: Snapshot) -> None:
    ssh = home / ".ssh"
    try:
        details = ssh.lstat()
    except OSError as error:
        raise InstallError(f"missing SSH directory: {ssh}") from error
    if not stat.S_ISDIR(details.st_mode) or ssh.is_symlink():
        raise InstallError(f"SSH path is not a directory: {ssh}")
    expected = _approved_fingerprints(snapshot)
    for handle in _HANDLES:
        private = ssh / handle
        _regular(private, 0o600)
        public = ssh / f"{handle}.pub"
        _regular(public)
        public_fingerprint = _fingerprint(
            _key_fields(public.read_text(encoding="utf-8"))
        )
        if (
            public_fingerprint != expected[handle]
            or _handle_fingerprint(private) != expected[handle]
        ):
            raise InstallError(f"touch public key fingerprint does not match: {handle}")


def _targets(home: Path, snapshot: Snapshot) -> dict[str, Path]:
    return {name: home / ".ssh" / name for name in snapshot.files}


def _target_mode_is_safe(name: str, details: os.stat_result) -> bool:
    mode = stat.S_IMODE(details.st_mode)
    return mode in ((0o600, 0o644) if name == "yubikey-aaguids" else (0o600,))


def _has_unknown_authorization(target: Path, approved: bytes) -> bool:
    if not target.exists():
        return False
    _regular(target)
    approved_lines = {
        line.strip() for line in approved.decode("utf-8").splitlines() if line.strip()
    }
    actual_lines = {
        line.strip()
        for line in target.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    return not actual_lines <= approved_lines


def check(
    home: Path, bundle_root: Path, hostname: str
) -> tuple[Snapshot, tuple[str, ...]]:
    """Validate prerequisites and return public snapshot files that differ."""
    snapshot = load_snapshot(bundle_root, hostname)
    if snapshot.is_client:
        _client_prerequisites(home, snapshot)
    targets = _targets(home, snapshot)
    if _has_unknown_authorization(
        targets["authorized_keys"], snapshot.files["authorized_keys"]
    ):
        raise InstallError(
            "authorized_keys contains lines outside the approved snapshot"
        )
    different: list[str] = []
    for name, target in targets.items():
        if not target.exists():
            different.append(name)
        else:
            details = _regular(target)
            if target.read_bytes() != snapshot.files[name] or not _target_mode_is_safe(
                name, details
            ):
                different.append(name)
    return snapshot, tuple(different)


def _backup(path: Path) -> Path:
    stamp = str(int(time.time()))
    candidate = path.with_name(f"{path.name}.touch-only.bak-{stamp}")
    number = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.touch-only.bak-{stamp}-{number}")
        number += 1
    return candidate


def _write_atomic(path: Path, contents: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        Path(temporary).replace(path)
    except OSError:
        Path(temporary).unlink(missing_ok=True)
        raise


def apply(
    home: Path,
    bundle_root: Path,
    hostname: str,
    *,
    writer: Callable[[Path, bytes], None] | None = None,
) -> tuple[str, ...]:
    """Back up and atomically replace only public SSH files that differ."""
    snapshot, different = check(home, bundle_root, hostname)
    targets = _targets(home, snapshot)
    write = _write_atomic if writer is None else writer
    originals: dict[str, tuple[bytes, int] | None] = {}
    for name in different:
        target = targets[name]
        originals[name] = (
            (target.read_bytes(), stat.S_IMODE(target.stat().st_mode))
            if target.exists()
            else None
        )
    written: list[str] = []
    try:
        for name in different:
            target = targets[name]
            if target.exists():
                shutil.copy2(target, _backup(target))
            write(target, snapshot.files[name])
            written.append(name)
    except Exception as error:
        try:
            for name in reversed(written):
                target = targets[name]
                original = originals[name]
                if original is None:
                    target.unlink(missing_ok=True)
                else:
                    write(target, original[0])
                    target.chmod(original[1])
        except OSError as rollback_error:
            raise InstallError("public SSH install failed and rollback failed") from rollback_error
        raise InstallError("public SSH install failed; earlier files were restored") from error
    return different


def _production_home() -> Path:
    if os.geteuid() == 0:
        raise InstallError("refusing to manage SSH files as root")
    account = pwd.getpwuid(os.geteuid())
    if account.pw_name != "ntw":
        raise InstallError("this installer is restricted to the ntw account")
    return Path(account.pw_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        action="store_true",
        help="back up and install differing public files",
    )
    mode.add_argument(
        "--check", action="store_true", help="check only; this is the default"
    )
    args = parser.parse_args(argv)
    try:
        home = _production_home()
        snapshot, different = check(
            home, Path(__file__).resolve().parent / "touch-only", socket.gethostname()
        )
        if args.apply:
            different = apply(
                home, Path(__file__).resolve().parent / "touch-only", snapshot.hostname
            )
        if different:
            print(
                f"{snapshot.hostname}: differing public SSH files: {', '.join(different)}"
            )
            return 0 if args.apply else 1
        print(f"{snapshot.hostname}: public SSH state is current")
        return 0
    except InstallError as error:
        print(f"touch-only SSH persistence refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

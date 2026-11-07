"""Publish a pinned root stager before asking it to inspect a candidate."""

from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence

# This literal is the complete privileged program. It imports no candidate code.
ROOT_PROGRAM: Final = r"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from contextlib import suppress


def directory(parent: int, name: str, create: bool = False) -> int:
    if create:
        with suppress(FileExistsError):
            os.mkdir(name, 0o700, dir_fd=parent)
    descriptor = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
    details = os.fstat(descriptor)
    if details.st_uid != 0 or details.st_mode & 0o022:
        os.close(descriptor)
        raise ValueError("unsafe root directory")
    return descriptor


def metadata_key(value: os.stat_result) -> tuple[int, ...]:
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_regular(parent: int, name: str, maximum: int, owners: tuple[int, ...]) -> bytes:
    descriptor = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid not in owners or before.st_mode & 0o022 or not 0 < before.st_size <= maximum:
            raise ValueError("unsafe regular input")
        contents = bytearray()
        while len(contents) <= maximum:
            chunk = os.read(descriptor, min(65536, maximum + 1 - len(contents)))
            if not chunk:
                break
            contents.extend(chunk)
        after = os.fstat(descriptor)
        if metadata_key(before) != metadata_key(after) or len(contents) != before.st_size or len(contents) > maximum:
            raise ValueError("input changed during read")
        return bytes(contents)
    finally:
        os.close(descriptor)


def publish(parent: int, name: str, contents: bytes, mode: int) -> None:
    try:
        descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=parent)
    except FileExistsError:
        if read_regular(parent, name, 1048576, (0,)) != contents:
            raise ValueError("existing bootstrap differs") from None
        metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_IMODE(metadata.st_mode) != mode:
            raise ValueError("existing bootstrap mode differs") from None
        return
    try:
        offset = 0
        while offset < len(contents):
            offset += os.write(descriptor, contents[offset:])
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    sync = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=parent)
    try:
        os.fsync(sync)
    finally:
        os.close(sync)


def main() -> None:
    if os.getuid() != 0 or os.geteuid() != 0 or len(sys.argv) != 4:
        raise ValueError("root bootstrap arguments required")
    candidate, candidate_hash, installer_hash = sys.argv[1:]
    if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (candidate_hash, installer_hash)):
        raise ValueError("invalid operator digest")
    if not candidate.startswith("/") or any(part in ("", ".", "..") for part in candidate.split("/")[1:]):
        raise ValueError("candidate must be canonical absolute path")
    current = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in [*candidate.split("/")[1:], "root"]:
            child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=current)
            details = os.fstat(child)
            if details.st_uid not in (0, 1000) or details.st_mode & 0o022:
                os.close(child)
                raise ValueError("unsafe candidate ancestor")
            os.close(current)
            current = child
        installer = read_regular(current, "install-root.py", 1048576, (0, 1000))
    finally:
        os.close(current)
    if hashlib.sha256(installer).hexdigest() != installer_hash:
        raise ValueError("installer differs from operator authorization")
    current = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in ("var", "lib", "omarchy-privilege-staging", "upgrade-bootstrap"):
            child = directory(current, part, create=part in ("omarchy-privilege-staging", "upgrade-bootstrap"))
            os.close(current)
            current = child
        authorization = directory(current, "authorizations", create=True)
        try:
            pins = ("candidate_sha256=" + candidate_hash + "\ninstaller_sha256=" + installer_hash + "\n").encode("ascii")
            publish(authorization, candidate_hash + ".pins", pins, 0o600)
        finally:
            os.close(authorization)
        stager = directory(current, candidate_hash, create=True)
        try:
            publish(stager, "install-root.py", installer, 0o700)
        finally:
            os.close(stager)
    finally:
        os.close(current)
    installed = "/var/lib/omarchy-privilege-staging/upgrade-bootstrap/" + candidate_hash + "/install-root.py"
    os.execve("/usr/bin/python3", ("/usr/bin/python3", "-I", installed, "stage", "--candidate", candidate, "--manifest-sha256", candidate_hash, "--upgrade-authorized"), {})


try:
    main()
except (OSError, ValueError) as error:
    print("upgrade bootstrap refused: " + str(error), file=sys.stderr)
    raise SystemExit(2) from error
"""


def command(
    *, candidate: Path, candidate_sha256: str, installer_sha256: str
) -> tuple[str, ...]:
    """Bind the operator's reviewed pins into privileged process arguments."""
    if not candidate.is_absolute() or any(
        re.fullmatch(r"[0-9a-f]{64}", digest) is None
        for digest in (candidate_sha256, installer_sha256)
    ):
        raise ValueError("absolute candidate and two reviewed digests required")
    queued = Path.home() / ".local/bin/pkexec-queued"
    executable = str(queued) if queued.is_file() else "pkexec"
    return (
        executable,
        "/usr/bin/python3",
        "-I",
        "-c",
        ROOT_PROGRAM,
        str(candidate),
        candidate_sha256,
        installer_sha256,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bootstrap-upgrade")
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--installer-sha256", required=True)
    arguments = parser.parse_args(argv)
    print(
        "A password dialog will appear to stage the pinned upgrade candidate.",
        flush=True,
    )
    result = subprocess.run(
        command(
            candidate=arguments.candidate,
            candidate_sha256=arguments.candidate_sha256,
            installer_sha256=arguments.installer_sha256,
        ),
        check=False,
        timeout=900,
    )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())

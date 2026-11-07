#!/usr/bin/python3 -I
"""Prepare one inactive software broker identity for later route enrollment."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence

_ROOT: Final = Path("/var/lib/omarchy-privilege-staging/bootstrap")
_MACHINES: Final = {
    "main": "omarchy-main",
    "laptop": "omarchy-legion-laptop",
    "basement": "omarchy-basement",
    "asus": "omarchy-asus-l203m",
}
_BOOT_ID: Final = re.compile(
    rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n\Z"
)
_PUBLIC_LINE: Final = re.compile(r"ssh-ed25519 ([A-Za-z0-9+/]{68})(?: [^\r\n]*)?\n\Z")
_KEYGEN: Final = "/usr/bin/ssh-keygen"
_MAX_OUTPUT: Final = 4_096


class IdentityPreparationError(ValueError):
    """A software broker identity cannot be prepared safely."""


def _secure_directory(path: Path, required_uid: int, *, create: bool) -> None:
    try:
        if create:
            path.mkdir(mode=0o700, parents=False, exist_ok=True)
        details = path.lstat()
    except OSError as error:
        raise IdentityPreparationError(
            "identity staging directory is unavailable"
        ) from error
    if (
        not stat.S_ISDIR(details.st_mode)
        or path.is_symlink()
        or details.st_uid != required_uid
        or stat.S_IMODE(details.st_mode) & 0o022
    ):
        raise IdentityPreparationError("identity staging directory is unsafe")
    try:
        path.chmod(0o700)
    except OSError as error:
        raise IdentityPreparationError(
            "identity staging directory mode is unavailable"
        ) from error


def _secure_ancestor_chain(path: Path, required_uid: int) -> None:
    current = path
    while True:
        try:
            details = current.lstat()
        except OSError as error:
            raise IdentityPreparationError(
                "identity staging ancestor is unavailable"
            ) from error
        if details.st_uid != required_uid:
            if (
                required_uid != 0
                and current == Path("/tmp")
                and details.st_uid == 0
                and stat.S_ISVTX & details.st_mode
            ):
                return
            raise IdentityPreparationError("identity staging ancestor is unsafe")
        if (
            not stat.S_ISDIR(details.st_mode)
            or current.is_symlink()
            or stat.S_IMODE(details.st_mode) & 0o022
        ):
            raise IdentityPreparationError("identity staging ancestor is unsafe")
        if current == current.parent:
            return
        current = current.parent


def _secure_regular(path: Path, required_uid: int) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise IdentityPreparationError("identity file is unavailable") from error
    if (
        not stat.S_ISREG(details.st_mode)
        or path.is_symlink()
        or details.st_uid != required_uid
        or stat.S_IMODE(details.st_mode) & 0o077
    ):
        raise IdentityPreparationError("identity file is unsafe")


def _run(arguments: Sequence[str]) -> str:
    try:
        result = subprocess.run(
            arguments,
            check=True,
            env={},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise IdentityPreparationError("fixed software key command failed") from error
    if len(result.stdout) > _MAX_OUTPUT or len(result.stderr) > _MAX_OUTPUT:
        raise IdentityPreparationError("software key command output is too large")
    return result.stdout


def _public_blob(line: str) -> tuple[str, bytes]:
    match = _PUBLIC_LINE.fullmatch(line)
    if match is None:
        raise IdentityPreparationError("software public key is invalid")
    encoded = match.group(1)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError as error:
        raise IdentityPreparationError("software public key is invalid") from error
    if len(raw) != 51 or raw[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20":
        raise IdentityPreparationError("software public key is not Ed25519")
    return encoded, raw


def _verified_public(
    private: Path, public: Path, required_uid: int
) -> tuple[str, bytes]:
    _secure_regular(private, required_uid)
    _secure_regular(public, required_uid)
    derived = _run((_KEYGEN, "-y", "-f", str(private)))
    derived_blob, derived_raw = _public_blob(derived)
    try:
        stored = public.read_text(encoding="ascii")
    except OSError as error:
        raise IdentityPreparationError("software public key is unavailable") from error
    stored_blob, _stored_raw = _public_blob(stored)
    if stored_blob != derived_blob:
        raise IdentityPreparationError("software public key differs from private key")
    return derived_blob, derived_raw


def _generate(
    directory: Path, private: Path, public: Path, required_uid: int
) -> tuple[str, bytes]:
    temporary = Path(tempfile.mkdtemp(prefix=".identity-", dir=directory))
    (temporary / ".nobackup").touch(mode=0o600)
    generated = temporary / "key"
    generated_public = temporary / "key.pub"
    private_created = False
    public_created = False
    try:
        _run((_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(generated)))
        generated.chmod(0o600)
        generated_public.chmod(0o600)
        blob, raw = _verified_public(generated, generated_public, required_uid)
        os.link(generated, private, follow_symlinks=False)
        private_created = True
        generated_public.write_text(f"ssh-ed25519 {blob}\n", encoding="ascii")
        generated_public.chmod(0o600)
        os.link(generated_public, public, follow_symlinks=False)
        public_created = True
        return blob, raw
    except OSError as error:
        for created in (
            public if public_created else None,
            private if private_created else None,
        ):
            if created is None:
                continue
            try:
                created.unlink()
            except OSError as cleanup_error:
                error.add_note(f"identity publication cleanup failed: {cleanup_error}")
        raise IdentityPreparationError("software key cannot be staged") from error
    finally:
        if temporary.exists():
            for child in temporary.iterdir():
                child.unlink()
            temporary.rmdir()


def _boot_sha256() -> str:
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    except OSError as error:
        raise IdentityPreparationError("boot identity is unavailable") from error
    if _BOOT_ID.fullmatch(boot) is None:
        raise IdentityPreparationError("boot identity is invalid")
    return hashlib.sha256(boot).hexdigest()


def _write_facts(path: Path, contents: bytes, required_uid: int) -> None:
    if path.exists() or path.is_symlink():
        _secure_regular(path, required_uid)
    temporary = path.parent / f".{path.name}.{secrets.token_hex(16)}"
    try:
        with temporary.open("xb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(0o600)
        temporary.replace(path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise IdentityPreparationError("identity facts cannot be staged") from error
    finally:
        if temporary.exists():
            temporary.unlink()


def prepare(
    machine: str,
    *,
    root_path: Path = _ROOT,
    required_uid: int = 0,
    hostname: str | None = None,
) -> Path:
    """Create or verify one root-owned software identity in inactive staging."""
    if os.getuid() != required_uid or os.geteuid() != required_uid:
        raise IdentityPreparationError(
            "identity preparation requires real and effective UID 0"
        )
    expected_hostname = _MACHINES.get(machine)
    actual_hostname = os.uname().nodename if hostname is None else hostname
    if expected_hostname is None or actual_hostname != expected_hostname:
        raise IdentityPreparationError(
            "machine hostname does not match requested identity"
        )
    _secure_ancestor_chain(root_path.parent, required_uid)
    _secure_directory(root_path, required_uid, create=True)
    (root_path / ".nobackup").touch(mode=0o600)
    directory = root_path / machine
    _secure_directory(directory, required_uid, create=True)
    (directory / ".nobackup").touch(mode=0o600)
    private = directory / "broker_ed25519"
    public = directory / "broker_ed25519.pub"
    if private.exists() or private.is_symlink():
        if not public.exists() or public.is_symlink():
            raise IdentityPreparationError("software public key is unavailable")
        blob, raw = _verified_public(private, public, required_uid)
    elif public.exists() or public.is_symlink():
        raise IdentityPreparationError(
            "software public key exists without its private key"
        )
    else:
        blob, raw = _generate(directory, private, public, required_uid)
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode(
        "ascii"
    ).rstrip("=")
    facts = (
        json.dumps(
            {
                "boot_sha256": _boot_sha256(),
                "machine_id": machine,
                "root_software_fingerprint": fingerprint,
                "root_software_public_blob": blob,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        + b"\n"
    )
    output = directory / "identity.json"
    _write_facts(output, facts, required_uid)
    return output


def main(arguments: Sequence[str] | None = None) -> int:
    """Prepare a fixed machine identity only for a real root caller."""
    parser = argparse.ArgumentParser(prog="prepare-identity")
    parser.add_argument("machine", choices=tuple(_MACHINES))
    parsed = parser.parse_args(arguments)
    try:
        facts = prepare(parsed.machine)
    except IdentityPreparationError as error:
        print(f"prepare-identity: {error}", file=sys.stderr)
        return 1
    try:
        print(facts.read_text(encoding="ascii"), end="")
    except OSError as error:
        print(f"prepare-identity: cannot read public facts: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""sshkey: what a private key file says about the next prompt, read without its passphrase."""

from __future__ import annotations

import base64
import struct
import subprocess
from typing import TYPE_CHECKING

import pytest

from authprompts.ssh import sshkey

if TYPE_CHECKING:
    from pathlib import Path

ED25519_SK = "sk-ssh-ed25519@openssh.com"
ECDSA_SK = "sk-ecdsa-sha2-nistp256@openssh.com"


def _s(b: bytes | str) -> bytes:
    raw = b.encode() if isinstance(b, str) else b
    return struct.pack(">I", len(raw)) + raw


def write_sk(path: Path, key_type: str, flags: int, *, cipher: str = "none") -> Path:
    """An OpenSSH private key file for a security key, built by hand (no device needed)."""
    if key_type == ED25519_SK:
        public_fields = _s(b"\x01" * 32) + _s("ssh:")
    else:
        public_fields = _s("nistp256") + _s(b"\x04" + b"\x02" * 64) + _s("ssh:")
    public = _s(key_type) + public_fields
    private = (
        struct.pack(">II", 7, 7)
        + _s(key_type)
        + public_fields
        + bytes([flags])
        + _s(b"handle")
        + _s(b"")
    )
    private += _s("comment")
    private += bytes(range(1, 1 + (-len(private) % 8)))
    kdf = "bcrypt" if cipher != "none" else "none"
    kdf_options = _s(b"\x00" * 16) + struct.pack(">I", 16) if cipher != "none" else b""
    blob = (
        b"openssh-key-v1\0"
        + _s(cipher)
        + _s(kdf)
        + _s(kdf_options)
        + struct.pack(">I", 1)
        + _s(public)
        + _s(private)
    )
    body = base64.b64encode(blob).decode()
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    path.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    return path


@pytest.mark.parametrize("key_type", [ED25519_SK, ECDSA_SK])
@pytest.mark.parametrize(
    ("flags", "touch"), [(0x01, True), (0x05, True), (0x04, False), (0x00, False)]
)
def test_unencrypted_security_key_tells_whether_a_touch_follows(
    tmp_path: Path, key_type: str, flags: int, touch: bool
) -> None:
    info = sshkey.read(write_sk(tmp_path / "k", key_type, flags))
    assert info == sshkey.KeyInfo(
        key_type, encrypted=False, touch=touch, pin=bool(flags & 0x04)
    )


@pytest.mark.parametrize(
    ("flags", "pin"), [(0x01, False), (0x21, False), (0x05, True), (0x04, True)]
)
def test_unencrypted_security_key_tells_whether_it_needs_a_pin(
    tmp_path: Path, flags: int, pin: bool
) -> None:
    info = sshkey.read(write_sk(tmp_path / "k", ED25519_SK, flags))
    assert info is not None
    assert info.pin is pin


def test_encrypted_security_key_has_a_type_but_no_flags(tmp_path: Path) -> None:
    info = sshkey.read(write_sk(tmp_path / "k", ED25519_SK, 0x04, cipher="aes256-ctr"))
    assert info == sshkey.KeyInfo(ED25519_SK, encrypted=True, touch=None)


def test_ordinary_keys_from_ssh_keygen(tmp_path: Path) -> None:
    for name, passphrase in (("plain", ""), ("locked", "secret")):
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                passphrase,
                "-C",
                "",
                "-f",
                str(tmp_path / name),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
        )
    assert sshkey.read(tmp_path / "plain") == sshkey.KeyInfo(
        "ssh-ed25519", encrypted=False, touch=None
    )
    assert sshkey.read(tmp_path / "locked") == sshkey.KeyInfo(
        "ssh-ed25519", encrypted=True, touch=None
    )


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not a key",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n!!!\n",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n",
    ],
)
def test_garbage_is_none(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "k").write_bytes(content)
    assert sshkey.read(tmp_path / "k") is None


def test_missing_and_oversized_files_are_none(tmp_path: Path) -> None:
    assert sshkey.read(tmp_path / "absent") is None
    (tmp_path / "big").write_bytes(b"x" * (sshkey.MAX_BYTES + 1))
    assert sshkey.read(tmp_path / "big") is None

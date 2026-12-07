"""What an OpenSSH private key file says about the next prompt, read without its passphrase.

The key type sits in the file's public part, readable even when the key has a passphrase. A
security key's flags (touch required, PIN required) sit in the private part: readable only when
the file is not encrypted. Format: PROTOCOL.key and PROTOCOL.u2f in the OpenSSH sources.
"""

from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

MAX_BYTES = 64 * 1024
MAGIC = b"openssh-key-v1\0"
ED25519_SK = "sk-ssh-ed25519@openssh.com"
ECDSA_SK = "sk-ecdsa-sha2-nistp256@openssh.com"
SK_TYPES = frozenset({ED25519_SK, ECDSA_SK})
USER_PRESENCE = 0x01  # SSH_SK_USER_PRESENCE_REQD: the key must be touched
USER_VERIFICATION = 0x04  # SSH_SK_USER_VERIFICATION_REQD: the key needs its PIN


@dataclass(frozen=True)
class KeyInfo:
    type: str
    encrypted: bool
    touch: (
        bool | None
    )  # a security key's touch flag; None when not a security key or encrypted
    pin: bool | None = (
        None  # a security key's PIN flag; None when not a security key or encrypted
    )


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data: bytes = data
        self.at: int = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise ValueError("truncated")
        chunk = self.data[self.at : self.at + n]
        self.at += n
        return chunk

    def u32(self) -> int:
        value: int = struct.unpack(">I", self.take(4))[0]
        return value

    def string(self) -> bytes:
        return self.take(self.u32())


def _blob(path: Path) -> bytes | None:
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_BYTES:
        return None
    lines = raw.decode("ascii", errors="replace").strip().splitlines()
    if len(lines) < 3 or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----":
        return None
    try:
        return base64.b64decode("".join(lines[1:-1]), validate=True)
    except binascii.Error, ValueError:
        return None


def read(path: Path) -> KeyInfo | None:
    blob = _blob(path)
    if blob is None or not blob.startswith(MAGIC):
        return None
    try:
        r = _Reader(blob[len(MAGIC) :])
        cipher = r.string().decode()
        r.string()  # kdf name
        r.string()  # kdf options
        if r.u32() != 1:
            return None
        key_type = _Reader(r.string()).string().decode()
        private = r.string()
        if cipher != "none":
            return KeyInfo(key_type, encrypted=True, touch=None)
        if key_type not in SK_TYPES:
            return KeyInfo(key_type, encrypted=False, touch=None)
        p = _Reader(private)
        p.take(8)  # check integers
        if p.string().decode() != key_type:
            return None
        if key_type == ECDSA_SK:
            p.string()  # curve
        p.string()  # public key
        p.string()  # application
        flags = p.take(1)[0]
    except ValueError, UnicodeDecodeError:
        return None
    return KeyInfo(
        key_type,
        encrypted=False,
        touch=bool(flags & USER_PRESENCE),
        pin=bool(flags & USER_VERIFICATION),
    )

"""Explicit local pins and immutable finite delegated-job policy. No discovery or networking."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import secrets
import shlex
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import settings
import sshkey
from textutil import clean

if TYPE_CHECKING:
    from collections.abc import Sequence

type Json = str | int | float | bool | list[Json] | dict[str, Json] | None

MAX_INTEGER = 2**31 - 1
MAX_DEADLINE_MS = 9007199254740991
SK_USER_PRESENCE_REQUIRED = 0x01
SK_USER_VERIFICATION_REQUIRED = 0x04
SK_RESIDENT_KEY = 0x20
SK_ALLOWED_FLAGS = (
    SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED | SK_RESIDENT_KEY
)


def duration(value: str) -> int:
    match = re.fullmatch(r"([1-9][0-9]{0,9})([smh])", value)
    if match is None:
        raise ValueError(
            "TTL must be a positive canonical integer followed by s, m or h"
        )
    seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2]]
    if seconds > MAX_INTEGER:
        raise ValueError("TTL overflows supported lifetime")
    return seconds


def signature_budget(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,9}", value) is None or int(value) > MAX_INTEGER:
        raise ValueError("signature budget must be a positive finite canonical integer")
    return int(value)


def quote_command(command: Sequence[str]) -> str:
    if not command or any("\0" in value for value in command) or not command[0]:
        raise ValueError(
            "command requires a nonempty executable and NUL-free arguments"
        )
    return shlex.join(command)


def _object(value: Json, fields: set[str]) -> dict[str, Json]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("unexpected roster fields")
    return dict(value)


def _text(value: object, *, label: bool = False) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096 or "\0" in value:
        raise ValueError("invalid text")
    if label:
        if value != clean(value, 120):
            raise ValueError("display names must already be clean and bounded")
    elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}", value) is None:
        raise ValueError("invalid host or alias")
    return value


def public_identity(
    value: object, *, security_key: bool = False
) -> tuple[str, str, bytes]:
    if not isinstance(value, str) or len(value) > 16384:
        raise ValueError("public key required")
    parts = value.split(" ")
    if len(parts) != 2:
        raise ValueError("public key must contain exactly type and canonical base64")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        if base64.b64encode(blob).decode() != parts[1]:
            raise ValueError("noncanonical public key")
        at = 0

        def string() -> bytes:
            nonlocal at
            if at + 4 > len(blob):
                raise ValueError("truncated public key")
            size = struct.unpack(">I", blob[at : at + 4])[0]
            at += 4
            if at + size > len(blob):
                raise ValueError("truncated public key")
            part = blob[at : at + size]
            at += size
            return part

        kind = string().decode("ascii")
        allowed = (
            sshkey.SK_TYPES
            if security_key
            else {"ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"}
        )
        if kind != parts[0] or kind not in allowed:
            raise ValueError("unsupported public key type")
        if kind in ("ssh-ed25519", sshkey.ED25519_SK):
            if len(string()) != 32:
                raise ValueError("invalid Ed25519 key")
        elif kind in ("ecdsa-sha2-nistp256", sshkey.ECDSA_SK):
            if string() != b"nistp256" or len(string()) != 65:
                raise ValueError("invalid ECDSA key")
        elif not string() or not string():
            raise ValueError("invalid RSA key")
        if security_key and not string().startswith(b"ssh:"):
            raise ValueError("unsupported SK application")
        if at != len(blob):
            raise ValueError("trailing public key data")
    except (binascii.Error, UnicodeError, struct.error) as exc:
        raise ValueError("invalid public key") from exc
    return (
        value,
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
        blob,
    )


@dataclass(frozen=True)
class HostPin:
    id: str
    name: str
    aliases: tuple[str, ...]
    address: str
    port: int
    public_key: str
    fingerprint: str


@dataclass(frozen=True)
class KeyPin:
    handle: Path
    label: str
    public_key: str
    fingerprint: str

    def validate_handle(self) -> bytes:
        """Return one validated snapshot; loading must never reopen a replaced handle."""
        with self.handle.open("rb") as stream:
            raw = stream.read(sshkey.MAX_BYTES + 1)
        if len(raw) > sshkey.MAX_BYTES:
            raise ValueError("oversize handle")
        lines = raw.decode("ascii").strip().splitlines()
        if (
            len(lines) < 3
            or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----"
            or lines[-1] != "-----END OPENSSH PRIVATE KEY-----"
        ):
            raise ValueError("invalid handle envelope")
        try:
            blob = base64.b64decode("".join(lines[1:-1]), validate=True)
            reader = _KeyReader(blob)
            if reader.take(len(sshkey.MAGIC)) != sshkey.MAGIC:
                raise ValueError("unsupported handle format")
            if (
                reader.string() != b"none"
                or reader.string() != b"none"
                or reader.string() != b""
            ):
                raise ValueError("configured handle must be an unencrypted SK key")
            if reader.take(4) != b"\0\0\0\1":
                raise ValueError("handle must contain exactly one key")
            configured = public_identity(self.public_key, security_key=True)[2]
            if reader.string() != configured:
                raise ValueError("handle differs from pinned public key")
            private = _KeyReader(reader.string())
            if reader.at != len(blob):
                raise ValueError("trailing handle data")
            if (
                private.take(4) != private.take(4)
                or private.take(len(configured)) != configured
            ):
                raise ValueError("invalid private handle identity")
            flags = private.take(1)[0]
            if (flags & (SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED) != (SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED)
                    or flags & ~SK_ALLOWED_FLAGS):
                raise ValueError(
                    "configured handle must require touch and verification and use supported flags"
                )
            if not private.string() or private.string() != b"":
                raise ValueError("invalid credential handle or reserved data")
            private.string()  # user comment is never displayed or logged
            padding = private.take(len(private.data) - private.at)
            if len(padding) > 8 or padding != bytes(range(1, len(padding) + 1)):
                raise ValueError("invalid handle padding")
        except (binascii.Error, struct.error) as exc:
            raise ValueError("invalid handle") from exc
        return raw


class _KeyReader:
    def __init__(self, data: bytes) -> None:
        self.data: bytes = data
        self.at: int = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise ValueError("truncated handle")
        result = self.data[self.at : self.at + size]
        self.at += size
        return result

    def string(self) -> bytes:
        return self.take(struct.unpack(">I", self.take(4))[0])


@dataclass(frozen=True)
class SeatRoster:
    seat: HostPin
    key: KeyPin
    hosts: tuple[HostPin, ...]

    def validate_local_seat(self, hostname: str | None = None) -> None:
        local = socket.gethostname() if hostname is None else hostname
        if local.casefold() not in {
            self.seat.id.casefold(),
            self.seat.name.casefold(),
            *(alias.casefold() for alias in self.seat.aliases),
        }:
            raise ValueError(
                "configured seat does not match this machine's local hostname"
            )

    def resolve(self, alias: str) -> HostPin:
        matches = [
            host
            for host in self.hosts
            if alias.casefold()
            in {
                host.id.casefold(),
                host.name.casefold(),
                *(name.casefold() for name in host.aliases),
            }
        ]
        if len(matches) != 1:
            raise ValueError("unknown or ambiguous pinned host")
        return matches[0]


def load_roster(path: Path | None = None) -> SeatRoster:
    source = path if path is not None else settings.seat_roster()
    with source.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536 or b"\0" in raw:
        raise ValueError("oversize or NUL-containing roster")

    def unique(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
        result: dict[str, Json] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    parsed: Json = json.loads(raw, object_pairs_hook=unique)
    root = _object(parsed, {"v", "seat", "key", "hosts"})
    if type(root["v"]) is not int or root["v"] != 1:
        raise ValueError("unsupported roster version")
    entries = root["hosts"]
    if not isinstance(entries, list) or len(entries) != 3:
        raise ValueError("initial roster requires exactly three pinned hosts")
    hosts: list[HostPin] = []
    aliases_seen: set[str] = set()
    fingerprints: set[str] = set()
    for entry in entries:
        host = _object(
            entry, {"id", "name", "aliases", "address", "port", "public_key"}
        )
        aliases = host["aliases"]
        if not isinstance(aliases, list):
            raise ValueError("aliases must be an array")
        names = tuple(_text(alias) for alias in aliases)
        ident = _text(host["id"])
        if len({ident, *names}) != len(names) + 1 or aliases_seen.intersection(
            (ident, *names)
        ):
            raise ValueError("ambiguous host alias")
        aliases_seen.update((ident, *names))
        display = _text(host["name"], label=True)
        canonical_names = {value.casefold() for value in (ident, display, *names)}
        other_names = {
            value.casefold()
            for existing in hosts
            for value in (existing.id, existing.name, *existing.aliases)
        }
        if canonical_names.intersection(other_names):
            raise ValueError("ambiguous canonical display name or alias")
        port = host["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid transport port")
        public, fingerprint, _ = public_identity(host["public_key"])
        if fingerprint in fingerprints:
            raise ValueError("hosts must have distinct pins")
        fingerprints.add(fingerprint)
        hosts.append(
            HostPin(
                ident,
                _text(host["name"], label=True),
                names,
                _text(host["address"]),
                port,
                public,
                fingerprint,
            )
        )
    key = _object(root["key"], {"handle", "label", "public_key"})
    handle = key["handle"]
    if not isinstance(handle, str) or "\0" in handle or not Path(handle).is_absolute():
        raise ValueError("key handle must be an absolute local path")
    public, fingerprint, _ = public_identity(key["public_key"], security_key=True)
    seat = next((host for host in hosts if host.id == root["seat"]), None)
    if seat is None:
        raise ValueError("local seat must identify a pinned host ID")
    return SeatRoster(
        seat,
        KeyPin(Path(handle), _text(key["label"], label=True), public, fingerprint),
        tuple(hosts),
    )


@dataclass(frozen=True)
class DestinationPin:
    user: str
    host: HostPin


@dataclass(frozen=True)
class JobPolicy:
    job_id: str
    seat: HostPin
    requester: HostPin
    destinations: tuple[DestinationPin, ...]
    key: KeyPin
    description: str
    deadline: float
    signatures: int


def make_policy(
    roster: SeatRoster,
    requester: str,
    destinations: Sequence[str],
    *,
    label: str,
    ttl: str = "600s",
    signatures: str = "1",
    now: float | None = None,
) -> JobPolicy:
    if not label or len(label) > 4096 or "\0" in label:
        raise ValueError("description must be nonempty, bounded and NUL-free")
    description = clean(label, 160)
    if not description:
        raise ValueError("description has no visible content")
    pins: list[DestinationPin] = []
    for value in destinations:
        user, sep, host = value.partition("@")
        if not sep or user != "ntw":
            raise ValueError("only explicit ntw@HOST destinations are supported")
        pin = DestinationPin(user, roster.resolve(host))
        if pin not in pins:
            pins.append(pin)
    if not pins:
        raise ValueError("at least one pinned destination is required")
    deadline = (time.monotonic() if now is None else now) + duration(ttl)
    if not math.isfinite(deadline) or not 0 < int(deadline * 1000) <= MAX_DEADLINE_MS:
        raise ValueError("invalid monotonic deadline")
    return JobPolicy(
        secrets.token_hex(16),
        roster.seat,
        roster.resolve(requester),
        tuple(pins),
        roster.key,
        description,
        deadline,
        signature_budget(signatures),
    )

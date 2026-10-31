#!/usr/bin/python3 -I
"""Carry bounded observer bytes through the trusted guest journal stream."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

MAX_LOG_BYTES = 256 * 1024
CHUNK_CHARACTERS = 256
CHUNK_BYTES = 192
MAX_SERIAL_BYTES = 16 * 1024 * 1024
_PREFIX = b"OMARCHY_PRIVILEGE_LAB "
_BEGIN = re.compile(
    _PREFIX + rb"handoff_observer_log_begin bytes=(0|[1-9][0-9]{0,8}) "
    rb"chunks=(0|[1-9][0-9]{0,8}) sha256=([0-9a-f]{64})"
)
_CHUNK = re.compile(
    _PREFIX + rb"handoff_observer_chunk seq=([1-9][0-9]{0,8}) "
    rb"data=([A-Za-z0-9+/]+={0,2})"
)
_END = _PREFIX + b"handoff_observer_log_end"
_HASH = re.compile(_PREFIX + rb"handoff_observer_log_sha256=([0-9a-f]{64})")
_JOURNAL = re.compile(rb"\[[^\]\r\n]+\] ([^ \[\]\r\n]+)\[([1-9][0-9]*)\]: (.*)")
_SERVICE = b"omarchy-privilege-lab-guest"


class LogError(ValueError):
    """The stream cannot prove one canonical, complete observer log."""


@dataclass
class _Payload:
    byte_count: int | None = None
    chunk_count: int = 0
    digest: bytes = b""
    chunks: list[bytes] = field(default_factory=list)
    decoded: bytes | None = None
    hash_confirmed: bool = False

    def accept(self, record: bytes) -> None:
        if len(record) > 512:
            raise LogError("observer transport record is too large")
        if match := _BEGIN.fullmatch(record):
            if self.byte_count is not None:
                raise LogError("duplicate observer begin")
            size, count = int(match[1]), int(match[2])
            if size > MAX_LOG_BYTES or count != (size + CHUNK_BYTES - 1) // CHUNK_BYTES:
                raise LogError("observer byte/chunk counts are invalid")
            self.byte_count, self.chunk_count, self.digest = size, count, match[3]
        elif match := _CHUNK.fullmatch(record):
            if self.byte_count is None or self.decoded is not None:
                raise LogError("observer chunk is outside its frame")
            sequence, data = int(match[1]), match[2]
            if sequence != len(self.chunks) + 1 or sequence > self.chunk_count:
                raise LogError("observer chunk sequence is invalid")
            remaining = self.byte_count - (sequence - 1) * CHUNK_BYTES
            expected_size = 4 * ((min(remaining, CHUNK_BYTES) + 2) // 3)
            if len(data) != expected_size or (
                sequence < self.chunk_count and b"=" in data
            ):
                raise LogError("observer chunk length/padding is invalid")
            self.chunks.append(data)
        elif record == _END:
            if (
                self.byte_count is None
                or self.decoded is not None
                or len(self.chunks) != self.chunk_count
            ):
                raise LogError("observer end is premature or duplicated")
            encoded = b"".join(self.chunks)
            try:
                decoded = base64.b64decode(encoded, validate=True)
            except binascii.Error as error:
                raise LogError("observer base64 is invalid") from error
            if base64.b64encode(decoded) != encoded or len(decoded) != self.byte_count:
                raise LogError("observer encoding is not canonical")
            if hashlib.sha256(decoded).hexdigest().encode("ascii") != self.digest:
                raise LogError("observer decoded SHA256 differs")
            self.decoded = decoded
        elif match := _HASH.fullmatch(record):
            if self.decoded is None or self.hash_confirmed or match[1] != self.digest:
                raise LogError(
                    "observer final SHA256 is missing, duplicate or different"
                )
            self.hash_confirmed = True
        else:
            raise LogError("unknown or malformed observer transport record")

    def result(self) -> bytes:
        if self.decoded is None or not self.hash_confirmed:
            raise LogError("observer transport is incomplete")
        return self.decoded


def encode_records(contents: bytes) -> tuple[str, ...]:
    """Build one canonical frame and verify its exact-byte roundtrip first."""
    if len(contents) > MAX_LOG_BYTES:
        raise LogError("observer log is too large")
    encoded = base64.b64encode(contents).decode("ascii")
    chunks = tuple(
        encoded[index : index + CHUNK_CHARACTERS]
        for index in range(0, len(encoded), CHUNK_CHARACTERS)
    )
    digest = hashlib.sha256(contents).hexdigest()
    records = (
        f"handoff_observer_log_begin bytes={len(contents)} chunks={len(chunks)} sha256={digest}",
        *(
            f"handoff_observer_chunk seq={index} data={chunk}"
            for index, chunk in enumerate(chunks, 1)
        ),
        "handoff_observer_log_end",
        f"handoff_observer_log_sha256={digest}",
    )
    if decode_records(records) != contents:
        raise LogError("observer encoding roundtrip differs")
    return records


def decode_records(records: Sequence[str]) -> bytes:
    """Validate pure records; host serial decoding separately enforces PID trust."""
    payload = _Payload()
    for record in records:
        try:
            contents = record.encode("ascii")
        except UnicodeEncodeError as error:
            raise LogError("observer transport is not ASCII") from error
        payload.accept(_PREFIX + contents)
    return payload.result()


def _transport_record(body: bytes) -> bool:
    return body.startswith(
        (
            _PREFIX + b"handoff_observer_log",
            _PREFIX + b"handoff_observer_chunk",
        )
    )


def decode_serial(serial: bytes) -> bytes:
    """Accept only one original trusted service PID and one complete frame."""
    if len(serial) > MAX_SERIAL_BYTES:
        raise LogError("guest serial is too large")
    trusted_pid: bytes | None = None
    payload = _Payload()
    for raw_line in serial.split(b"\n"):
        line = raw_line.removesuffix(b"\r")
        match = _JOURNAL.fullmatch(line)
        if match is None:
            _, _, possible_body = line.partition(b": ")
            if _transport_record(line) or _transport_record(possible_body):
                raise LogError("unframed observer transport record")
            continue
        service, pid, body = match[1], match[2], match[3]
        if service == _SERVICE and body == _PREFIX + b"proof_seed begin":
            if trusted_pid is not None:
                raise LogError("guest service beginning is duplicated")
            trusted_pid = pid
        elif _transport_record(body):
            if service != _SERVICE or trusted_pid is None or pid != trusted_pid:
                raise LogError("observer transport has a foreign sender")
            payload.accept(body)
        elif (
            service == _SERVICE
            and pid == trusted_pid
            and (
                body.startswith(_PREFIX + b"handoff_check ")
                or (
                    body.startswith(_PREFIX + b"activation-handoff-")
                    and body.endswith(b" passed")
                )
            )
            and not payload.hash_confirmed
        ):
            raise LogError("substantive attestation precedes verified observer bytes")
    if trusted_pid is None:
        raise LogError("trusted guest service beginning is absent")
    return payload.result()


def _read_bounded(path: Path, maximum: int) -> bytes:
    with path.open("rb") as stream:
        contents = stream.read(maximum + 1)
    if len(contents) > maximum:
        raise LogError("observer input is too large")
    return contents


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    encode = commands.add_parser("encode")
    encode.add_argument("source", type=Path)
    encode.add_argument("destination", type=Path)
    decode = commands.add_parser("decode")
    decode.add_argument("source", type=Path)
    parsed = parser.parse_args(arguments)
    source: object = parsed.source
    if not isinstance(source, Path):
        parser.error("source path is invalid")
    try:
        if parsed.operation == "encode":
            destination: object = parsed.destination
            if not isinstance(destination, Path):
                parser.error("destination path is invalid")
            records = encode_records(_read_bounded(source, MAX_LOG_BYTES))
            descriptor = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(("\n".join(records) + "\n").encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
        else:
            contents = decode_serial(_read_bounded(source, MAX_SERIAL_BYTES))
            sys.stdout.buffer.write(contents)
    except (OSError, LogError) as error:
        print(f"observer-log: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

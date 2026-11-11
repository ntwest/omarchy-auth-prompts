"""Bounded interactive-launch packets; decoded fields confer no native authority.

PILA is a held preparation. Only matching PILR confirms release. Descriptor and
kernel-peer validation belong to the verified transport and native broker.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Final, final, override

from privilege_route_client import BrokerErrorCode

_MAX_PACKET: Final = 65_536
_ENVIRONMENT_NAME: Final = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*\Z")
_ENVIRONMENT_NAMES: Final = frozenset(
    (
        b"HOME",
        b"USER",
        b"LOGNAME",
        b"SHELL",
        b"TERM",
        b"COLORTERM",
        b"LANG",
        b"TZ",
        b"PATH",
    )
)


class InteractiveScopeProtocolError(ValueError):
    """The interactive packet is malformed or changes a prepared binding."""


class InteractiveScopeRefusal(InteractiveScopeProtocolError):
    """The native broker explicitly refused; callers must not infer release."""

    code: BrokerErrorCode

    @override
    def __init__(self, code: BrokerErrorCode) -> None:
        super().__init__(f"interactive scope refused: {code.value}")
        self.code = code


class InteractiveTopology(IntEnum):
    PTY = 0
    PIPES = 1


class InteractiveExitKind(StrEnum):
    RUNNING = "running"
    EXITED = "exited"
    SIGNALED = "signaled"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class InteractiveLaunchRequest:
    route_id: bytes
    topology: InteractiveTopology
    argv: tuple[bytes, ...]
    cwd: bytes
    environment: tuple[bytes, ...]

    @property
    def descriptor_count(self) -> int:
        if self.topology is InteractiveTopology.PTY:
            return 1
        if self.topology is InteractiveTopology.PIPES:
            return 3
        raise InteractiveScopeProtocolError("interactive topology is unsupported")


@dataclass(frozen=True, slots=True)
class InteractiveLaunchPrepared:
    route_id: bytes
    scope_id: bytes
    acknowledgement_nonce: bytes
    launcher_pid: int
    launcher_start_identity: int
    remaining_lifetime_ns: int


@dataclass(frozen=True, slots=True)
class InteractiveExitRecord:
    route_id: bytes
    scope_id: bytes
    launcher_pid: int
    launcher_start_identity: int
    kind: InteractiveExitKind
    code: int | None


def _identifier(value: object, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise InteractiveScopeProtocolError("interactive identifier is invalid")
    return value


def _unsigned(value: int, size: int) -> bytes:
    if type(value) is not int or not 0 < value < (1 << (8 * size)):
        raise InteractiveScopeProtocolError("interactive process identity is invalid")
    return value.to_bytes(size, "big")


def _blob(value: object) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > 4096 or b"\0" in value:
        raise InteractiveScopeProtocolError("interactive field is invalid")
    return len(value).to_bytes(2, "big") + value


def _topology(value: object) -> InteractiveTopology:
    if not isinstance(value, InteractiveTopology):
        raise InteractiveScopeProtocolError("interactive topology is unsupported")
    return value


def encode_interactive_launch(request: InteractiveLaunchRequest) -> bytes:
    """Encode a lookup request without credentials, cgroup data, or authority."""
    route = _identifier(request.route_id, 16)
    topology = _topology(request.topology)
    if (
        len(request.argv) > 64
        or sum(map(len, request.argv)) > 16384
        or len(request.environment) > 32
        or sum(map(len, request.environment)) > 16384
        or not request.cwd.startswith(b"/")
        or request.cwd.startswith(b"//")
        or posixpath.normpath(request.cwd) != request.cwd
    ):
        raise InteractiveScopeProtocolError("interactive request bounds are invalid")
    seen: set[bytes] = set()
    for entry in request.environment:
        name, separator, _value = entry.partition(b"=")
        if (
            not separator
            or _ENVIRONMENT_NAME.fullmatch(name) is None
            or name in seen
            or (name not in _ENVIRONMENT_NAMES and not name.startswith(b"LC_"))
        ):
            raise InteractiveScopeProtocolError(
                "interactive environment is not allowed"
            )
        seen.add(name)
    result = b"".join(
        (
            b"PILS\x01",
            route,
            bytes((topology, len(request.argv))),
            b"".join(_blob(argument) for argument in request.argv),
            _blob(request.cwd),
            bytes((len(request.environment),)),
            b"".join(_blob(entry) for entry in request.environment),
        )
    )
    if len(result) > _MAX_PACKET:
        raise InteractiveScopeProtocolError("interactive packet exceeds its bound")
    return result


@final
class _Reader:
    def __init__(self, frame: object) -> None:
        if not isinstance(frame, bytes) or not 0 < len(frame) <= _MAX_PACKET:
            raise InteractiveScopeProtocolError("interactive packet length is invalid")
        self._frame = frame
        self._offset = 0

    def take(self, size: int) -> bytes:
        if size < 0 or size > len(self._frame) - self._offset:
            raise InteractiveScopeProtocolError("interactive packet is truncated")
        value = self._frame[self._offset : self._offset + size]
        self._offset += size
        return value

    def integer(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def finish(self) -> None:
        if self._offset != len(self._frame):
            raise InteractiveScopeProtocolError("interactive packet has trailing bytes")


def _reply_reader(frame: object, magic: bytes) -> _Reader:
    reader = _Reader(frame)
    if reader.take(5) != magic:
        raise InteractiveScopeProtocolError("interactive packet has the wrong role")
    tag = reader.integer(1)
    if tag == 1:
        code = reader.integer(1)
        reader.finish()
        if code >= len(BrokerErrorCode):
            raise InteractiveScopeProtocolError("interactive refusal is unknown")
        raise InteractiveScopeRefusal(tuple(BrokerErrorCode)[code])
    if tag != 0:
        raise InteractiveScopeProtocolError("interactive reply tag is unknown")
    return reader


def _validate_prepared(reply: InteractiveLaunchPrepared) -> None:
    _identifier(reply.route_id, 16)
    _identifier(reply.scope_id, 16)
    _identifier(reply.acknowledgement_nonce, 32)
    _unsigned(reply.launcher_pid, 4)
    if reply.launcher_pid > 2_147_483_647:
        raise InteractiveScopeProtocolError("interactive launcher PID is invalid")
    _unsigned(reply.launcher_start_identity, 8)
    if (
        type(reply.remaining_lifetime_ns) is not int
        or not 0 < reply.remaining_lifetime_ns <= 86_400_000_000_000
    ):
        raise InteractiveScopeProtocolError("interactive lifetime is unavailable")


def decode_interactive_launch_prepared(
    frame: object, *, expected_route_id: bytes
) -> InteractiveLaunchPrepared:
    """Decode held preparation; this function never reports that a shell released."""
    _identifier(expected_route_id, 16)
    reader = _reply_reader(frame, b"PILA\x01")
    route, scope, nonce = reader.take(16), reader.take(16), reader.take(32)
    uid, pid, start, remaining = (
        reader.integer(4),
        reader.integer(4),
        reader.integer(8),
        reader.integer(8),
    )
    reader.finish()
    reply = InteractiveLaunchPrepared(route, scope, nonce, pid, start, remaining)
    _validate_prepared(reply)
    if route != expected_route_id or uid != 1000:
        raise InteractiveScopeProtocolError(
            "interactive preparation changed its route or user"
        )
    return reply


def encode_interactive_acknowledgement(reply: InteractiveLaunchPrepared) -> bytes:
    _validate_prepared(reply)
    return b"".join(
        (
            b"PILK\x01",
            reply.scope_id,
            reply.route_id,
            reply.acknowledgement_nonce,
            _unsigned(reply.launcher_pid, 4),
            _unsigned(reply.launcher_start_identity, 8),
        )
    )


def decode_interactive_release(
    frame: object, *, expected: InteractiveLaunchPrepared
) -> None:
    """Accept only the native confirmation matching the held preparation."""
    _validate_prepared(expected)
    reader = _reply_reader(frame, b"PILR\x01")
    actual = (
        reader.take(16),
        reader.take(16),
        reader.take(32),
        reader.integer(4),
        reader.integer(8),
    )
    reader.finish()
    if actual != (
        expected.route_id,
        expected.scope_id,
        expected.acknowledgement_nonce,
        expected.launcher_pid,
        expected.launcher_start_identity,
    ):
        raise InteractiveScopeProtocolError(
            "interactive release changed its prepared binding"
        )


def encode_interactive_exit_query(reply: InteractiveLaunchPrepared) -> bytes:
    _validate_prepared(reply)
    return b"PILQ\x01" + reply.route_id + reply.scope_id


def decode_interactive_exit(
    frame: object, *, expected: InteractiveLaunchPrepared
) -> InteractiveExitRecord:
    """Return a bound native state; UNKNOWN supplies no exit code or retry authority."""
    _validate_prepared(expected)
    reader = _reply_reader(frame, b"PILX\x01")
    identity = (reader.take(16), reader.take(16), reader.integer(4), reader.integer(8))
    if identity != (
        expected.route_id,
        expected.scope_id,
        expected.launcher_pid,
        expected.launcher_start_identity,
    ):
        raise InteractiveScopeProtocolError(
            "interactive exit changed its process binding"
        )
    tag = reader.integer(1)
    if tag > 3:
        raise InteractiveScopeProtocolError("interactive exit state is unknown")
    kind = (
        InteractiveExitKind.RUNNING,
        InteractiveExitKind.EXITED,
        InteractiveExitKind.SIGNALED,
        InteractiveExitKind.UNKNOWN,
    )[tag]
    code = reader.integer(1) if tag in {1, 2} else None
    reader.finish()
    if kind is InteractiveExitKind.SIGNALED and (code is None or not 0 < code <= 255):
        raise InteractiveScopeProtocolError("interactive signal is invalid")
    return InteractiveExitRecord(*identity, kind, code)

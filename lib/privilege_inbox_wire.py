"""Canonical zero-descriptor command-inbox packet codecs.

The native broker validates controller identity, signed SIC content, and every
authority binding.  This module only preserves the bounded packet grammar.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, override

from privilege_route_client import BrokerErrorCode

_MAX_FRAME_BYTES: Final = 65_536
_ROUTE_ID_BYTES: Final = 16
_SCOPE_ID_BYTES: Final = 16
_INBOX_NONCE_BYTES: Final = 32
_MAX_KEY_OR_PIN_BYTES: Final = 512
_MAX_SIC_RECORD_BYTES: Final = 4_096
_PICH: Final = b"PICH\x01"
_PICA: Final = b"PICA\x01"
_PICQ: Final = b"PICQ\x01"
_PICD: Final = b"PICD\x01"
_PICS: Final = b"PICS\x01"
_PICV: Final = b"PICV\x01"


class InboxProtocolError(ValueError):
    """A command-inbox packet is malformed or does not bind expected facts."""


class InboxRefusal(InboxProtocolError):
    """The native broker refused a command-inbox packet without releasing scope."""

    code: BrokerErrorCode

    @override
    def __init__(self, code: BrokerErrorCode) -> None:
        super().__init__(f"command inbox refused: {code.value}")
        self.code = code


@dataclass(frozen=True, slots=True)
class InboxRegistrationRequest:
    """PICH request for one held-scope inbox challenge."""

    route_id: bytes
    scope_id: bytes


@dataclass(frozen=True, slots=True)
class InboxRegistrationChallenge:
    """PICA success data, which remains unregistered until a matching PICV."""

    route_id: bytes
    scope_id: bytes
    inbox_nonce: bytes
    selected_key: bytes
    common_generation: int


@dataclass(frozen=True, slots=True)
class InboxRelayQuery:
    """PICQ lookup request for a root-bound relay challenge."""

    route_id: bytes


@dataclass(frozen=True, slots=True)
class InboxRelayDiscovery:
    """PICD success data for the separately verified relay connection."""

    route_id: bytes
    scope_id: bytes
    inbox_nonce: bytes
    relay_nonce: bytes
    selected_key: bytes
    common_generation: int
    requester_broker_pin: bytes
    seat_broker_pin: bytes


@dataclass(frozen=True, slots=True)
class InboxClaimSubmission:
    """PICS carries opaque SIC bytes and a detached signature for native validation."""

    record: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class InboxRegistrationVerification:
    """PICV request or exact success echo for one held registration challenge."""

    route_id: bytes
    scope_id: bytes
    inbox_nonce: bytes


@dataclass(frozen=True, slots=True)
class _Reader:
    contents: bytes
    offset: int = 0

    def take(self, count: int) -> tuple[bytes, _Reader]:
        if count < 0 or len(self.contents) - self.offset < count:
            raise InboxProtocolError(
                "command inbox frame ended before a required field"
            )
        end = self.offset + count
        return self.contents[self.offset : end], _Reader(self.contents, end)

    def u16(self) -> tuple[int, _Reader]:
        raw, following = self.take(2)
        return int.from_bytes(raw, "big"), following

    def u32(self) -> tuple[int, _Reader]:
        raw, following = self.take(4)
        return int.from_bytes(raw, "big"), following

    def u64(self) -> tuple[int, _Reader]:
        raw, following = self.take(8)
        return int.from_bytes(raw, "big"), following

    def field(self, *, maximum: int, label: str) -> tuple[bytes, _Reader]:
        size, following = self.u32()
        if size == 0 or size > maximum:
            raise InboxProtocolError(f"command inbox {label} has an invalid length")
        value, following = following.take(size)
        return value, following

    def done(self) -> bool:
        return self.offset == len(self.contents)


def _bounded_frame(frame: object) -> bytes:
    if not isinstance(frame, bytes) or not 0 < len(frame) <= _MAX_FRAME_BYTES:
        raise InboxProtocolError("command inbox frame exceeds the native byte limit")
    return frame


def _identifier(value: object, *, size: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise InboxProtocolError(f"command inbox {label} is invalid")
    return value


def _field(value: object, *, maximum: int, label: str) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > maximum:
        raise InboxProtocolError(f"command inbox {label} is invalid")
    return len(value).to_bytes(4, "big") + value


def _key(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > _MAX_KEY_OR_PIN_BYTES:
        raise InboxProtocolError(f"command inbox {label} is invalid")
    return len(value).to_bytes(2, "big") + value


def _generation(value: object) -> bytes:
    if type(value) is not int or not 0 < value <= 0xFFFF_FFFF_FFFF_FFFF:
        raise InboxProtocolError("command inbox generation is invalid")
    return value.to_bytes(8, "big")


def _request_reader(frame: object, *, magic: bytes) -> _Reader:
    contents = _bounded_frame(frame)
    if not contents.startswith(magic):
        raise InboxProtocolError("command inbox frame has the wrong magic")
    return _Reader(contents, len(magic))


def _reply_reader(frame: object, *, magic: bytes) -> _Reader:
    reader = _request_reader(frame, magic=magic)
    tag, reader = reader.take(1)
    if tag == b"\x01":
        code, reader = reader.take(1)
        if not reader.done():
            raise InboxProtocolError("command inbox refusal has trailing bytes")
        try:
            refusal = tuple(BrokerErrorCode)[code[0]]
        except IndexError as error:
            raise InboxProtocolError(
                "command inbox refusal has an unknown error"
            ) from error
        raise InboxRefusal(refusal)
    if tag != b"\x00":
        raise InboxProtocolError("command inbox reply has an unknown tag")
    return reader


def _reply_prefix(magic: bytes, value: object) -> bytes:
    if isinstance(value, BrokerErrorCode):
        return magic + b"\x01" + bytes((tuple(BrokerErrorCode).index(value),))
    return magic + b"\x00"


def encode_inbox_registration_request(request: InboxRegistrationRequest) -> bytes:
    """Encode PICH without descriptors or controller-identity assertions."""
    return _bounded_frame(
        _PICH
        + _identifier(request.route_id, size=_ROUTE_ID_BYTES, label="route ID")
        + _identifier(request.scope_id, size=_SCOPE_ID_BYTES, label="scope ID")
    )


def decode_inbox_registration_request(frame: object) -> InboxRegistrationRequest:
    """Decode a zero-descriptor PICH payload."""
    reader = _request_reader(frame, magic=_PICH)
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    scope_id, reader = reader.take(_SCOPE_ID_BYTES)
    if not reader.done():
        raise InboxProtocolError("command inbox PICH has trailing bytes")
    return InboxRegistrationRequest(
        _identifier(route_id, size=_ROUTE_ID_BYTES, label="route ID"),
        _identifier(scope_id, size=_SCOPE_ID_BYTES, label="scope ID"),
    )


def encode_inbox_registration_reply(
    reply: InboxRegistrationChallenge | BrokerErrorCode,
) -> bytes:
    """Encode PICA success data or one native typed refusal."""
    prefix = _reply_prefix(_PICA, reply)
    if isinstance(reply, BrokerErrorCode):
        return _bounded_frame(prefix)
    return _bounded_frame(
        prefix
        + _identifier(reply.route_id, size=_ROUTE_ID_BYTES, label="route ID")
        + _identifier(reply.scope_id, size=_SCOPE_ID_BYTES, label="scope ID")
        + _identifier(reply.inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce")
        + _key(reply.selected_key, label="selected key")
        + _generation(reply.common_generation)
    )


def decode_inbox_registration_reply(frame: object) -> InboxRegistrationChallenge:
    """Decode PICA success and raise :class:`InboxRefusal` for a typed refusal."""
    reader = _reply_reader(frame, magic=_PICA)
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    scope_id, reader = reader.take(_SCOPE_ID_BYTES)
    inbox_nonce, reader = reader.take(_INBOX_NONCE_BYTES)
    size, reader = reader.u16()
    if size == 0 or size > _MAX_KEY_OR_PIN_BYTES:
        raise InboxProtocolError("command inbox selected key has an invalid length")
    selected_key, reader = reader.take(size)
    generation, reader = reader.u64()
    if not reader.done():
        raise InboxProtocolError("command inbox PICA has trailing bytes")
    return InboxRegistrationChallenge(
        _identifier(route_id, size=_ROUTE_ID_BYTES, label="route ID"),
        _identifier(scope_id, size=_SCOPE_ID_BYTES, label="scope ID"),
        _identifier(inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce"),
        _key(selected_key, label="selected key")[2:],
        int.from_bytes(_generation(generation), "big"),
    )


def encode_inbox_relay_query(query: InboxRelayQuery) -> bytes:
    """Encode PICQ without treating a route ID as relay authority."""
    return _bounded_frame(
        _PICQ + _identifier(query.route_id, size=_ROUTE_ID_BYTES, label="route ID")
    )


def decode_inbox_relay_query(frame: object) -> InboxRelayQuery:
    """Decode one zero-descriptor PICQ payload."""
    reader = _request_reader(frame, magic=_PICQ)
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    if not reader.done():
        raise InboxProtocolError("command inbox PICQ has trailing bytes")
    return InboxRelayQuery(
        _identifier(route_id, size=_ROUTE_ID_BYTES, label="route ID")
    )


def encode_inbox_relay_discovery_reply(
    reply: InboxRelayDiscovery | BrokerErrorCode,
) -> bytes:
    """Encode PICD discovery data or one native typed refusal."""
    prefix = _reply_prefix(_PICD, reply)
    if isinstance(reply, BrokerErrorCode):
        return _bounded_frame(prefix)
    return _bounded_frame(
        prefix
        + _identifier(reply.route_id, size=_ROUTE_ID_BYTES, label="route ID")
        + _identifier(reply.scope_id, size=_SCOPE_ID_BYTES, label="scope ID")
        + _identifier(reply.inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce")
        + _identifier(reply.relay_nonce, size=_INBOX_NONCE_BYTES, label="relay nonce")
        + _key(reply.selected_key, label="selected key")
        + _generation(reply.common_generation)
        + _field(
            reply.requester_broker_pin,
            maximum=_MAX_KEY_OR_PIN_BYTES,
            label="requester pin",
        )
        + _field(reply.seat_broker_pin, maximum=_MAX_KEY_OR_PIN_BYTES, label="seat pin")
    )


def decode_inbox_relay_discovery_reply(frame: object) -> InboxRelayDiscovery:
    """Decode PICD success and raise :class:`InboxRefusal` for a typed refusal."""
    reader = _reply_reader(frame, magic=_PICD)
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    scope_id, reader = reader.take(_SCOPE_ID_BYTES)
    inbox_nonce, reader = reader.take(_INBOX_NONCE_BYTES)
    relay_nonce, reader = reader.take(_INBOX_NONCE_BYTES)
    key_size, reader = reader.u16()
    if key_size == 0 or key_size > _MAX_KEY_OR_PIN_BYTES:
        raise InboxProtocolError("command inbox selected key has an invalid length")
    selected_key, reader = reader.take(key_size)
    generation, reader = reader.u64()
    requester_pin, reader = reader.field(
        maximum=_MAX_KEY_OR_PIN_BYTES, label="requester pin"
    )
    seat_pin, reader = reader.field(maximum=_MAX_KEY_OR_PIN_BYTES, label="seat pin")
    if not reader.done():
        raise InboxProtocolError("command inbox PICD has trailing bytes")
    return InboxRelayDiscovery(
        _identifier(route_id, size=_ROUTE_ID_BYTES, label="route ID"),
        _identifier(scope_id, size=_SCOPE_ID_BYTES, label="scope ID"),
        _identifier(inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce"),
        _identifier(relay_nonce, size=_INBOX_NONCE_BYTES, label="relay nonce"),
        _key(selected_key, label="selected key")[2:],
        int.from_bytes(_generation(generation), "big"),
        _field(requester_pin, maximum=_MAX_KEY_OR_PIN_BYTES, label="requester pin")[4:],
        _field(seat_pin, maximum=_MAX_KEY_OR_PIN_BYTES, label="seat pin")[4:],
    )


def encode_inbox_claim_submission(claim: InboxClaimSubmission) -> bytes:
    """Encode opaque PICS signed bytes; native code alone validates canonical SIC."""
    return _bounded_frame(
        _PICS
        + _field(claim.record, maximum=_MAX_SIC_RECORD_BYTES, label="SIC record")
        + _field(claim.signature, maximum=_MAX_FRAME_BYTES, label="SIC signature")
    )


def decode_inbox_claim_submission(frame: object) -> InboxClaimSubmission:
    """Decode opaque PICS fields without interpreting the signed SIC record."""
    reader = _request_reader(frame, magic=_PICS)
    record, reader = reader.field(maximum=_MAX_SIC_RECORD_BYTES, label="SIC record")
    signature, reader = reader.field(maximum=_MAX_FRAME_BYTES, label="SIC signature")
    if not reader.done():
        raise InboxProtocolError("command inbox PICS has trailing bytes")
    return InboxClaimSubmission(record, signature)


def encode_inbox_registration_verification(
    value: InboxRegistrationVerification,
) -> bytes:
    """Encode a PICV request for the exact held inbox challenge."""
    return _bounded_frame(
        _PICV
        + _identifier(value.route_id, size=_ROUTE_ID_BYTES, label="route ID")
        + _identifier(value.scope_id, size=_SCOPE_ID_BYTES, label="scope ID")
        + _identifier(value.inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce")
    )


def decode_inbox_registration_verification(
    frame: object,
) -> InboxRegistrationVerification:
    """Decode one zero-descriptor PICV request."""
    reader = _request_reader(frame, magic=_PICV)
    return _decode_verification(reader, label="PICV request")


def encode_inbox_registration_verification_reply(
    reply: InboxRegistrationVerification | BrokerErrorCode,
) -> bytes:
    """Encode a PICV success echo or one native typed refusal."""
    prefix = _reply_prefix(_PICV, reply)
    if isinstance(reply, BrokerErrorCode):
        return _bounded_frame(prefix)
    return _bounded_frame(
        prefix
        + _identifier(reply.route_id, size=_ROUTE_ID_BYTES, label="route ID")
        + _identifier(reply.scope_id, size=_SCOPE_ID_BYTES, label="scope ID")
        + _identifier(reply.inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce")
    )


def decode_inbox_registration_verification_reply(
    frame: object,
) -> InboxRegistrationVerification:
    """Decode PICV success and raise :class:`InboxRefusal` for a typed refusal."""
    reader = _reply_reader(frame, magic=_PICV)
    return _decode_verification(reader, label="PICV reply")


def _decode_verification(
    reader: _Reader, *, label: str
) -> InboxRegistrationVerification:
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    scope_id, reader = reader.take(_SCOPE_ID_BYTES)
    inbox_nonce, reader = reader.take(_INBOX_NONCE_BYTES)
    if not reader.done():
        raise InboxProtocolError(f"command inbox {label} has trailing bytes")
    return InboxRegistrationVerification(
        _identifier(route_id, size=_ROUTE_ID_BYTES, label="route ID"),
        _identifier(scope_id, size=_SCOPE_ID_BYTES, label="scope ID"),
        _identifier(inbox_nonce, size=_INBOX_NONCE_BYTES, label="inbox nonce"),
    )

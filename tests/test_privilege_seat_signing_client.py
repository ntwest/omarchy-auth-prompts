"""The seat signing client makes one bound request with no retry."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

import pytest
from privilege_protocol import PublicKey
from privilege_seat_signing_client import (
    SeatSigningClient,
    SeatSigningClientRefused,
    SeatSigningClientUnknown,
    UnixSeatSigningChannel,
)
from privilege_seat_signing_wire import (
    SeatSigningBootProofRequest,
    SeatSigningBootProofSuccess,
    SeatSigningError,
    SeatSigningOperation,
    SeatSigningRefusal,
    encode_seat_signing_response,
)
from privilege_seat_wire import (
    SeatBootProof,
    SeatFreshnessChallenge,
    SeatObservationContext,
    SignedSeatBootProof,
)


def _request() -> SeatSigningBootProofRequest:
    return SeatSigningBootProofRequest(b"target-challenge", b"target-signature")


def _proof() -> SignedSeatBootProof:
    return SignedSeatBootProof(
        proof=SeatBootProof(
            request_id=bytes(range(1, 17)),
            route_id=bytes(range(17, 33)),
            target_preflight_nonce=bytes(range(33, 65)),
            target_broker=PublicKey(b"target-broker"),
            target_route=PublicKey(b"target-route"),
            seat_broker=PublicKey(b"seat-broker"),
            seat_route=PublicKey(b"seat-route"),
            target_boot_identity=bytes(range(65, 97)),
            seat_boot_identity=bytes(range(97, 129)),
        ),
        signature=b"proof-signature",
    )


def _freshness() -> SeatFreshnessChallenge:
    return SeatFreshnessChallenge(
        context=SeatObservationContext(
            request_id=bytes(range(1, 17)),
            route_id=bytes(range(17, 33)),
            target_preflight_nonce=bytes(range(33, 65)),
            seat_broker=PublicKey(b"seat-broker"),
            seat_boot_identity=bytes(range(97, 129)),
        ),
        freshness_nonce=bytes(range(129, 161)),
        sequence=1,
    )


@dataclass
class _Channel:
    response: bytes
    calls: int = 0

    def exchange(self, message: bytes) -> bytes:
        self.calls += 1
        assert message.startswith(b"SSQ\x01")
        return self.response


def test_client_returns_only_matching_one_shot_success() -> None:
    expected = _proof()
    channel = _Channel(
        encode_seat_signing_response(SeatSigningBootProofSuccess(expected))
    )

    assert SeatSigningClient(channel=channel).boot_proof(_request()) == expected
    assert channel.calls == 1


def test_client_reports_refusal_without_retry() -> None:
    channel = _Channel(
        encode_seat_signing_response(
            SeatSigningRefusal(SeatSigningOperation.BOOT_PROOF, SeatSigningError.DENIED)
        )
    )

    with pytest.raises(SeatSigningClientRefused, match="denied"):
        SeatSigningClient(channel=channel).boot_proof(_request())

    assert channel.calls == 1


def test_client_keeps_malformed_and_wrong_operation_results_unknown() -> None:
    channel = _Channel(
        encode_seat_signing_response(SeatSigningBootProofSuccess(_proof()))
    )

    with pytest.raises(SeatSigningClientUnknown, match="bound response"):
        SeatSigningClient(channel=channel).observation(_freshness())

    assert channel.calls == 1


@dataclass
class _Socket:
    response: bytes
    credentials: bytes = struct.pack("3i", 123, 0, 0)
    credentials_after: bytes | None = None
    ancillary: list[tuple[int, int, bytes]] = field(default_factory=list)
    flags: int = 0
    sent: list[bytes] = field(default_factory=list)
    address: str | None = None
    closed: bool = False
    credential_reads: int = 0

    def settimeout(self, value: float | None, /) -> None:
        assert value == 1.0

    def connect(self, address: str, /) -> None:
        self.address = address

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        assert (level, option, buffer_size) == (
            socket.SOL_SOCKET,
            socket.SO_PEERCRED,
            struct.calcsize("3i"),
        )
        self.credential_reads += 1
        if self.credential_reads > 1 and self.credentials_after is not None:
            return self.credentials_after
        return self.credentials

    def send(self, data: bytes, /) -> int:
        self.sent.append(data)
        return len(data)

    def recvmsg(
        self, buffer_size: int, ancillary_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
        assert buffer_size == 65_537
        assert ancillary_size == 0
        return self.response, self.ancillary, self.flags, ""

    def close(self) -> None:
        self.closed = True


def test_fixed_unix_channel_requires_a_live_root_peer_and_clean_packet() -> None:
    response = encode_seat_signing_response(SeatSigningBootProofSuccess(_proof()))
    connected = _Socket(response)
    channel = UnixSeatSigningChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda pid: 44 if pid == 123 else None,
    )

    assert channel.exchange(b"SSQ\x01\x01") == response
    assert connected.address == "/run/omarchy-privilege-seat/signing.sock"
    assert connected.closed


def test_fixed_unix_channel_rejects_a_root_peer_change_during_exchange() -> None:
    response = encode_seat_signing_response(SeatSigningBootProofSuccess(_proof()))
    connected = _Socket(
        response,
        credentials_after=struct.pack("3i", 124, 0, 0),
    )
    channel = UnixSeatSigningChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda pid: 44 if pid == 123 else 45,
    )

    with pytest.raises(SeatSigningClientUnknown, match="changed during exchange"):
        channel.exchange(b"SSQ\x01\x01")

    assert connected.closed


@pytest.mark.parametrize(
    ("credentials", "ancillary", "flags"),
    [
        (struct.pack("3i", 123, 1000, 0), [], 0),
        (
            struct.pack("3i", 123, 0, 0),
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, b"x")],
            0,
        ),
        (struct.pack("3i", 123, 0, 0), [], socket.MSG_TRUNC),
    ],
)
def test_fixed_unix_channel_refuses_unsafe_peer_or_packet(
    credentials: bytes, ancillary: list[tuple[int, int, bytes]], flags: int
) -> None:
    connected = _Socket(
        b"SSA\x01\x01\xff\x02",
        credentials=credentials,
        ancillary=ancillary,
        flags=flags,
    )
    channel = UnixSeatSigningChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda _pid: 44,
    )

    with pytest.raises(SeatSigningClientUnknown):
        channel.exchange(b"SSQ\x01\x01")

    assert connected.closed

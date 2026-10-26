"""One scoped relay stream carrying origin admission before target preparation."""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from queue import Empty, Queue
from typing import TYPE_CHECKING

import pytest
from privilege_origin_relay_client import (
    OriginRelayClient,
    OriginRelayRefused,
    OriginRelayRoute,
    OriginRelayUncertainOutcome,
)
from privilege_origin_v2 import OriginProof
from privilege_origin_wire import (
    OriginRelayActivateRequest,
    OriginRelayActivateSuccess,
    OriginRelayErrorCode,
    OriginRelayOperation,
    OriginRelayPreflightSuccess,
    OriginRelayRefusal,
    decode_origin_relay_request,
    encode_origin_relay_response,
)
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_scoped_relay import (
    AuthenticationTurnLock,
    PrivilegeScopedRelayError,
    relay,
)
from privilege_target_client import (
    TargetExchangeClient,
    TargetExchangeRoute,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    TargetPrepareRequest,
    TargetPrepareSuccess,
    decode_target_exchange_request,
    encode_target_exchange_response,
)

if TYPE_CHECKING:
    from privilege_origin_wire import OriginRelayRequest
    from privilege_target_client import (
        TargetExchangeSignatureVerifier,
    )


ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
TARGET_NONCE = bytes(range(32, 64))
TARGET_BROKER = PublicKey(b"target-broker")
TARGET_IDENTITY = b"target-route"
REQUESTER_BROKER = PublicKey(b"requester-broker")


@dataclass(frozen=True, slots=True)
class _BrokerVisibleProcessIdentity:
    pid: int
    start_identity: int
    cgroup: bytes


def _broker_visible_process_identity() -> _BrokerVisibleProcessIdentity:
    stat = Path("/proc/self/stat").read_text(encoding="utf-8")
    _name, separator, following = stat.rpartition(") ")
    if not separator:
        raise AssertionError("test process has no Linux stat identity")
    fields = following.split()
    if len(fields) <= 19:
        raise AssertionError("test process Linux stat identity is truncated")
    return _BrokerVisibleProcessIdentity(
        pid=os.getpid(),
        start_identity=int(fields[19]),
        cgroup=Path("/proc/self/cgroup").read_bytes(),
    )


def _frame(packet: bytes) -> bytes:
    return len(packet).to_bytes(4, "big") + packet


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id", b"--user"),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"environment-policy-v1",
        output_machine=b"requester-broker",
        output_uid=1_000,
    )


def _invocation_record(invocation: Invocation) -> bytes:
    return b"".join(
        (
            b"PIV\x01",
            len(invocation.argv).to_bytes(4, "big"),
            *(
                len(argument).to_bytes(4, "big") + argument
                for argument in invocation.argv
            ),
            len(invocation.executable_path).to_bytes(4, "big")
            + invocation.executable_path,
            len(invocation.executable_identity).to_bytes(4, "big")
            + invocation.executable_identity,
            len(invocation.working_directory).to_bytes(4, "big")
            + invocation.working_directory,
            len(invocation.environment_policy).to_bytes(4, "big")
            + invocation.environment_policy,
            b"\0",
            len(invocation.output_machine).to_bytes(4, "big")
            + invocation.output_machine,
            invocation.output_uid.to_bytes(4, "big"),
        )
    )


INVOCATION_DIGEST = hashlib.sha256(_invocation_record(_invocation())).digest()


def _origin_record(proof: OriginProof) -> bytes:
    return b"".join(
        (
            b"POR\x01",
            proof.route_id,
            proof.request_id,
            proof.target_preflight_nonce,
            proof.caller_uid.to_bytes(8, "big"),
            proof.caller_pid.to_bytes(8, "big"),
            proof.caller_start_identity.to_bytes(8, "big"),
            len(proof.invocation_digest).to_bytes(4, "big"),
            proof.invocation_digest,
            len(proof.requester_broker.value).to_bytes(4, "big"),
            proof.requester_broker.value,
        )
    )


def _prepare(preflight: OriginRelayPreflightSuccess) -> TargetPrepareRequest:
    invocation = _invocation()
    proof = OriginProof(
        route_id=preflight.route_id,
        request_id=preflight.request_id,
        target_preflight_nonce=preflight.target_nonce,
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=INVOCATION_DIGEST,
        requester_broker=REQUESTER_BROKER,
    )
    return TargetPrepareRequest(
        invocation=invocation,
        attestation=proof,
        origin_record=_origin_record(proof),
        origin_signature=b"requester-origin-signature",
    )


def _challenge_for(request: TargetPrepareRequest) -> SignedTargetChallenge:
    proof = request.attestation
    challenge = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=proof.request_id,
        target_preflight_nonce=proof.target_preflight_nonce,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=proof.route_id,
        approval_deadline_ns=120_000_000_000,
        requester=proof.requester_broker.value,
        target=TARGET_IDENTITY,
        seat=b"seat-broker",
        attested_original_caller_uid=proof.caller_uid,
        attested_original_caller_pid=proof.caller_pid,
        attested_original_caller_start_identity=proof.caller_start_identity,
        execution_uid=0,
        selected_key=b"SHA256:0406",
        administrator_policy=b"administrator-policy-v1",
        origin_proof_binding=origin_proof_binding_digest(
            request.origin_record, request.origin_signature
        ),
        invocation=request.invocation,
    )
    return SignedTargetChallenge(
        challenge=challenge,
        frame=encode_challenge_v2(challenge),
        signature=b"target-challenge-signature",
        signer=TARGET_BROKER,
        origin_record=request.origin_record,
        origin_signature=request.origin_signature,
        origin_signer=proof.requester_broker,
    )


@dataclass(slots=True)
class _RelayReader:
    incoming: Queue[bytes | None] = field(default_factory=Queue)
    _buffer: bytes = b""

    def offer(self, frame: bytes) -> None:
        self.incoming.put(frame)

    def close(self) -> None:
        self.incoming.put(None)

    def read(self, maximum: int, /) -> bytes:
        while not self._buffer:
            item = self.incoming.get()
            if item is None:
                return b""
            self._buffer = item
        result = self._buffer[:maximum]
        self._buffer = self._buffer[maximum:]
        return result


@dataclass(slots=True)
class _RelayWriter:
    outgoing: Queue[bytes | OSError] = field(default_factory=Queue)

    def write(self, data: bytes, /) -> int:
        self.outgoing.put(data)
        return len(data)

    def flush(self) -> None:
        return None


@dataclass(slots=True)
class _PersistentRelayChannel:
    connector: _FixtureBroker
    reader: _RelayReader = field(default_factory=_RelayReader)
    writer: _RelayWriter = field(default_factory=_RelayWriter)
    relay_error: Exception | None = None
    _thread: threading.Thread = field(init=False)

    def __post_init__(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            relay(
                self.reader,
                self.writer,
                connect=self.connector.connect,
                acquire_turn=self.connector.acquire_turn,
            )
        except Exception as error:
            self.relay_error = error
            self.writer.outgoing.put(OSError("scoped relay stopped before replying"))

    def exchange(self, request: bytes) -> bytes:
        self.reader.offer(_frame(request))
        try:
            reply = self.writer.outgoing.get(timeout=1)
        except Empty as error:
            raise OSError("scoped relay did not reply") from error
        if isinstance(reply, OSError):
            raise reply
        size = int.from_bytes(reply[:4], "big")
        if len(reply) != size + 4:
            raise OSError("scoped relay wrote an invalid framed reply")
        return reply[4:]

    def close(self) -> None:
        self.reader.close()
        self._thread.join(timeout=1)
        if self._thread.is_alive():
            raise AssertionError("scoped relay remained alive after SSH EOF")


@dataclass(slots=True)
class _BrokerSocket:
    broker: _FixtureBroker
    identity: _BrokerVisibleProcessIdentity
    request: bytes | None = None
    close_count: int = 0

    def send(self, data: bytes, /) -> int:
        if self.request is not None:
            raise OSError("fixture broker received two requests on one socket")
        self.request = data
        return len(data)

    def sendmsg(
        self, buffers: list[bytes], ancillary: list[tuple[int, int, bytes]], /
    ) -> int:
        if self.request is not None or len(buffers) != 1 or len(ancillary) != 1:
            raise OSError("fixture broker received malformed turn attachment")
        level, control_type, descriptors = ancillary[0]
        if (
            level != socket.SOL_SOCKET
            or control_type != socket.SCM_RIGHTS
            or len(descriptors) != struct.calcsize("i")
        ):
            raise OSError("fixture broker received malformed turn attachment control")
        self.request = buffers[0]
        return len(self.request)

    def recvmsg(
        self, buffer_size: int, ancillary_buffer_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        del buffer_size, ancillary_buffer_size
        if self.request is None:
            raise OSError("fixture broker had no request")
        return self.broker.respond(self.identity, self.request), [], 0, object()

    def close(self) -> None:
        self.close_count += 1
        if self.broker.active_socket is self:
            self.broker.active_socket = None


@dataclass(slots=True)
class _FixtureBroker:
    allow_replayed_preflight: bool = False
    identities: list[_BrokerVisibleProcessIdentity] = field(default_factory=list)
    sockets: list[_BrokerSocket] = field(default_factory=list)
    requests: list[bytes] = field(default_factory=list)
    preflight_count: int = 0
    active_socket: _BrokerSocket | None = None

    def acquire_turn(self) -> AuthenticationTurnLock:
        descriptor, peer = os.pipe()
        os.close(peer)
        return AuthenticationTurnLock(descriptor)

    def connect(self) -> _BrokerSocket:
        if self.active_socket is not None:
            raise OSError("fixture broker is still serving its previous client")
        identity = _broker_visible_process_identity()
        self.identities.append(identity)
        socket = _BrokerSocket(broker=self, identity=identity)
        self.sockets.append(socket)
        self.active_socket = socket
        return socket

    def second_client_can_connect(self) -> bool:
        socket = self.connect()
        socket.close()
        return True

    def respond(self, identity: _BrokerVisibleProcessIdentity, packet: bytes) -> bytes:
        if not self.identities or identity != self.identities[0]:
            raise OSError("broker saw a different scoped relay process")
        self.requests.append(packet)
        if packet.startswith(b"TATQ\x01"):
            if packet != b"TATQ\x01" + REQUEST_ID + ROUTE_ID:
                raise OSError("fixture broker received a turn attachment for another job")
            return b"TATA\x01\0"
        if packet.startswith(b"PRAQ\x01"):
            return self._origin_response(decode_origin_relay_request(packet))
        try:
            request = decode_target_exchange_request(
                packet, TargetExchangePacketMetadata()
            )
        except TargetExchangeProtocolError as error:
            raise OSError("fixture broker received malformed PTX request") from error
        if not isinstance(request, TargetPrepareRequest):
            raise OSError("fixture broker received a non-prepare PTX request")
        if (
            request.attestation.route_id != ROUTE_ID
            or request.attestation.request_id != REQUEST_ID
            or request.attestation.target_preflight_nonce != TARGET_NONCE
            or request.attestation.invocation_digest != INVOCATION_DIGEST
        ):
            raise OSError(
                "fixture broker received PTX without its origin preflight binding"
            )
        return encode_target_exchange_response(
            TargetPrepareSuccess(challenge=_challenge_for(request))
        )

    def _origin_response(self, request: OriginRelayRequest) -> bytes:
        if isinstance(request, OriginRelayActivateRequest):
            return encode_origin_relay_response(OriginRelayActivateSuccess(ROUTE_ID))
        self.preflight_count += 1
        if self.preflight_count > 1 and not self.allow_replayed_preflight:
            return encode_origin_relay_response(
                OriginRelayRefusal(
                    operation=OriginRelayOperation.preflight,
                    code=OriginRelayErrorCode.denied,
                )
            )
        return encode_origin_relay_response(
            OriginRelayPreflightSuccess(
                request_id=REQUEST_ID,
                route_id=ROUTE_ID,
                target_nonce=TARGET_NONCE,
                target_boot_identity=b"target-boot",
                policy_generation=7,
                invocation_digest=INVOCATION_DIGEST,
            )
        )


@dataclass(slots=True)
class _Verifier:
    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        return (
            value.signer == broker_pin
            and value.challenge.route_id == route_id
            and value.challenge.request_id == request_id
        )

    def verify_result(self, value: object, **_: object) -> bool:
        del value
        return False


def _target_client(channel: _PersistentRelayChannel) -> TargetExchangeClient:
    verifier: TargetExchangeSignatureVerifier = _Verifier()
    return TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=ROUTE_ID,
            target_identity=TARGET_IDENTITY,
            requester_identity=REQUESTER_BROKER.value,
            target_broker_pin=TARGET_BROKER,
        ),
        channel=channel,
        verifier=verifier,
    )


def test_one_scoped_relay_stream_binds_origin_preflight_before_ptx_prepare() -> None:
    broker = _FixtureBroker()
    channel = _PersistentRelayChannel(connector=broker)
    origin = OriginRelayClient(
        route=OriginRelayRoute(route_id=ROUTE_ID), channel=channel
    )

    try:
        origin.activate()
        preflight = origin.preflight(
            request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST
        )
        challenge = _target_client(channel).prepare(_prepare(preflight))
    finally:
        channel.close()

    assert challenge.challenge.request_id == REQUEST_ID
    assert broker.requests[0].startswith(b"PRAQ\x01")
    assert broker.requests[1].startswith(b"PRAQ\x01")
    assert broker.requests[2].startswith(b"PTXQ\x01")
    assert broker.requests[3] == b"TATQ\x01" + REQUEST_ID + ROUTE_ID
    assert len(broker.identities) == 4
    assert len(set(broker.identities)) == 1
    assert all(socket.close_count == 1 for socket in broker.sockets)
    assert channel.relay_error is None


def test_replayed_origin_preflight_is_refused_on_the_same_scoped_relay_stream() -> None:
    broker = _FixtureBroker()
    channel = _PersistentRelayChannel(connector=broker)
    origin = OriginRelayClient(
        route=OriginRelayRoute(route_id=ROUTE_ID), channel=channel
    )

    try:
        origin.activate()
        origin.preflight(request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST)
        with pytest.raises(OriginRelayRefused) as refused:
            origin.preflight(request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST)
    finally:
        channel.close()

    assert refused.value.code is OriginRelayErrorCode.denied
    assert len(broker.identities) == 3
    assert len(set(broker.identities)) == 1
    assert all(socket.close_count == 1 for socket in broker.sockets)
    assert channel.relay_error is None


def test_origin_interleaving_after_ptx_is_refused_without_a_new_broker_socket() -> None:
    broker = _FixtureBroker()
    channel = _PersistentRelayChannel(connector=broker)
    origin = OriginRelayClient(
        route=OriginRelayRoute(route_id=ROUTE_ID), channel=channel
    )

    try:
        origin.activate()
        preflight = origin.preflight(
            request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST
        )
        _target_client(channel).prepare(_prepare(preflight))
        with pytest.raises(OriginRelayUncertainOutcome):
            origin.activate()
    finally:
        channel.close()

    assert len(broker.identities) == 4
    assert isinstance(channel.relay_error, PrivilegeScopedRelayError)
    assert all(socket.close_count == 1 for socket in broker.sockets)


def test_local_ptx_socket_releases_before_a_second_broker_client_arrives() -> None:
    broker = _FixtureBroker()
    channel = _PersistentRelayChannel(connector=broker)
    origin = OriginRelayClient(
        route=OriginRelayRoute(route_id=ROUTE_ID), channel=channel
    )

    try:
        origin.activate()
        preflight = origin.preflight(
            request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST
        )
        _target_client(channel).prepare(_prepare(preflight))
        time.sleep(1.05)
        assert broker.second_client_can_connect()
    finally:
        channel.close()

    assert broker.active_socket is None

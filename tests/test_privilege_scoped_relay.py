"""Persistent scoped-relay framing contracts without SSH or a root broker."""

from __future__ import annotations

import fcntl
import os
import socket
import stat
import struct
import threading
from dataclasses import dataclass, field
from importlib import import_module
from typing import TYPE_CHECKING, override

import pytest
from privilege_local_channel import BrokerSocketEndpoint, open_verified_broker_socket
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_protocol import Invocation, PublicKey
from privilege_requester_proof_wire import (
    RequesterProofRequest,
    RequesterProofSuccess,
    encode_origin_record,
    encode_requester_proof_request,
    encode_requester_proof_response,
    invocation_digest,
)
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbe,
    encode_target_admission_probe,
)
from privilege_target_exchange import (
    TargetAdmissionProbeSuccess,
    encode_target_exchange_response,
)

if TYPE_CHECKING:
    from pathlib import Path
    from types import ModuleType


_PTX_REQUEST_MAGIC = b"PTXQ\x01"
_PTX_RESPONSE_MAGIC = b"PTXA\x01"
_ORIGIN_REQUEST_MAGIC = b"PRAQ\x01"
_ORIGIN_RESPONSE_MAGIC = b"PRAA\x01"


@dataclass(slots=True)
class _Reader:
    chunks: list[bytes]

    def read(self, maximum: int) -> bytes:
        if not self.chunks:
            return b""
        value = self.chunks.pop(0)
        if len(value) > maximum:
            self.chunks.insert(0, value[maximum:])
            return value[:maximum]
        return value


@dataclass(slots=True)
class _Writer:
    writes: list[bytes] = field(default_factory=list)
    flushes: int = 0

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def flush(self) -> None:
        self.flushes += 1


@dataclass(slots=True)
class _Socket:
    replies: list[bytes]
    sent: list[bytes] = field(default_factory=list)
    close_count: int = 0

    def send(self, data: bytes) -> int:
        self.sent.append(data)
        return len(data)

    def recvmsg(
        self, maximum: int, ancillary_size: int
    ) -> tuple[bytes, list[object], int, object]:
        del maximum, ancillary_size
        return self.replies.pop(0), [], 0, None

    def close(self) -> None:
        self.close_count += 1


@dataclass(slots=True)
class _BrokenSocket(_Socket):
    @override
    def recvmsg(
        self, maximum: int, ancillary_size: int
    ) -> tuple[bytes, list[object], int, object]:
        del maximum, ancillary_size
        raise OSError("private broker connection ended")


def _module() -> ModuleType:
    return import_module("privilege_scoped_relay")


def _frame(packet: bytes) -> bytes:
    return len(packet).to_bytes(4, "big") + packet


def _request(operation: int) -> bytes:
    return _PTX_REQUEST_MAGIC + bytes((operation,)) + b"payload"


def _response(operation: int) -> bytes:
    return _PTX_RESPONSE_MAGIC + bytes((operation, 0)) + b"payload"


def _refusal(operation: int, error: int = 2) -> bytes:
    return _PTX_RESPONSE_MAGIC + bytes((operation, 0xFF, error))


def _freshness_success(operation: int, *, boot_size: int = 32) -> bytes:
    freshness = b"".join(
        (
            b"SOFQ\x01",
            b"r" * 16,
            b"t" * 16,
            b"n" * 32,
            (6).to_bytes(4, "big"),
            b"seat-k",
            boot_size.to_bytes(4, "big"),
            b"b" * 32,
            b"f" * 32,
            (1).to_bytes(8, "big"),
        )
    )
    return (
        _PTX_RESPONSE_MAGIC
        + bytes((operation, 0))
        + len(freshness).to_bytes(4, "big")
        + freshness
    )


def _origin_activate(route_id: bytes) -> bytes:
    return _ORIGIN_REQUEST_MAGIC + b"\0" + route_id


def _origin_preflight(request_id: bytes, digest: bytes) -> bytes:
    return _ORIGIN_REQUEST_MAGIC + b"\x01" + request_id + digest


def _origin_activate_success(route_id: bytes) -> bytes:
    return _ORIGIN_RESPONSE_MAGIC + b"\0\0" + route_id


def _origin_preflight_success(
    request_id: bytes, route_id: bytes, digest: bytes, *, boot_identity: bytes = b"boot"
) -> bytes:
    return b"".join(
        (
            _ORIGIN_RESPONSE_MAGIC,
            b"\x01\0",
            request_id,
            route_id,
            b"n" * 32,
            len(boot_identity).to_bytes(4, "big"),
            boot_identity,
            (7).to_bytes(8, "big"),
            digest,
        )
    )


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id",),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"environment-policy-v1",
        output_machine=b"requester",
        output_uid=1_000,
    )


def _proof_packet(
    request_id: bytes, route_id: bytes
) -> tuple[bytes, bytes, bytes]:
    invocation = _invocation()
    digest = invocation_digest(invocation)
    notice = OriginRelayPreflightSuccess(
        request_id=request_id,
        route_id=route_id,
        target_nonce=b"n" * 32,
        target_boot_identity=b"b" * 32,
        policy_generation=7,
        invocation_digest=digest,
    )
    request = RequesterProofRequest(notice=notice, invocation=invocation)
    proof = OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=notice.target_nonce,
        caller_uid=1_000,
        caller_pid=77,
        caller_start_identity=88,
        invocation_digest=digest,
        requester_broker=PublicKey(b"requester-broker"),
    )
    response = RequesterProofSuccess(
        proof=proof,
        sidecar=OriginProofSidecar(
            record=encode_origin_record(proof), signature=b"origin-signature"
        ),
    )
    return (
        encode_requester_proof_request(request),
        encode_requester_proof_response(response),
        digest,
    )


def _local_endpoint(tmp_path: Path) -> BrokerSocketEndpoint:
    runtime = tmp_path / "r"
    parent = runtime / "b"
    runtime.mkdir(mode=0o755)
    parent.mkdir(mode=0o750)
    runtime.chmod(0o755)
    parent.chmod(0o750)
    return BrokerSocketEndpoint.for_test(
        anchor=tmp_path,
        path=parent / "s",
        owner_uid=os.getuid(),
        group_gid=os.getgid(),
    )


def test_turn_lock_creates_a_missing_final_runtime_directory(tmp_path: Path) -> None:
    module = _module()
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    runtime.chmod(0o700)
    lock_path = runtime / "omarchy-auth-prompts" / "pkexec.lock"

    lock = module.acquire_authentication_turn_lock(lock_path, owner_uid=os.getuid())
    try:
        parent_details = os.lstat(lock_path.parent)
        lock_details = os.lstat(lock_path)
        assert stat.S_ISDIR(parent_details.st_mode)
        assert parent_details.st_uid == os.getuid()
        assert stat.S_IMODE(parent_details.st_mode) == 0o700
        assert stat.S_ISREG(lock_details.st_mode)
        assert lock_details.st_uid == os.getuid()
        assert stat.S_IMODE(lock_details.st_mode) == 0o600
    finally:
        lock.close()


def test_relay_does_not_open_a_broker_connection_for_clean_ssh_eof() -> None:
    module = _module()
    calls = 0

    def connect() -> _Socket:
        nonlocal calls
        calls += 1
        return _Socket(replies=[])

    module.relay(_Reader([]), _Writer(), connect=connect)

    assert calls == 0


def test_turn_attachment_transports_one_locked_ofd_over_a_real_seqpacket_socket(
    tmp_path: Path,
) -> None:
    module = _module()
    endpoint = _local_endpoint(tmp_path)
    lock_path = tmp_path / "pkexec.lock"
    lock_path.touch(mode=0o600)
    lock_path.chmod(0o600)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)
    received: list[bytes] = []
    received_descriptor: list[int] = []
    failure: list[BaseException] = []

    def serve() -> None:
        try:
            with listener.accept()[0] as peer:
                packet, ancillary, flags, _address = peer.recvmsg(
                    128, socket.CMSG_SPACE(struct.calcsize("i"))
                )
                if flags or len(ancillary) != 1:
                    raise AssertionError("turn attachment did not carry one complete control record")
                descriptors = [
                    value[0]
                    for _level, _kind, data in ancillary
                    for value in struct.iter_unpack(
                        "i", data[: len(data) - len(data) % struct.calcsize("i")]
                    )
                ]
                if len(descriptors) != 1:
                    raise AssertionError("turn attachment did not carry exactly one descriptor")
                received.append(packet)
                received_descriptor.append(descriptors[0])
                peer.sendall(b"TATA\x01\0")
        except BaseException as error:
            failure.append(error)

    server = threading.Thread(target=serve)
    server.start()
    lock = module.acquire_authentication_turn_lock(lock_path, owner_uid=os.getuid())
    try:
        module.attach_authentication_turn(
            b"q" * 16,
            b"r" * 16,
            lock,
            connect=lambda: open_verified_broker_socket(endpoint),
        )
        challenger = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(challenger, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(challenger)
    finally:
        lock.close()
        listener.close()
        server.join(timeout=3)
        for descriptor in received_descriptor:
            os.close(descriptor)

    assert not server.is_alive()
    assert failure == []
    assert received == [b"TATQ\x01" + b"q" * 16 + b"r" * 16]


@pytest.mark.parametrize("reply", [b"TATA\x01\0x", b"TATA\x01\xff\x7f", b"wrong"])
def test_turn_attachment_refuses_malformed_or_unknown_responses(
    tmp_path: Path, reply: bytes
) -> None:
    module = _module()
    endpoint = _local_endpoint(tmp_path)
    lock_path = tmp_path / "pkexec.lock"
    lock_path.touch(mode=0o600)
    lock_path.chmod(0o600)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)

    def serve() -> None:
        with listener.accept()[0] as peer:
            _packet, ancillary, _flags, _address = peer.recvmsg(
                128, socket.CMSG_SPACE(struct.calcsize("i"))
            )
            for _level, _kind, data in ancillary:
                for (descriptor,) in struct.iter_unpack(
                    "i", data[: len(data) - len(data) % struct.calcsize("i")]
                ):
                    os.close(descriptor)
            peer.sendall(reply)

    server = threading.Thread(target=serve)
    server.start()
    lock = module.acquire_authentication_turn_lock(lock_path, owner_uid=os.getuid())
    try:
        with pytest.raises(module.PrivilegeScopedRelayError):
            module.attach_authentication_turn(
                b"q" * 16,
                b"r" * 16,
                lock,
                connect=lambda: open_verified_broker_socket(endpoint),
            )
    finally:
        lock.close()
        listener.close()
        server.join(timeout=3)

    assert not server.is_alive()


def test_turn_attachment_refuses_a_response_descriptor(tmp_path: Path) -> None:
    module = _module()
    endpoint = _local_endpoint(tmp_path)
    lock_path = tmp_path / "pkexec.lock"
    lock_path.touch(mode=0o600)
    lock_path.chmod(0o600)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)

    def serve() -> None:
        with listener.accept()[0] as peer:
            _packet, ancillary, _flags, _address = peer.recvmsg(
                128, socket.CMSG_SPACE(struct.calcsize("i"))
            )
            for _level, _kind, data in ancillary:
                for (descriptor,) in struct.iter_unpack(
                    "i", data[: len(data) - len(data) % struct.calcsize("i")]
                ):
                    os.close(descriptor)
            read_end, write_end = os.pipe()
            try:
                peer.sendmsg(
                    [b"TATA\x01\0"],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", read_end))],
                )
            finally:
                os.close(read_end)
                os.close(write_end)

    server = threading.Thread(target=serve)
    server.start()
    lock = module.acquire_authentication_turn_lock(lock_path, owner_uid=os.getuid())
    try:
        with pytest.raises(module.PrivilegeScopedRelayError):
            module.attach_authentication_turn(
                b"q" * 16,
                b"r" * 16,
                lock,
                connect=lambda: open_verified_broker_socket(endpoint),
            )
    finally:
        lock.close()
        listener.close()
        server.join(timeout=3)

    assert not server.is_alive()


def test_turn_attachment_failure_prevents_prepare_response_forwarding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    target = _request(1)
    socket = _Socket(replies=[_response(1)])
    writer = _Writer()
    read_end, write_end = os.pipe()
    lock = module.AuthenticationTurnLock(read_end)

    def accept_target_response(_response: bytes, _operation: int) -> None:
        return None

    def prepared_identifiers(_response: bytes) -> tuple[bytes, bytes]:
        return b"q" * 16, b"r" * 16

    monkeypatch.setattr(module, "_validate_response", accept_target_response)
    monkeypatch.setattr(module, "_prepared_challenge_identifiers", prepared_identifiers)
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise module.PrivilegeScopedRelayError("control refused")

    monkeypatch.setattr(module, "attach_authentication_turn", refuse)
    try:
        with pytest.raises(module.PrivilegeScopedRelayError, match="control refused"):
            module.relay(
                _Reader([_frame(target)]),
                writer,
                connect=lambda: socket,
                acquire_turn=lambda: lock,
            )
    finally:
        os.close(write_end)

    assert socket.sent == [target]
    assert socket.close_count == 1
    assert writer.writes == []


def test_relay_releases_each_broker_socket_after_a_target_exchange_frame() -> None:
    module = _module()
    first = _request(1)
    second = _request(6)
    first_socket = _Socket(replies=[_refusal(1)])
    second_socket = _Socket(replies=[_freshness_success(6)])
    sockets = [first_socket, second_socket]
    writer = _Writer()
    calls = 0

    def connect() -> _Socket:
        nonlocal calls
        calls += 1
        return sockets.pop(0)

    module.relay(_Reader([_frame(first), _frame(second)]), writer, connect=connect)

    assert calls == 2
    assert sockets == []
    assert first_socket.sent == [first]
    assert first_socket.close_count == 1
    assert second_socket.sent == [second]
    assert second_socket.close_count == 1
    assert writer.writes == [_frame(_refusal(1)), _frame(_freshness_success(6))]
    assert writer.flushes == 2


def test_relay_reconnects_for_each_origin_and_target_exchange_frame() -> None:
    module = _module()
    route_id = b"r" * 16
    request_id = b"q" * 16
    digest = b"d" * 32
    activate = _origin_activate(route_id)
    preflight = _origin_preflight(request_id, digest)
    target = _request(1)
    activate_socket = _Socket(replies=[_origin_activate_success(route_id)])
    preflight_socket = _Socket(
        replies=[_origin_preflight_success(request_id, route_id, digest)]
    )
    target_socket = _Socket(replies=[_refusal(1)])
    sockets = [activate_socket, preflight_socket, target_socket]
    writer = _Writer()

    def connect() -> _Socket:
        return sockets.pop(0)

    module.relay(
        _Reader([_frame(activate), _frame(preflight), _frame(target)]),
        writer,
        connect=connect,
    )

    assert sockets == []
    assert activate_socket.sent == [activate]
    assert activate_socket.close_count == 1
    assert preflight_socket.sent == [preflight]
    assert preflight_socket.close_count == 1
    assert target_socket.sent == [target]
    assert target_socket.close_count == 1
    assert writer.writes == [
        _frame(_origin_activate_success(route_id)),
        _frame(_origin_preflight_success(request_id, route_id, digest)),
        _frame(_refusal(1)),
    ]


def test_relay_forwards_one_bound_requester_proof_before_target_prepare() -> None:
    module = _module()
    route_id = b"r" * 16
    request_id = b"q" * 16
    proof, proof_response, digest = _proof_packet(request_id, route_id)
    activate = _origin_activate(route_id)
    preflight = _origin_preflight(request_id, digest)
    prepare = _request(1)
    activate_socket = _Socket(replies=[_origin_activate_success(route_id)])
    preflight_socket = _Socket(
        replies=[
            _origin_preflight_success(
                request_id, route_id, digest, boot_identity=b"b" * 32
            )
        ]
    )
    proof_socket = _Socket(replies=[proof_response])
    prepare_socket = _Socket(replies=[_refusal(1)])
    sockets = [activate_socket, preflight_socket, proof_socket, prepare_socket]
    writer = _Writer()

    def connect() -> _Socket:
        return sockets.pop(0)

    module.relay(
        _Reader([_frame(activate), _frame(preflight), _frame(proof), _frame(prepare)]),
        writer,
        connect=connect,
    )

    assert sockets == []
    assert [socket.sent for socket in (activate_socket, preflight_socket, proof_socket, prepare_socket)] == [
        [activate],
        [preflight],
        [proof],
        [prepare],
    ]
    assert [socket.close_count for socket in (activate_socket, preflight_socket, proof_socket, prepare_socket)] == [
        1,
        1,
        1,
        1,
    ]
    assert writer.writes == [
        _frame(_origin_activate_success(route_id)),
        _frame(
            _origin_preflight_success(
                request_id, route_id, digest, boot_identity=b"b" * 32
            )
        ),
        _frame(proof_response),
        _frame(_refusal(1)),
    ]


def test_relay_refuses_malformed_requester_proof_before_contacting_broker() -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError, match="requester proof"):
        module.relay(
            _Reader([_frame(b"PRPQ\x01malformed")]),
            _Writer(),
            connect=lambda: socket,
        )

    assert socket.sent == []
    assert socket.close_count == 0


def test_relay_refuses_duplicate_or_after_prepare_requester_proof() -> None:
    module = _module()
    route_id = b"r" * 16
    request_id = b"q" * 16
    proof, proof_response, digest = _proof_packet(request_id, route_id)
    activate = _origin_activate(route_id)
    preflight = _origin_preflight(request_id, digest)
    activate_socket = _Socket(replies=[_origin_activate_success(route_id)])
    preflight_socket = _Socket(
        replies=[
            _origin_preflight_success(
                request_id, route_id, digest, boot_identity=b"b" * 32
            )
        ]
    )
    proof_socket = _Socket(replies=[proof_response])
    sockets = [activate_socket, preflight_socket, proof_socket]

    def connect() -> _Socket:
        return sockets.pop(0)

    with pytest.raises(module.PrivilegeScopedRelayError, match="requester proof"):
        module.relay(
            _Reader(
                [
                    _frame(activate),
                    _frame(preflight),
                    _frame(proof),
                    _frame(proof),
                ]
            ),
            _Writer(),
            connect=connect,
        )

    assert sockets == []
    assert proof_socket.sent == [proof]
    assert proof_socket.close_count == 1


def test_relay_refuses_requester_proof_after_a_target_exchange() -> None:
    module = _module()
    route_id = b"r" * 16
    request_id = b"q" * 16
    proof, _proof_response, _digest = _proof_packet(request_id, route_id)
    target_socket = _Socket(replies=[_refusal(1)])

    with pytest.raises(module.PrivilegeScopedRelayError, match="requester proof"):
        module.relay(
            _Reader([_frame(_request(1)), _frame(proof)]),
            _Writer(),
            connect=lambda: target_socket,
        )

    assert target_socket.sent == [_request(1)]
    assert target_socket.close_count == 1


def test_relay_uses_three_checked_seqpacket_connections_for_origin_then_prepare(
    tmp_path: Path,
) -> None:
    """The real local connector remains usable after both origin exchanges."""
    module = _module()
    endpoint = _local_endpoint(tmp_path)
    route_id = b"r" * 16
    request_id = b"q" * 16
    digest = b"d" * 32
    requests = [
        _origin_activate(route_id),
        _origin_preflight(request_id, digest),
        _request(1),
    ]
    replies = [
        _origin_activate_success(route_id),
        _origin_preflight_success(request_id, route_id, digest),
        _refusal(1),
    ]
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(len(requests))
    listener.settimeout(3)
    received: list[bytes] = []
    failure: list[BaseException] = []

    def serve() -> None:
        try:
            for reply in replies:
                with listener.accept()[0] as peer:
                    packet, ancillary, flags, _address = peer.recvmsg(65_536, 0)
                    if ancillary or flags:
                        raise AssertionError("relay sent malformed control data")
                    received.append(packet)
                    peer.sendall(reply)
        except BaseException as error:
            failure.append(error)

    server = threading.Thread(target=serve)
    server.start()
    writer = _Writer()
    try:
        module.relay(
            _Reader([*(_frame(request) for request in requests)]),
            writer,
            connect=lambda: open_verified_broker_socket(endpoint),
        )
    finally:
        listener.close()
        server.join(timeout=4)

    assert not server.is_alive()
    assert failure == []
    assert received == requests
    assert writer.writes == [*(_frame(reply) for reply in replies)]


def test_relay_forwards_a_matching_origin_refusal_and_closes_its_socket() -> None:
    module = _module()
    activate = _origin_activate(b"r" * 16)
    response = _ORIGIN_RESPONSE_MAGIC + b"\0\xff\x02"
    socket = _Socket(replies=[response])
    writer = _Writer()

    module.relay(_Reader([_frame(activate)]), writer, connect=lambda: socket)

    assert socket.sent == [activate]
    assert socket.close_count == 1
    assert writer.writes == [_frame(response)]


def test_relay_refuses_malformed_origin_before_contacting_broker() -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(
            _Reader([_frame(_ORIGIN_REQUEST_MAGIC + b"\0")]),
            _Writer(),
            connect=lambda: socket,
        )

    assert socket.sent == []
    assert socket.close_count == 0


def test_relay_refuses_an_origin_reply_for_another_operation() -> None:
    module = _module()
    activate = _origin_activate(b"r" * 16)
    socket = _Socket(
        replies=[_origin_preflight_success(b"q" * 16, b"r" * 16, b"d" * 32)]
    )
    writer = _Writer()

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(activate)]), writer, connect=lambda: socket)

    assert socket.sent == [activate]
    assert socket.close_count == 1
    assert writer.writes == []


def test_relay_refuses_origin_after_starting_a_target_exchange() -> None:
    module = _module()
    target = _request(1)
    origin = _origin_activate(b"r" * 16)
    target_socket = _Socket(replies=[_refusal(1)])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(
            _Reader([_frame(target), _frame(origin)]),
            _Writer(),
            connect=lambda: target_socket,
        )

    assert target_socket.sent == [target]
    assert target_socket.close_count == 1


@pytest.mark.parametrize("operation", [0, 255])
def test_relay_refuses_non_target_exchange_operations_before_contacting_broker(
    operation: int,
) -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(
            _Reader([_frame(_request(operation))]), _Writer(), connect=lambda: socket
        )

    assert socket.sent == []
    assert socket.close_count == 0


def test_relay_passes_admission_probe_refusal_through_scoped_broker() -> None:
    module = _module()
    request = _request(7)
    response = _refusal(7)
    socket = _Socket(replies=[response])
    writer = _Writer()

    module.relay(_Reader([_frame(request)]), writer, connect=lambda: socket)

    assert socket.sent == [request]
    assert socket.close_count == 1
    assert writer.writes == [_frame(response)]


def test_relay_passes_canonical_admission_probe_success_unchanged() -> None:
    module = _module()
    request = _request(7)
    probe = TargetAdmissionProbe(
        request_id=b"r" * 16,
        route_id=b"t" * 16,
        seat_nonce=b"n" * 32,
        challenge_digest=b"d" * 32,
        target_boot_identity=b"b" * 32,
        remaining_lifetime_ns=1_000_000_000,
    )
    response = encode_target_exchange_response(
        TargetAdmissionProbeSuccess(
            probe=SignedTargetAdmissionProbe(
                probe=probe,
                record=encode_target_admission_probe(probe),
                signature=b"detached-target-signature",
                signer=PublicKey(b"target-broker"),
            )
        )
    )
    socket = _Socket(replies=[response])
    writer = _Writer()

    module.relay(_Reader([_frame(request)]), writer, connect=lambda: socket)

    assert socket.sent == [request]
    assert socket.close_count == 1
    assert writer.writes == [_frame(response)]


def test_relay_refuses_malformed_admission_probe_success() -> None:
    module = _module()
    request = _request(7)
    socket = _Socket(replies=[_response(7)])
    writer = _Writer()

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(request)]), writer, connect=lambda: socket)

    assert socket.sent == [request]
    assert socket.close_count == 1
    assert writer.writes == []


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"PTXQ",
        b"PRPC\x01\x01",
        _PTX_REQUEST_MAGIC,
    ],
)
def test_relay_refuses_malformed_target_exchange_frame(frame: bytes) -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(frame)]), _Writer(), connect=lambda: socket)

    assert socket.sent == []


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"PTXA\x01",
        b"PRPS\x01\x01\x00",
        _response(2),
        _response(1),
        _PTX_RESPONSE_MAGIC + bytes((1, 0x7F)),
        _PTX_RESPONSE_MAGIC + bytes((1, 0xFF, 7)),
        _PTX_RESPONSE_MAGIC + bytes((1, 0xFF, 2, 0)),
        _PTX_RESPONSE_MAGIC + bytes((6, 0)) + (4).to_bytes(4, "big") + b"SOFQ",
    ],
)
def test_relay_refuses_truncated_wrong_magic_or_wrong_operation_reply(
    reply: bytes,
) -> None:
    module = _module()
    request = _request(1)
    socket = _Socket(replies=[reply])
    writer = _Writer()

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(request)]), writer, connect=lambda: socket)

    assert socket.sent == [request]
    assert writer.writes == []
    assert socket.close_count == 1


def test_relay_refuses_noncanonical_matching_seat_freshness_success() -> None:
    module = _module()
    malformed = _freshness_success(6)[:-1] + b"\0"
    socket = _Socket(replies=[malformed])
    writer = _Writer()

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(_request(6))]), writer, connect=lambda: socket)

    assert socket.sent == [_request(6)]
    assert writer.writes == []
    assert socket.close_count == 1


def test_relay_refuses_seat_freshness_with_noncanonical_boot_identity_blob() -> None:
    module = _module()
    malformed = _freshness_success(6, boot_size=31)
    socket = _Socket(replies=[malformed])
    writer = _Writer()

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(_request(6))]), writer, connect=lambda: socket)

    assert socket.sent == [_request(6)]
    assert writer.writes == []
    assert socket.close_count == 1


def test_relay_refuses_partial_header_or_body_without_contacting_broker() -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([b"\x00\x00\x00"]), _Writer(), connect=lambda: socket)
    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(
            _Reader([b"\x00\x00\x00\x09PTXQ"]), _Writer(), connect=lambda: socket
        )

    assert socket.sent == []


def test_relay_does_not_reconnect_after_broker_failure() -> None:
    module = _module()
    socket = _Socket(replies=[])
    calls = 0

    def connect() -> _Socket:
        nonlocal calls
        calls += 1
        return socket

    with pytest.raises(IndexError):
        module.relay(_Reader([_frame(_request(1))]), _Writer(), connect=connect)

    assert calls == 1
    assert socket.sent == [_request(1)]
    assert socket.close_count == 1


def test_main_sanitizes_a_local_broker_failure(
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    socket = _BrokenSocket(replies=[])

    assert (
        module.main(
            reader=_Reader([_frame(_request(1))]),
            writer=_Writer(),
            connect=lambda: socket,
        )
        == 1
    )
    assert capsys.readouterr().err == "privilege-scoped-relay: request refused\n"

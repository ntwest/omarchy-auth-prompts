"""Checked local transport for the phase-one interactive scope packets."""

from __future__ import annotations

import os
import select
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest
from privilege_inbox_wire import (
    InboxRegistrationChallenge,
    InboxRegistrationRequest,
    InboxRegistrationVerification,
    encode_inbox_registration_reply,
    encode_inbox_registration_request,
    encode_inbox_registration_verification,
    encode_inbox_registration_verification_reply,
)
from privilege_local_channel import MAX_PACKET_BYTES, BrokerSocketEndpoint
from privilege_scope_client import (
    InboxVerificationStatus,
    InteractiveScopeClient,
    InteractiveScopeProtocolError,
    InteractiveScopeRefusal,
    InteractiveScopeSession,
    InteractiveScopeUnknownOutcome,
)
from privilege_scope_launch import (
    InteractiveExitKind,
    InteractiveLaunchPrepared,
    InteractiveLaunchRequest,
    InteractiveTopology,
    encode_interactive_acknowledgement,
    encode_interactive_exit_query,
    encode_interactive_launch,
)
from privilege_ssh import LocalRuntimeInspector

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from privilege_ssh import ProcessEntry

_ROUTE: Final = bytes(range(16))
_SCOPE: Final = bytes(range(16, 32))
_NONCE: Final = bytes(range(32, 64))
_CMSG_INT_BYTES: Final = struct.calcsize("i")


@dataclass(slots=True)
class _Server:
    listener: socket.socket
    thread: threading.Thread
    received: list[bytes]
    received_fds: list[int]
    failure: BaseException | None = None

    def stop(self) -> None:
        self.thread.join(timeout=3.0)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("fixture broker did not finish")
        if self.failure is not None:
            raise self.failure


@pytest.fixture
def endpoint(tmp_path_factory: pytest.TempPathFactory) -> BrokerSocketEndpoint:
    anchor = tmp_path_factory.mktemp("scope")
    runtime = anchor / "run"
    parent = runtime / "omarchy-privilege-broker"
    runtime.mkdir(mode=0o755)
    parent.mkdir(mode=0o750)
    runtime.chmod(0o755)
    parent.chmod(0o750)
    return BrokerSocketEndpoint.for_test(
        anchor=anchor,
        path=parent / "broker.sock",
        owner_uid=os.getuid(),
        group_gid=os.getgid(),
    )


@pytest.fixture
def child_identity() -> Generator[tuple[subprocess.Popen[bytes], int, ProcessEntry]]:
    child = subprocess.Popen(
        ["/usr/bin/sleep", "30"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pidfd = os.pidfd_open(child.pid)
    identity = LocalRuntimeInspector().inspect_process(child.pid)
    assert identity is not None
    assert identity.uid == 1000
    try:
        yield child, pidfd, identity
    finally:
        os.close(pidfd)
        child.terminate()
        child.wait(timeout=3.0)


def _request() -> InteractiveLaunchRequest:
    return InteractiveLaunchRequest(
        route_id=_ROUTE,
        topology=InteractiveTopology.PTY,
        argv=(b"/bin/sh",),
        cwd=b"/",
        environment=(b"TERM=xterm",),
    )


def _prepared(identity: ProcessEntry, *, suffix: bytes = b"") -> bytes:
    return b"".join(
        (
            b"PILA\x01\0",
            _ROUTE,
            _SCOPE,
            _NONCE,
            (1000).to_bytes(4, "big"),
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            (120_000_000_000).to_bytes(8, "big"),
            suffix,
        )
    )


def _release(identity: ProcessEntry) -> bytes:
    return b"".join(
        (
            b"PILR\x01\0",
            _ROUTE,
            _SCOPE,
            _NONCE,
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
        )
    )


def _exit(identity: ProcessEntry, tag: int, code: int | None = None) -> bytes:
    result = b"".join(
        (
            b"PILX\x01\0",
            _ROUTE,
            _SCOPE,
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            bytes((tag,)),
        )
    )
    return result if code is None else result + bytes((code,))


def _close_fds(ancillary: list[tuple[int, int, bytes]]) -> list[int]:
    values: list[int] = []
    for level, control_type, payload in ancillary:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            continue
        usable = len(payload) - (len(payload) % _CMSG_INT_BYTES)
        values.extend(item[0] for item in struct.iter_unpack("i", payload[:usable]))
    for descriptor in values:
        os.close(descriptor)
    return values


def _serve(
    endpoint: BrokerSocketEndpoint,
    action: Callable[[socket.socket, _Server], None],
) -> _Server:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)
    received: list[bytes] = []
    received_fds: list[int] = []

    def run() -> None:
        try:
            with listener.accept()[0] as peer:
                packet, ancillary, flags, _address = peer.recvmsg(
                    MAX_PACKET_BYTES,
                    socket.CMSG_SPACE(3 * _CMSG_INT_BYTES),
                )
                if flags:
                    raise AssertionError("fixture broker received a truncated request")
                received.append(packet)
                received_fds.extend(_close_fds(ancillary))
                action(peer, server)
        except BaseException as error:
            server.failure = error

    server = _Server(
        listener=listener,
        thread=threading.Thread(target=run),
        received=received,
        received_fds=received_fds,
    )
    server.thread.start()
    return server


def _descriptor_count() -> int:
    return len(tuple(Path("/proc/self/fd").iterdir()))


def test_prepare_holds_then_release_and_query_use_one_verified_socket(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity
    prepared_sent = threading.Event()
    acknowledgement_seen = threading.Event()

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        prepared_sent.set()
        acknowledgement = peer.recv(MAX_PACKET_BYTES)
        acknowledgement_seen.set()
        assert acknowledgement == encode_interactive_acknowledgement(session.prepared)
        peer.sendall(_release(identity))
        assert peer.recv(MAX_PACKET_BYTES) == encode_interactive_exit_query(
            session.prepared
        )
        peer.sendall(_exit(identity, 1, 42))

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        assert prepared_sent.wait(1.0)
        assert not acknowledgement_seen.is_set()
        assert session.prepared.route_id == _ROUTE
        session.release()
        result = session.query_exit()
        assert result.kind is InteractiveExitKind.EXITED
        assert result.code == 42
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()


def test_prepare_inbox_verifies_the_held_scope_before_pilk(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity
    challenge = InboxRegistrationChallenge(
        route_id=_ROUTE,
        scope_id=_SCOPE,
        inbox_nonce=b"i" * 32,
        selected_key=b"\x04\x07",
        common_generation=9,
    )
    verified = InboxRegistrationVerification(
        route_id=challenge.route_id,
        scope_id=challenge.scope_id,
        inbox_nonce=challenge.inbox_nonce,
    )

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(MAX_PACKET_BYTES) == encode_inbox_registration_request(
            InboxRegistrationRequest(_ROUTE, _SCOPE)
        )
        peer.sendall(encode_inbox_registration_reply(challenge))
        assert peer.recv(MAX_PACKET_BYTES) == encode_inbox_registration_verification(
            verified
        )
        peer.sendall(encode_inbox_registration_verification_reply(verified))
        assert peer.recv(MAX_PACKET_BYTES) == encode_interactive_acknowledgement(
            session.prepared
        )
        peer.sendall(_release(identity))

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare_inbox(
            _request(), stdio_fds=(slave,)
        )
        assert session.inbox_challenge == challenge
        assert session.inbox_registration == challenge
        session.release()
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()


def test_prepare_inbox_polls_only_picv_until_native_registration_is_ready(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """A transient native registration delay must not create another held scope."""
    _child, pidfd, identity = child_identity
    challenge = InboxRegistrationChallenge(
        route_id=_ROUTE,
        scope_id=_SCOPE,
        inbox_nonce=b"i" * 32,
        selected_key=b"\x04\x07",
        common_generation=9,
    )
    verification = InboxRegistrationVerification(_ROUTE, _SCOPE, challenge.inbox_nonce)
    received: list[bytes] = []

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        received.append(peer.recv(MAX_PACKET_BYTES))
        peer.sendall(encode_inbox_registration_reply(challenge))
        for response in (
            b"PICV\x01\x01\x05",
            b"PICV\x01\x01\x05",
            encode_inbox_registration_verification_reply(verification),
        ):
            received.append(peer.recv(MAX_PACKET_BYTES))
            peer.sendall(response)
        received.append(peer.recv(MAX_PACKET_BYTES))
        peer.sendall(_release(identity))

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare_inbox(
            _request(), stdio_fds=(slave,)
        )
        session.release()
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()
    assert received == [
        encode_inbox_registration_request(InboxRegistrationRequest(_ROUTE, _SCOPE)),
        encode_inbox_registration_verification(verification),
        encode_inbox_registration_verification(verification),
        encode_inbox_registration_verification(verification),
        encode_interactive_acknowledgement(session.prepared),
    ]


def test_pending_picv_retains_one_held_socket_without_permitting_release(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Only typed ``unavailable`` preserves the held session for the next PICV poll."""
    _child, pidfd, identity = child_identity
    challenge = InboxRegistrationChallenge(
        route_id=_ROUTE,
        scope_id=_SCOPE,
        inbox_nonce=b"i" * 32,
        selected_key=b"\x04\x07",
        common_generation=9,
    )

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(MAX_PACKET_BYTES) == encode_inbox_registration_request(
            InboxRegistrationRequest(_ROUTE, _SCOPE)
        )
        peer.sendall(encode_inbox_registration_reply(challenge))
        assert peer.recv(MAX_PACKET_BYTES) == encode_inbox_registration_verification(
            InboxRegistrationVerification(_ROUTE, _SCOPE, challenge.inbox_nonce)
        )
        peer.sendall(b"PICV\x01\x01\x05")
        peer.settimeout(1.0)
        assert peer.recv(1) == b""

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        session.begin_inbox_registration()
        assert session.verify_inbox_registration() is InboxVerificationStatus.PENDING
        with pytest.raises(
            InteractiveScopeProtocolError, match="verification is required"
        ):
            session.release()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()


def test_inbox_fd_smuggling_closes_the_held_session_before_release(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity
    challenge = InboxRegistrationChallenge(
        route_id=_ROUTE,
        scope_id=_SCOPE,
        inbox_nonce=b"i" * 32,
        selected_key=b"\x04\x07",
        common_generation=9,
    )
    leaked = os.open(os.devnull, os.O_RDONLY)

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(MAX_PACKET_BYTES) == encode_inbox_registration_request(
            InboxRegistrationRequest(_ROUTE, _SCOPE)
        )
        peer.sendmsg(
            [encode_inbox_registration_reply(challenge)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", leaked))],
        )

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        with pytest.raises(InteractiveScopeUnknownOutcome, match="inbox registration"):
            InteractiveScopeClient.for_test(endpoint).prepare_inbox(
                _request(), stdio_fds=(slave,)
            )
    finally:
        os.close(leaked)
        os.close(master)
        os.close(slave)
    server.stop()
    assert server.received == [encode_interactive_launch(_request())]
    assert len(server.received_fds) == 1


def test_prepare_rejects_bad_preparation_without_acknowledging_and_closes_pidfd(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity
    observed: list[bytes] = []

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.settimeout(1.0)
        peer.sendmsg(
            [_prepared(identity, suffix=b"trailing")],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        observed.append(peer.recv(1))

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    baseline = _descriptor_count()
    try:
        with pytest.raises(InteractiveScopeUnknownOutcome, match="preparation"):
            InteractiveScopeClient.for_test(endpoint).prepare(
                _request(), stdio_fds=(slave,)
            )
        server.stop()
        assert _descriptor_count() == baseline - 1
    finally:
        os.close(master)
        os.close(slave)
    assert observed == [b""]


def test_prepare_preserves_only_a_well_formed_native_refusal(
    endpoint: BrokerSocketEndpoint,
) -> None:
    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendall(b"PILA\x01\x01\x02")

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        with pytest.raises(InteractiveScopeRefusal) as refusal:
            InteractiveScopeClient.for_test(endpoint).prepare(
                _request(), stdio_fds=(slave,)
            )
    finally:
        os.close(master)
        os.close(slave)
    server.stop()
    assert refusal.value.code.value == "denied"


def test_prepare_rejects_a_pidfd_that_does_not_bind_the_prepared_process(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, _pidfd, identity = child_identity
    other = subprocess.Popen(
        ["/usr/bin/sleep", "30"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    other_pidfd = os.pidfd_open(other.pid)

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", other_pidfd))],
        )

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        with pytest.raises(InteractiveScopeUnknownOutcome, match="preparation"):
            InteractiveScopeClient.for_test(endpoint).prepare(
                _request(), stdio_fds=(slave,)
            )
    finally:
        os.close(master)
        os.close(slave)
        os.close(other_pidfd)
        other.terminate()
        other.wait(timeout=3.0)
    server.stop()


@pytest.mark.parametrize("count", [2, 3])
def test_prepare_closes_every_pidfd_when_preparation_has_the_wrong_count(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
    count: int,
) -> None:
    _child, pidfd, identity = child_identity

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                    struct.pack(f"{count}i", *((pidfd,) * count)),
                )
            ],
        )

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    baseline = _descriptor_count()
    try:
        with pytest.raises(InteractiveScopeUnknownOutcome, match="preparation"):
            InteractiveScopeClient.for_test(endpoint).prepare(
                _request(), stdio_fds=(slave,)
            )
        server.stop()
        assert _descriptor_count() == baseline - 1
    finally:
        os.close(master)
        os.close(slave)


def test_prepare_closes_received_pidfd_before_rejecting_truncated_reply(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, _identity = child_identity

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [b"x" * (MAX_PACKET_BYTES + 1)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    baseline = _descriptor_count()
    try:
        with pytest.raises(InteractiveScopeUnknownOutcome, match="preparation"):
            InteractiveScopeClient.for_test(endpoint).prepare(
                _request(), stdio_fds=(slave,)
            )
        server.stop()
        assert _descriptor_count() == baseline - 1
    finally:
        os.close(master)
        os.close(slave)


def test_release_disconnect_after_ack_is_unknown_and_does_not_retry(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity
    acknowledgements: list[bytes] = []

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        acknowledgements.append(peer.recv(MAX_PACKET_BYTES))

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        with pytest.raises(InteractiveScopeUnknownOutcome, match="release"):
            session.release()
        with pytest.raises(InteractiveScopeProtocolError, match="not available"):
            session.query_exit()
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()
    assert acknowledgements == [encode_interactive_acknowledgement(session.prepared)]


def test_release_refusal_is_preserved_only_without_control_data(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(MAX_PACKET_BYTES)
        peer.sendall(b"PILR\x01\x01\x02")

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        with pytest.raises(InteractiveScopeRefusal) as refusal:
            session.release()
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()
    assert refusal.value.code.value == "denied"


def test_query_requires_confirmed_release_and_exact_native_process_binding(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(MAX_PACKET_BYTES)
        peer.sendall(_release(identity))
        assert peer.recv(MAX_PACKET_BYTES) == encode_interactive_exit_query(
            session.prepared
        )
        peer.sendall(
            _exit(identity, 0).replace(
                identity.pid.to_bytes(4, "big"), b"\0\0\0\x01", 1
            )
        )

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        with pytest.raises(InteractiveScopeProtocolError, match="not available"):
            session.query_exit()
        session.release()
        with pytest.raises(InteractiveScopeUnknownOutcome, match="exit"):
            session.query_exit()
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()


def test_close_is_idempotent_and_never_closes_borrowed_stdio(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    _child, pidfd, identity = child_identity
    closed = threading.Event()

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(1) == b""
        closed.set()

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        session.close()
        session.close()
        assert os.fstat(slave)
        assert closed.wait(1.0)
    finally:
        os.close(master)
        os.close(slave)
    server.stop()


def test_pending_exit_query_is_nonblocking_and_restores_the_socket_timeout(
    endpoint: BrokerSocketEndpoint,
    child_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """A delayed PILX must not stall the descriptor relay behind the client socket."""
    _child, pidfd, identity = child_identity
    query_seen = threading.Event()
    send_reply = threading.Event()

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_prepared(identity)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
        )
        assert peer.recv(MAX_PACKET_BYTES)
        peer.sendall(_release(identity))
        assert peer.recv(MAX_PACKET_BYTES) == encode_interactive_exit_query(
            session.prepared
        )
        query_seen.set()
        assert send_reply.wait(1.0)
        peer.sendall(_exit(identity, 1, 42))
        assert peer.recv(MAX_PACKET_BYTES) == encode_interactive_exit_query(
            session.prepared
        )
        time.sleep(0.02)
        peer.sendall(_exit(identity, 1, 7))

    server = _serve(endpoint, action)
    master, slave = os.openpty()
    try:
        session = InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=(slave,)
        )
        session.release()
        session.begin_exit_query()
        assert query_seen.wait(1.0)
        with pytest.raises(InteractiveScopeProtocolError, match="already pending"):
            session.query_exit()
        started = time.monotonic()
        assert session.poll_exit_query() is None
        assert time.monotonic() - started < 0.1
        assert session.exit_query_fileno >= 0
        send_reply.set()
        poller = select.poll()
        poller.register(session.exit_query_fileno, select.POLLIN)
        assert poller.poll(1_000)
        result = session.poll_exit_query()
        assert result is not None
        assert result.kind is InteractiveExitKind.EXITED
        assert result.code == 42
        started = time.monotonic()
        blocking_result = session.query_exit()
        assert time.monotonic() - started >= 0.02
        assert blocking_result.code == 7
        session.close()
    finally:
        os.close(master)
        os.close(slave)
    server.stop()


def test_begin_exit_query_does_not_block_when_the_owned_socket_send_queue_is_full() -> (
    None
):
    """Setting nonblocking mode after PILQ would wait for the socket timeout here."""
    client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4_096)
    client.settimeout(0.2)
    prepared = InteractiveLaunchPrepared(
        route_id=_ROUTE,
        scope_id=_SCOPE,
        acknowledgement_nonce=_NONCE,
        launcher_pid=1001,
        launcher_start_identity=2,
        remaining_lifetime_ns=1_000_000_000,
    )
    pidfd = os.open(os.devnull, os.O_RDONLY)
    session = InteractiveScopeSession(client=client, pidfd=pidfd, prepared=prepared)
    release_seen = threading.Event()
    close_peer = threading.Event()

    def release() -> None:
        assert peer.recv(MAX_PACKET_BYTES) == encode_interactive_acknowledgement(
            prepared
        )
        peer.sendall(
            b"PILR\x01\0"
            + _ROUTE
            + _SCOPE
            + _NONCE
            + (1001).to_bytes(4, "big")
            + (2).to_bytes(8, "big")
        )
        release_seen.set()
        assert close_peer.wait(1.0)
        peer.close()

    thread = threading.Thread(target=release)
    thread.start()
    try:
        session.release()
        assert release_seen.wait(1.0)
        client.setblocking(False)
        for _ in range(1_000):
            try:
                client.send(b"x" * 1_024)
            except BlockingIOError:
                break
        else:
            raise AssertionError("fixture did not fill the owned seqpacket send queue")
        client.settimeout(0.2)
        started = time.monotonic()
        with pytest.raises(InteractiveScopeUnknownOutcome, match="exit"):
            session.begin_exit_query()
        assert time.monotonic() - started < 0.05
    finally:
        close_peer.set()
        thread.join(timeout=1.0)
        if thread.is_alive():
            raise AssertionError("fixture peer did not finish")


@pytest.mark.parametrize("stdio_fds", [(), (3, 3), (-1,), (True,)])
def test_prepare_rejects_invalid_stdio_before_connecting(
    stdio_fds: tuple[int, ...],
) -> None:
    endpoint = BrokerSocketEndpoint.for_test(
        anchor=Path("/"),
        path=Path("/missing/broker.sock"),
        owner_uid=os.getuid(),
        group_gid=os.getgid(),
    )
    with pytest.raises(InteractiveScopeProtocolError, match="stdio"):
        InteractiveScopeClient.for_test(endpoint).prepare(
            _request(), stdio_fds=stdio_fds
        )

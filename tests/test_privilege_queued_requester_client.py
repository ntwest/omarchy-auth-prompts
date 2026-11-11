"""Original-requester submission and receipt-query transport contracts."""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_queued_requester_client
import pytest
from privilege_direct_queued_wire import DirectQueuedRefusal, QueuedCommandMode
from privilege_local_channel import BrokerSocketEndpoint
from privilege_protocol import Invocation
from privilege_queued_requester_client import (
    QueuedRequesterClient,
    QueuedRequesterClientError,
    QueuedRequesterUnknownOutcome,
)
from privilege_queued_requester_wire import (
    QueryQueuedCommandRequest,
    QueueCommandReceipt,
    QueuedCommandStatus,
    QueuedCommandTerminal,
    decode_query_queued_command_request,
    decode_queue_command_request,
    encode_query_queued_command_reply,
    encode_queue_command_reply,
)
from privilege_requester_proof_wire import encode_invocation_record
from privilege_route_client import BrokerErrorCode

if TYPE_CHECKING:
    from collections.abc import Callable

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
TICKET = bytes(range(33, 65))


@dataclass(slots=True)
class _Server:
    listener: socket.socket
    requests: list[bytes] = field(default_factory=list)
    descriptors: list[int] = field(default_factory=list)
    failure: BaseException | None = None
    thread: threading.Thread | None = None

    def stop(self) -> None:
        if self.thread is None:
            raise AssertionError("test server was not started")
        self.thread.join(timeout=3)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("test broker did not finish")
        if self.failure is not None:
            raise self.failure


@pytest.fixture
def endpoint(tmp_path_factory: pytest.TempPathFactory) -> BrokerSocketEndpoint:
    anchor = tmp_path_factory.mktemp("q")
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


def _receipt(invocation: Invocation) -> QueueCommandReceipt:
    return QueueCommandReceipt(
        request_id=REQUEST_ID,
        ticket=TICKET,
        route_id=ROUTE_ID,
        invocation_digest=hashlib.sha256(encode_invocation_record(invocation)).digest(),
        mode=QueuedCommandMode.direct,
    )


def _serve_once(
    endpoint: BrokerSocketEndpoint, action: Callable[[_Server, socket.socket], None]
) -> _Server:
    if endpoint.path.exists():
        endpoint.path.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)
    server = _Server(listener=listener)

    def run() -> None:
        try:
            with listener.accept()[0] as peer:
                request, ancillary, flags, _address = peer.recvmsg(
                    65_536, socket.CMSG_SPACE(8)
                )
                if flags:
                    raise AssertionError("request unexpectedly truncated")
                server.requests.append(request)
                for level, kind, data in ancillary:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        server.descriptors.extend(
                            descriptor
                            for (descriptor,) in struct.iter_unpack("i", data)
                        )
                action(server, peer)
        except BaseException as error:
            server.failure = error

    server.thread = threading.Thread(target=run)
    server.thread.start()
    return server


def _open_descriptor_count() -> int:
    return len(list(Path("/proc/self/fd").iterdir()))


def _forbid_broker_socket(_endpoint: BrokerSocketEndpoint) -> socket.socket:
    raise AssertionError("a consumed submission opened another broker socket")


def test_submit_passes_exact_two_borrowed_writer_descriptors_and_keeps_them_open(
    endpoint: BrokerSocketEndpoint,
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    receipt = _receipt(invocation)
    server: _Server | None = None

    def reply(server: _Server, peer: socket.socket) -> None:
        request = decode_queue_command_request(server.requests[0])
        assert request.route_id == ROUTE_ID
        assert request.invocation == invocation
        assert request.mode is QueuedCommandMode.direct
        assert len(server.descriptors) == 2
        os.write(server.descriptors[0], b"out")
        os.write(server.descriptors[1], b"err")
        peer.sendall(encode_queue_command_reply(receipt))

    try:
        server = _serve_once(endpoint, reply)
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)

        assert (
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
            == receipt
        )
        server.stop()
        assert os.read(stdout_read, 3) == b"out"
        assert os.read(stderr_read, 3) == b"err"
        os.fstat(stdout_write)
        os.fstat(stderr_write)
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_is_one_shot_after_refusal_loss_or_success(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    server: _Server | None = None
    try:
        server = _serve_once(
            endpoint,
            lambda _server, peer: peer.sendall(
                encode_queue_command_reply(BrokerErrorCode.denied)
            ),
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        with pytest.raises(DirectQueuedRefusal):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        monkeypatch.setattr(
            privilege_queued_requester_client,
            "open_verified_broker_socket",
            _forbid_broker_socket,
        )
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_accepted_submit_never_sends_a_second_packet(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    server: _Server | None = None
    try:
        server = _serve_once(
            endpoint,
            lambda _server, peer: peer.sendall(
                encode_queue_command_reply(_receipt(invocation))
            ),
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        assert client.submit(
            invocation, stdout_fd=stdout_write, stderr_fd=stderr_write
        ) == _receipt(invocation)
        server.stop()
        monkeypatch.setattr(
            privilege_queued_requester_client,
            "open_verified_broker_socket",
            _forbid_broker_socket,
        )
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        assert len(server.requests) == 1
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_loss_or_receipt_mismatch_never_allows_a_second_submission(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    server: _Server | None = None
    try:
        server = _serve_once(endpoint, lambda _server, _peer: None)
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        with pytest.raises(QueuedRequesterUnknownOutcome):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        monkeypatch.setattr(
            privilege_queued_requester_client,
            "open_verified_broker_socket",
            _forbid_broker_socket,
        )
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_rejects_a_receipt_that_changes_bound_request_facts(
    endpoint: BrokerSocketEndpoint,
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    server: _Server | None = None
    try:
        server = _serve_once(
            endpoint,
            lambda _server, peer: peer.sendall(
                encode_queue_command_reply(
                    QueueCommandReceipt(
                        request_id=REQUEST_ID,
                        ticket=TICKET,
                        route_id=bytes(range(65, 81)),
                        invocation_digest=_receipt(invocation).invocation_digest,
                        mode=QueuedCommandMode.direct,
                    )
                )
            ),
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        with pytest.raises(QueuedRequesterUnknownOutcome, match="bindings"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_closes_reply_descriptors_before_rejecting_control_data(
    endpoint: BrokerSocketEndpoint,
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    reply_descriptor = os.open(os.devnull, os.O_RDONLY)
    server: _Server | None = None
    try:

        def reply_with_descriptor(_server: _Server, peer: socket.socket) -> None:
            peer.sendmsg(
                [encode_queue_command_reply(_receipt(invocation))],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        struct.pack("i", reply_descriptor),
                    )
                ],
            )

        server = _serve_once(endpoint, reply_with_descriptor)
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        descriptor_count = len(list(Path("/proc/self/fd").iterdir()))
        with pytest.raises(QueuedRequesterUnknownOutcome, match="bound receipt"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        for descriptor in server.descriptors:
            os.close(descriptor)
        server.descriptors.clear()
        assert len(list(Path("/proc/self/fd").iterdir())) == descriptor_count - 1
    finally:
        for descriptor in (
            stdout_read,
            stdout_write,
            stderr_read,
            stderr_write,
            reply_descriptor,
        ):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_rejects_a_truncated_reply_without_sending_again(
    endpoint: BrokerSocketEndpoint,
) -> None:
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    server: _Server | None = None
    try:
        server = _serve_once(
            endpoint, lambda _server, peer: peer.sendall(b"x" * 65_537)
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        with pytest.raises(QueuedRequesterUnknownOutcome, match="bound receipt"):
            client.submit(_invocation(), stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(_invocation(), stdout_fd=stdout_write, stderr_fd=stderr_write)
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_rejects_control_truncation_without_replay_and_keeps_borrowed_descriptors(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    descriptor_count = _open_descriptor_count()
    reply_descriptors = [os.open(os.devnull, os.O_RDONLY) for _ in range(5)]
    server: _Server | None = None
    try:

        def send_truncated_control(_server: _Server, peer: socket.socket) -> None:
            peer.sendmsg(
                [encode_queue_command_reply(_receipt(invocation))],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        struct.pack(f"{len(reply_descriptors)}i", *reply_descriptors),
                    )
                ],
            )

        server = _serve_once(endpoint, send_truncated_control)
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        with pytest.raises(QueuedRequesterUnknownOutcome, match="bound receipt"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        for descriptor in server.descriptors:
            os.close(descriptor)
        server.descriptors.clear()
        for descriptor in reply_descriptors:
            os.close(descriptor)
        reply_descriptors.clear()
        assert _open_descriptor_count() == descriptor_count
        monkeypatch.setattr(
            privilege_queued_requester_client,
            "open_verified_broker_socket",
            _forbid_broker_socket,
        )
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        os.fstat(stdout_write)
        os.fstat(stderr_write)
    finally:
        for descriptor in (
            stdout_read,
            stdout_write,
            stderr_read,
            stderr_write,
            *reply_descriptors,
        ):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_submit_rejects_onward_and_bad_descriptors_before_transport(
    endpoint: BrokerSocketEndpoint,
) -> None:
    client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(QueuedRequesterClientError):
            client.submit(_invocation(), stdout_fd=write_fd, stderr_fd=write_fd)
        with pytest.raises(QueuedRequesterClientError):
            client.submit(_invocation(), stdout_fd=read_fd, stderr_fd=write_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_query_uses_accepted_receipt_binds_route_and_preserves_receipt_after_loss(
    endpoint: BrokerSocketEndpoint,
) -> None:
    invocation = _invocation()
    receipt = _receipt(invocation)
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    submit_server: _Server | None = None
    query_server: _Server | None = None
    try:
        submit_server = _serve_once(
            endpoint,
            lambda _server, peer: peer.sendall(encode_queue_command_reply(receipt)),
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        submit_server.stop()

        query_server = _serve_once(endpoint, lambda _server, _peer: None)
        with pytest.raises(QueuedRequesterUnknownOutcome):
            client.query()
        query_server.stop()

        def reply_wrong_request(server: _Server, peer: socket.socket) -> None:
            assert decode_query_queued_command_request(
                server.requests[0]
            ) == QueryQueuedCommandRequest(
                request_id=REQUEST_ID,
                ticket=TICKET,
                route_id=ROUTE_ID,
            )
            peer.sendall(
                encode_query_queued_command_reply(
                    QueuedCommandTerminal(
                        request_id=bytes(range(65, 81)),
                        route_id=ROUTE_ID,
                        status=QueuedCommandStatus.pending,
                    )
                )
            )

        query_server = _serve_once(endpoint, reply_wrong_request)
        with pytest.raises(QueuedRequesterUnknownOutcome):
            client.query()
        query_server.stop()

        def reply_wrong_route(server: _Server, peer: socket.socket) -> None:
            assert decode_query_queued_command_request(
                server.requests[0]
            ) == QueryQueuedCommandRequest(
                request_id=REQUEST_ID,
                ticket=TICKET,
                route_id=ROUTE_ID,
            )
            peer.sendall(
                encode_query_queued_command_reply(
                    QueuedCommandTerminal(
                        request_id=REQUEST_ID,
                        route_id=bytes(range(81, 97)),
                        status=QueuedCommandStatus.pending,
                    )
                )
            )

        query_server = _serve_once(endpoint, reply_wrong_route)
        with pytest.raises(QueuedRequesterUnknownOutcome):
            client.query()
        query_server.stop()

        terminal = QueuedCommandTerminal(
            request_id=REQUEST_ID,
            route_id=ROUTE_ID,
            status=QueuedCommandStatus.committed,
        )

        def reply_query(server: _Server, peer: socket.socket) -> None:
            assert decode_query_queued_command_request(
                server.requests[0]
            ) == QueryQueuedCommandRequest(
                request_id=REQUEST_ID,
                ticket=TICKET,
                route_id=ROUTE_ID,
            )
            assert server.descriptors == []
            peer.sendall(encode_query_queued_command_reply(terminal))

        query_server = _serve_once(endpoint, reply_query)
        assert client.query() == terminal
        query_server.stop()
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        for server in (submit_server, query_server):
            if server is not None:
                for descriptor in server.descriptors:
                    os.close(descriptor)


def test_client_rejects_forked_process_before_any_exchange(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
    original_getpid = os.getpid
    monkeypatch.setattr(
        "privilege_queued_requester_client.os.getpid", lambda: original_getpid() + 1
    )

    with pytest.raises(QueuedRequesterClientError, match="fork"):
        client.query()


def test_forked_client_refuses_submit_and_query_before_transport(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    invocation = _invocation()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    server: _Server | None = None
    try:
        server = _serve_once(
            endpoint,
            lambda _server, peer: peer.sendall(
                encode_queue_command_reply(_receipt(invocation))
            ),
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        server.stop()
        original_getpid = os.getpid
        monkeypatch.setattr(
            "privilege_queued_requester_client.os.getpid", lambda: original_getpid() + 1
        )
        with pytest.raises(QueuedRequesterClientError, match="fork"):
            client.submit(invocation, stdout_fd=stdout_write, stderr_fd=stderr_write)
        with pytest.raises(QueuedRequesterClientError, match="fork"):
            client.query()
        assert len(server.requests) == 1
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)
        if server is not None:
            for descriptor in server.descriptors:
                os.close(descriptor)


def test_short_send_and_keyboard_interrupt_consume_submission_without_closing_borrowed_descriptors(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _ShortSendSocket:
        def __enter__(self) -> _ShortSendSocket:
            return self

        def __exit__(self, _kind: object, _value: object, _traceback: object) -> None:
            return None

        def sendmsg(
            self, buffers: list[bytes], ancillary: list[tuple[int, int, bytes]]
        ) -> int:
            assert len(buffers) == 1
            assert len(ancillary) == 1
            return len(buffers[0]) - 1

    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    try:

        def open_short_socket(_endpoint: BrokerSocketEndpoint) -> _ShortSendSocket:
            return _ShortSendSocket()

        monkeypatch.setattr(
            privilege_queued_requester_client,
            "open_verified_broker_socket",
            open_short_socket,
        )
        client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
        with pytest.raises(QueuedRequesterUnknownOutcome, match="bound receipt"):
            client.submit(_invocation(), stdout_fd=stdout_write, stderr_fd=stderr_write)
        monkeypatch.setattr(
            privilege_queued_requester_client,
            "open_verified_broker_socket",
            _forbid_broker_socket,
        )
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            client.submit(_invocation(), stdout_fd=stdout_write, stderr_fd=stderr_write)
        os.fstat(stdout_write)
        os.fstat(stderr_write)

        interrupting = QueuedRequesterClient.for_test(
            route_id=ROUTE_ID, endpoint=endpoint
        )

        def interrupt(_packet: bytes, _first: int, _second: int) -> bytes:
            raise KeyboardInterrupt

        monkeypatch.setattr(interrupting, "_exchange_with_descriptors", interrupt)
        with pytest.raises(KeyboardInterrupt):
            interrupting.submit(
                _invocation(), stdout_fd=stdout_write, stderr_fd=stderr_write
            )

        def forbid_exchange(_packet: bytes, _first: int, _second: int) -> bytes:
            raise AssertionError("a consumed interrupting submission exchanged again")

        monkeypatch.setattr(
            interrupting,
            "_exchange_with_descriptors",
            forbid_exchange,
        )
        with pytest.raises(QueuedRequesterUnknownOutcome, match="already consumed"):
            interrupting.submit(
                _invocation(), stdout_fd=stdout_write, stderr_fd=stderr_write
            )
        os.fstat(stdout_write)
        os.fstat(stderr_write)
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            os.close(descriptor)


def _accepted_client(
    endpoint: BrokerSocketEndpoint,
) -> tuple[QueuedRequesterClient, list[int]]:
    invocation = _invocation()
    descriptors = list(os.pipe()) + list(os.pipe())
    server = _serve_once(
        endpoint,
        lambda _server, peer: peer.sendall(
            encode_queue_command_reply(_receipt(invocation))
        ),
    )
    client = QueuedRequesterClient.for_test(route_id=ROUTE_ID, endpoint=endpoint)
    try:
        client.submit(invocation, stdout_fd=descriptors[1], stderr_fd=descriptors[3])
        server.stop()
    except BaseException:
        for descriptor in descriptors + server.descriptors:
            os.close(descriptor)
        raise
    return client, descriptors + server.descriptors


def test_original_owner_readiness_retains_exact_receipt(
    endpoint: BrokerSocketEndpoint,
) -> None:
    import privilege_queued_requester_wire as wire

    client, descriptors = _accepted_client(endpoint)
    value = wire.QueuedCommandReadiness(
        REQUEST_ID, ROUTE_ID, wire.QueuedCommandPhase.prepared, 100_000
    )
    server = _serve_once(
        endpoint,
        lambda _server, peer: peer.sendall(wire.encode_queued_readiness_reply(value)),
    )
    try:
        assert client.readiness() == value
        server.stop()
        assert server.requests == [b"PIRT\x01" + REQUEST_ID + TICKET + ROUTE_ID]
        assert not server.descriptors
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def test_lost_turn_reply_sends_no_confirmation_and_is_never_retried(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    import privilege_scoped_relay

    client, descriptors = _accepted_client(endpoint)
    lock = privilege_scoped_relay.AuthenticationTurnLock(os.dup(descriptors[0]))
    attachments: list[bytes] = []

    def lose_reply(
        request_id: bytes, _route_id: bytes, _lock: object, **_options: object
    ) -> None:
        attachments.append(request_id)
        raise privilege_scoped_relay.PrivilegeScopedRelayError("reply lost")

    def forbid_confirmation(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("lost TATA reached PITA exchange")

    monkeypatch.setattr(
        privilege_scoped_relay, "attach_authentication_turn", lose_reply
    )
    monkeypatch.setattr(
        privilege_queued_requester_client, "LocalBrokerChannel", forbid_confirmation
    )
    try:
        with pytest.raises(QueuedRequesterUnknownOutcome):
            client.attach_turn(lock)
        with pytest.raises(QueuedRequesterUnknownOutcome):
            client.attach_turn(lock)
        assert attachments == [REQUEST_ID]
    finally:
        lock.close()
        for descriptor in descriptors:
            os.close(descriptor)

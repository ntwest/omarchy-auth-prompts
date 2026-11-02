"""Local root-broker SOCK_SEQPACKET transport tests without a live broker."""

from __future__ import annotations

import os
import socket
import stat
import struct
import threading
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_local_channel
import pytest
from privilege_local_channel import (
    BrokerSocketEndpoint,
    LocalBrokerChannel,
    LocalBrokerChannelError,
)

if TYPE_CHECKING:
    from collections.abc import Callable


MAX_FRAME_BYTES = 65_536


def _open_descriptor_count() -> int:
    return sum(1 for _ in Path("/proc/self/fd").iterdir())


@dataclass(slots=True)
class _Server:
    listener: socket.socket
    received: list[bytes]
    thread: threading.Thread
    failure: BaseException | None = None

    def stop(self) -> None:
        self.thread.join(timeout=3)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("test broker did not finish")
        if self.failure is not None:
            raise self.failure


@pytest.fixture
def endpoint(tmp_path_factory: pytest.TempPathFactory) -> BrokerSocketEndpoint:
    # AF_UNIX paths have a small fixed limit; pytest node names can exceed it under xdist.
    anchor = tmp_path_factory.mktemp("b")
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


def _serve_once(
    endpoint: BrokerSocketEndpoint,
    action: Callable[[socket.socket], None],
) -> _Server:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)
    received: list[bytes] = []

    def run() -> None:
        try:
            with listener.accept()[0] as peer:
                packet, ancillary, flags, _ = peer.recvmsg(MAX_FRAME_BYTES + 1, 0)
                if ancillary or flags:
                    raise AssertionError("test client packet was malformed")
                received.append(packet)
                action(peer)
        except BaseException as error:
            server.failure = error

    server = _Server(
        listener=listener, received=received, thread=threading.Thread(target=run)
    )
    server.thread.start()
    return server


def test_exchange_uses_one_fresh_seqpacket_connection_and_exact_reply(
    endpoint: BrokerSocketEndpoint,
) -> None:
    request = b"PRPC\x01\x03"
    reply = b"PRPS\x01\x03\x00\x00\x00\x01\x00"
    server = _serve_once(endpoint, lambda peer: peer.sendall(reply))

    result = LocalBrokerChannel(endpoint=endpoint).exchange(request)

    server.stop()
    assert result == reply
    assert server.received == [request]


def test_exchange_runs_the_local_barrier_after_send_and_before_receiving_reply(
    endpoint: BrokerSocketEndpoint,
) -> None:
    """A real seqpacket peer cannot release its reply before the client barrier completes."""
    received = threading.Event()
    barrier_complete = threading.Event()
    events: list[str] = []

    def reply_after_barrier(peer: socket.socket) -> None:
        received.set()
        assert barrier_complete.wait(timeout=1)
        events.append("reply")
        peer.sendall(b"reply")

    server = _serve_once(endpoint, reply_after_barrier)

    def before_receive() -> None:
        assert received.wait(timeout=1)
        events.append("barrier")
        barrier_complete.set()

    assert (
        LocalBrokerChannel(endpoint=endpoint).exchange(
            b"request", before_receive=before_receive
        )
        == b"reply"
    )

    server.stop()
    assert events == ["barrier", "reply"]


def test_exchange_closes_its_socket_when_the_local_barrier_raises(
    endpoint: BrokerSocketEndpoint,
) -> None:
    """A barrier failure leaves no reusable client connection or pending response read."""
    observed_eof = threading.Event()

    def observe_close(peer: socket.socket) -> None:
        peer.settimeout(1)
        assert peer.recv(1) == b""
        observed_eof.set()

    server = _serve_once(endpoint, observe_close)

    def before_receive() -> None:
        raise RuntimeError("barrier failed")

    with pytest.raises(RuntimeError, match="barrier failed"):
        LocalBrokerChannel(endpoint=endpoint).exchange(
            b"request", before_receive=before_receive
        )

    server.stop()
    assert observed_eof.is_set()


def test_exchange_refuses_a_socket_parent_with_group_write(
    endpoint: BrokerSocketEndpoint,
) -> None:
    endpoint.path.parent.chmod(0o770)

    with pytest.raises(LocalBrokerChannelError, match="directory"):
        LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")


def test_exchange_refuses_a_symlinked_socket(
    endpoint: BrokerSocketEndpoint, tmp_path: Path
) -> None:
    target = tmp_path / "other.sock"
    target.touch()
    endpoint.path.symlink_to(target)

    with pytest.raises(LocalBrokerChannelError, match="socket"):
        LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")


def test_exchange_refuses_a_symlinked_runtime_parent(
    endpoint: BrokerSocketEndpoint, tmp_path: Path
) -> None:
    replacement = tmp_path / "replacement"
    replacement.mkdir(mode=0o755)
    replacement.chmod(0o755)
    endpoint.path.parent.rmdir()
    endpoint.path.parent.symlink_to(replacement, target_is_directory=True)

    with pytest.raises(LocalBrokerChannelError, match="directory"):
        LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")


def test_open_parent_uses_search_only_handles_without_relaxing_checks(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "search-only"
    parent.mkdir(mode=0o700)
    endpoint = BrokerSocketEndpoint(
        anchor=tmp_path,
        path=parent / "broker.sock",
        owner_uid=os.getuid(),
        group_gid=os.getgid(),
        parent_mode=0o111,
        socket_mode=0o660,
    )
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        listener.bind(os.fspath(endpoint.path))
        endpoint.path.chmod(0o660)
        listener.listen(1)
        parent.chmod(0o111)
        read_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        with pytest.raises(PermissionError):
            os.open(parent, read_flags)

        with (
            privilege_local_channel.open_verified_broker_socket(endpoint) as client,
            listener.accept()[0] as peer,
        ):
            assert peer.getsockname() == os.fspath(endpoint.path)
            assert client.getpeername() == os.fspath(endpoint.path)

        with pytest.raises(LocalBrokerChannelError, match="ownership"):
            privilege_local_channel.open_verified_broker_socket(
                replace(endpoint, owner_uid=endpoint.owner_uid + 1)
            )
        with pytest.raises(LocalBrokerChannelError, match="enrolled mode"):
            privilege_local_channel.open_verified_broker_socket(
                replace(endpoint, parent_mode=0o750)
            )
        linked = tmp_path / "linked"
        linked.symlink_to(parent, target_is_directory=True)
        with pytest.raises(LocalBrokerChannelError, match="directory"):
            privilege_local_channel.open_verified_broker_socket(
                replace(endpoint, path=linked / "broker.sock")
            )
    finally:
        parent.chmod(0o700)
        listener.close()


def test_exchange_refuses_truncated_reply(endpoint: BrokerSocketEndpoint) -> None:
    server = _serve_once(
        endpoint, lambda peer: peer.sendall(b"x" * (MAX_FRAME_BYTES + 1))
    )

    with pytest.raises(LocalBrokerChannelError, match="truncated"):
        LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")

    server.stop()


def test_exchange_refuses_control_data_in_reply(endpoint: BrokerSocketEndpoint) -> None:
    descriptor = os.open(os.devnull, os.O_RDONLY)

    def send_control(peer: socket.socket) -> None:
        peer.sendmsg(
            [b"reply"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", descriptor))],
        )

    descriptor_count_before = _open_descriptor_count()
    try:
        server = _serve_once(endpoint, send_control)
        with pytest.raises(LocalBrokerChannelError, match="control"):
            LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")
        server.stop()
        assert _open_descriptor_count() == descriptor_count_before
    finally:
        os.close(descriptor)


def test_exchange_closes_control_descriptors_before_rejecting_a_truncated_reply(
    endpoint: BrokerSocketEndpoint,
) -> None:
    descriptor = os.open(os.devnull, os.O_RDONLY)

    def send_truncated_control(peer: socket.socket) -> None:
        peer.sendmsg(
            [b"x" * (MAX_FRAME_BYTES + 1)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", descriptor))],
        )

    descriptor_count_before = _open_descriptor_count()
    try:
        server = _serve_once(endpoint, send_truncated_control)
        with pytest.raises(LocalBrokerChannelError, match="truncated"):
            LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")
        server.stop()
        assert _open_descriptor_count() == descriptor_count_before
    finally:
        os.close(descriptor)


def test_exchange_closes_delivered_descriptors_before_rejecting_truncated_control_data(
    endpoint: BrokerSocketEndpoint,
) -> None:
    descriptors = [os.open(os.devnull, os.O_RDONLY) for _ in range(5)]

    def send_truncated_control(peer: socket.socket) -> None:
        peer.sendmsg(
            [b"reply"],
            [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                    struct.pack(f"{len(descriptors)}i", *descriptors),
                ),
            ],
        )

    descriptor_count_before = _open_descriptor_count()
    try:
        server = _serve_once(endpoint, send_truncated_control)
        with pytest.raises(LocalBrokerChannelError, match="control data was truncated"):
            LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")
        server.stop()
        assert _open_descriptor_count() == descriptor_count_before
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def test_exchange_refuses_late_close_without_retry(
    endpoint: BrokerSocketEndpoint,
) -> None:
    server = _serve_once(endpoint, lambda _peer: None)

    with pytest.raises(LocalBrokerChannelError, match="closed"):
        LocalBrokerChannel(endpoint=endpoint).exchange(b"PRPC\x01\x03")

    server.stop()
    assert server.received == [b"PRPC\x01\x03"]


def test_channel_opens_one_connection_for_each_explicit_exchange(
    endpoint: BrokerSocketEndpoint,
) -> None:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(2)
    received: list[bytes] = []

    def run() -> None:
        for _ in range(2):
            with listener.accept()[0] as peer:
                packet, _ancillary, _flags, _address = peer.recvmsg(MAX_FRAME_BYTES, 0)
                received.append(packet)
                peer.sendall(b"reply")

    thread = threading.Thread(target=run)
    thread.start()
    channel = LocalBrokerChannel(endpoint=endpoint)

    assert channel.exchange(b"first") == b"reply"
    assert channel.exchange(b"second") == b"reply"

    thread.join(timeout=3)
    listener.close()
    assert not thread.is_alive()
    assert received == [b"first", b"second"]


def test_exchange_rejects_an_empty_or_oversized_outbound_packet(
    endpoint: BrokerSocketEndpoint,
) -> None:
    channel = LocalBrokerChannel(endpoint=endpoint)

    with pytest.raises(LocalBrokerChannelError, match="invalid length"):
        channel.exchange(b"")
    with pytest.raises(LocalBrokerChannelError, match="invalid length"):
        channel.exchange(b"x" * (MAX_FRAME_BYTES + 1))


def test_peer_uid_must_match_the_enrolled_root_or_fixture_owner(
    endpoint: BrokerSocketEndpoint,
) -> None:
    with pytest.raises(LocalBrokerChannelError, match="enrolled UID"):
        privilege_local_channel.verify_peer_uid(endpoint.owner_uid + 1, endpoint)


def test_production_endpoint_is_fixed_and_requires_root_wheel() -> None:
    endpoint = BrokerSocketEndpoint.production()

    assert endpoint.path == Path("/run/omarchy-privilege-broker/broker.sock")
    assert endpoint.anchor == Path("/")
    assert endpoint.owner_uid == 0
    assert stat.S_IMODE(endpoint.parent_mode) == 0o750
    assert stat.S_IMODE(endpoint.socket_mode) == 0o660

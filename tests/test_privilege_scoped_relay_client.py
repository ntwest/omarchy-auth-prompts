"""Local PRLR/PRLA client tests without SSH or a root broker."""

from __future__ import annotations

import os
import socket
import struct
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import privilege_scoped_relay_client as scoped_module
import pytest
from privilege_local_channel import BrokerSocketEndpoint
from privilege_scoped_relay_client import (
    ScopedRelayClient,
    ScopedRelayLaunch,
    ScopedRelayRefused,
    ScopedRelayUnknownOutcome,
    decode_scoped_relay_launch_response,
)

if TYPE_CHECKING:
    from collections.abc import Callable


_ROUTE = bytes(range(1, 17))
_SCOPE = bytes(range(17, 33))
_REQUEST = b"PRLR\x01" + _ROUTE
_SUCCESS = b"PRLA\x01\x00" + _ROUTE + _SCOPE


@dataclass(slots=True)
class _Server:
    listener: socket.socket
    thread: threading.Thread
    received: list[bytes] = field(default_factory=list)
    failure: BaseException | None = None

    def stop(self) -> None:
        self.thread.join(timeout=3)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("scoped relay test broker did not finish")
        if self.failure is not None:
            raise self.failure


@pytest.fixture
def endpoint(tmp_path_factory: pytest.TempPathFactory) -> BrokerSocketEndpoint:
    anchor = tmp_path_factory.mktemp("sr")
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


def _serve(
    endpoint: BrokerSocketEndpoint,
    action: Callable[[socket.socket, _Server], None],
) -> _Server:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)
    server = _Server(listener=listener, thread=threading.Thread())

    def run() -> None:
        try:
            with listener.accept()[0] as peer:
                packet, ancillary, flags, _address = peer.recvmsg(
                    128, socket.CMSG_SPACE(2 * 4)
                )
                if flags or len(ancillary) != 1:
                    raise AssertionError(
                        "client did not send one complete descriptor message"
                    )
                server.received.append(packet)
                descriptors = [
                    value[0]
                    for _level, _kind, data in ancillary
                    for value in struct.iter_unpack(
                        "i", data[: len(data) - len(data) % 4]
                    )
                ]
                try:
                    if len(descriptors) != 2:
                        raise AssertionError(
                            "client did not send exactly two descriptors"
                        )
                    action(peer, server)
                finally:
                    for descriptor in descriptors:
                        os.close(descriptor)
        except BaseException as error:
            server.failure = error

    server.thread = threading.Thread(target=run)
    server.thread.start()
    return server


def _pidfd_for_waiting_child() -> tuple[int, int]:
    read_end, write_end = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(write_end)
        try:
            os.read(read_end, 1)
        finally:
            os._exit(0)
    os.close(read_end)
    return child, write_end


def _send_success(peer: socket.socket, pidfd: int) -> None:
    peer.sendmsg(
        [_SUCCESS], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))]
    )


def _stream_fds() -> tuple[int, int, int, int]:
    input_read, input_write = os.pipe()
    output_read, output_write = os.pipe()
    return input_read, input_write, output_read, output_write


def test_launch_closes_broker_socket_before_waiting_for_the_checked_pidfd(
    endpoint: BrokerSocketEndpoint,
) -> None:
    child, release_child = _pidfd_for_waiting_child()
    pidfd = os.pidfd_open(child)
    broker_closed = threading.Event()

    def action(peer: socket.socket, _server: _Server) -> None:
        _send_success(peer, pidfd)
        if peer.recv(1) != b"":
            raise AssertionError(
                "client kept launch socket open or wrote a second packet"
            )
        broker_closed.set()
        os.close(release_child)

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        result = ScopedRelayClient(endpoint=endpoint).launch_and_wait(
            _ROUTE, input_fd=input_read, output_fd=output_write
        )
    finally:
        for descriptor in (input_read, input_write, output_read, output_write, pidfd):
            try:
                os.close(descriptor)
            except OSError:
                continue
        os.waitpid(child, 0)
    server.stop()

    assert result.route_id == _ROUTE
    assert result.scope_id == _SCOPE
    assert server.received == [_REQUEST]
    assert broker_closed.is_set()


def test_launch_waits_for_the_bounded_relay_lifetime_not_the_short_setup_timeout(
    endpoint: BrokerSocketEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    child, release_child = _pidfd_for_waiting_child()
    pidfd = os.pidfd_open(child)
    observed: list[float] = []

    def wait_for_relay(pidfd_value: int, *, timeout_seconds: float) -> None:
        assert pidfd_value >= 0
        observed.append(timeout_seconds)
        os.close(release_child)

    monkeypatch.setattr(scoped_module, "_wait_for_exit", wait_for_relay)

    def action(peer: socket.socket, _server: _Server) -> None:
        _send_success(peer, pidfd)

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        result = ScopedRelayClient(
            endpoint=endpoint, timeout_seconds=5.0, relay_lifetime_seconds=120.0
        ).launch_and_wait(_ROUTE, input_fd=input_read, output_fd=output_write)
    finally:
        for descriptor in (input_read, input_write, output_read, output_write, pidfd):
            try:
                os.close(descriptor)
            except OSError:
                continue
        os.waitpid(child, 0)
    server.stop()

    assert result.route_id == _ROUTE
    assert observed == [120.0]


@pytest.mark.parametrize(
    "reply",
    [
        b"PRLA\x01\x00" + _ROUTE + _SCOPE + b"trailing",
        b"PRLA\x01\x7f",
        b"wrong",
    ],
)
def test_launch_refuses_malformed_acknowledgements(
    endpoint: BrokerSocketEndpoint, reply: bytes
) -> None:
    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendall(reply)

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        with pytest.raises(ScopedRelayUnknownOutcome):
            ScopedRelayClient(endpoint=endpoint).launch_and_wait(
                _ROUTE, input_fd=input_read, output_fd=output_write
            )
    finally:
        for descriptor in (input_read, input_write, output_read, output_write):
            os.close(descriptor)
    server.stop()


def test_launch_returns_typed_refusal_only_without_a_pidfd(
    endpoint: BrokerSocketEndpoint,
) -> None:
    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendall(b"PRLA\x01\xff\x02")

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        with pytest.raises(ScopedRelayRefused) as refusal:
            ScopedRelayClient(endpoint=endpoint).launch_and_wait(
                _ROUTE, input_fd=input_read, output_fd=output_write
            )
    finally:
        for descriptor in (input_read, input_write, output_read, output_write):
            os.close(descriptor)
    server.stop()

    assert refusal.value.error_code == 2


def test_launch_refuses_route_substitution_and_extra_pidfd(
    endpoint: BrokerSocketEndpoint,
) -> None:
    child, release_child = _pidfd_for_waiting_child()
    pidfd = os.pidfd_open(child)
    substituted = b"PRLA\x01\x00" + bytes(range(33, 49)) + _SCOPE

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [substituted],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("2i", pidfd, pidfd))],
        )
        os.close(release_child)

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        with pytest.raises(ScopedRelayUnknownOutcome):
            ScopedRelayClient(endpoint=endpoint).launch_and_wait(
                _ROUTE, input_fd=input_read, output_fd=output_write
            )
    finally:
        for descriptor in (input_read, input_write, output_read, output_write, pidfd):
            try:
                os.close(descriptor)
            except OSError:
                continue
        os.waitpid(child, 0)
    server.stop()


def test_launch_refuses_extra_pidfd_for_an_otherwise_valid_success(
    endpoint: BrokerSocketEndpoint,
) -> None:
    child, release_child = _pidfd_for_waiting_child()
    pidfd = os.pidfd_open(child)

    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendmsg(
            [_SUCCESS],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("2i", pidfd, pidfd))],
        )
        os.close(release_child)

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        with pytest.raises(ScopedRelayUnknownOutcome):
            ScopedRelayClient(endpoint=endpoint).launch_and_wait(
                _ROUTE, input_fd=input_read, output_fd=output_write
            )
    finally:
        for descriptor in (input_read, input_write, output_read, output_write, pidfd):
            try:
                os.close(descriptor)
            except OSError:
                continue
        os.waitpid(child, 0)
    server.stop()


def test_response_refuses_two_control_records_even_with_one_pidfd_each() -> None:
    child, release_child = _pidfd_for_waiting_child()
    first = os.pidfd_open(child)
    second = os.dup(first)
    try:
        with pytest.raises(ScopedRelayUnknownOutcome):
            decode_scoped_relay_launch_response(
                _SUCCESS,
                [
                    (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", first)),
                    (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", second)),
                ],
                0,
                _ROUTE,
            )
    finally:
        os.close(release_child)
        os.waitpid(child, 0)


def test_launch_refuses_a_truncated_acknowledgement(
    endpoint: BrokerSocketEndpoint,
) -> None:
    def action(peer: socket.socket, _server: _Server) -> None:
        peer.sendall(b"x" * 65_537)

    server = _serve(endpoint, action)
    input_read, input_write, output_read, output_write = _stream_fds()
    try:
        with pytest.raises(ScopedRelayUnknownOutcome, match="truncated"):
            ScopedRelayClient(endpoint=endpoint).launch_and_wait(
                _ROUTE, input_fd=input_read, output_fd=output_write
            )
    finally:
        for descriptor in (input_read, input_write, output_read, output_write):
            os.close(descriptor)
    server.stop()


def test_main_writes_no_standard_output_on_a_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class RefusingClient:
        def __init__(self, *, relay_lifetime_seconds: float) -> None:
            assert relay_lifetime_seconds == 120.0

        def launch_and_wait(
            self, route_id: bytes, *, input_fd: int, output_fd: int
        ) -> ScopedRelayLaunch:
            del route_id, input_fd, output_fd
            raise ScopedRelayRefused(2)

    monkeypatch.setattr(
        "privilege_scoped_relay_client.ScopedRelayClient", RefusingClient
    )

    from privilege_scoped_relay_client import main

    assert main([_ROUTE.hex(), "120"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""

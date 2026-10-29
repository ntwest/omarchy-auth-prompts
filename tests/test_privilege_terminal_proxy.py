"""Real descriptor tests for the unprivileged interactive terminal proxy."""

from __future__ import annotations

import fcntl
import os
import signal
import socket
import struct
import subprocess
import termios
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final

import pytest
from privilege_local_channel import MAX_PACKET_BYTES, BrokerSocketEndpoint
from privilege_scope_client import InteractiveScopeClient
from privilege_scope_launch import (
    InteractiveExitKind,
    InteractiveLaunchRequest,
    InteractiveTopology,
)
from privilege_ssh import LocalRuntimeInspector
from privilege_terminal_proxy import InteractiveTerminalProxy

if TYPE_CHECKING:
    from collections.abc import Callable, Generator
    from pathlib import Path

    from privilege_ssh import ProcessEntry

_ROUTE: Final = bytes(range(16))
_SCOPE: Final = bytes(range(16, 32))
_NONCE: Final = bytes(range(32, 64))
_INT_BYTES: Final = struct.calcsize("i")


@dataclass(slots=True)
class _Broker:
    listener: socket.socket
    thread: threading.Thread
    received_stdin: bytearray = field(default_factory=bytearray)
    received_fds: list[int] = field(default_factory=list)
    error: BaseException | None = None

    def close(self) -> None:
        self.thread.join(timeout=3.0)
        self.listener.close()
        for descriptor in self.received_fds:
            try:
                os.close(descriptor)
            except OSError:
                continue
        if self.thread.is_alive():
            raise AssertionError("fixture broker did not finish")
        if self.error is not None:
            raise self.error


@pytest.fixture
def endpoint(tmp_path: Path) -> BrokerSocketEndpoint:
    runtime = tmp_path / "runtime"
    parent = runtime / "omarchy-privilege-broker"
    runtime.mkdir(mode=0o755)
    parent.mkdir(mode=0o750)
    runtime.chmod(0o755)
    parent.chmod(0o750)
    return BrokerSocketEndpoint.for_test(
        anchor=tmp_path,
        path=parent / "broker.sock",
        owner_uid=os.getuid(),
        group_gid=os.getgid(),
    )


@pytest.fixture
def launcher_identity() -> Generator[tuple[subprocess.Popen[bytes], int, ProcessEntry]]:
    child = subprocess.Popen(
        ["/usr/bin/sleep", "30"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pidfd = os.pidfd_open(child.pid)
    identity = LocalRuntimeInspector().inspect_process(child.pid)
    assert identity is not None
    try:
        yield child, pidfd, identity
    finally:
        os.close(pidfd)
        child.terminate()
        child.wait(timeout=3.0)


def _request(topology: InteractiveTopology) -> InteractiveLaunchRequest:
    return InteractiveLaunchRequest(
        route_id=_ROUTE,
        topology=topology,
        argv=(b"/bin/sh",),
        cwd=b"/",
        environment=(b"TERM=xterm",),
    )


def _prepared(identity: ProcessEntry) -> bytes:
    return b"".join(
        (
            b"PILA\x01\0",
            _ROUTE,
            _SCOPE,
            _NONCE,
            (1000).to_bytes(4, "big"),
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            (2_000_000_000).to_bytes(8, "big"),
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


def _exited(identity: ProcessEntry, code: int) -> bytes:
    return b"".join(
        (
            b"PILX\x01\0",
            _ROUTE,
            _SCOPE,
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            b"\x01",
            bytes((code,)),
        )
    )


def _unknown(identity: ProcessEntry) -> bytes:
    return b"".join(
        (
            b"PILX\x01\0",
            _ROUTE,
            _SCOPE,
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            b"\x03",
        )
    )


def _received_descriptors(ancillary: list[tuple[int, int, bytes]]) -> list[int]:
    descriptors: list[int] = []
    for level, control_type, payload in ancillary:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            continue
        usable = len(payload) - len(payload) % _INT_BYTES
        descriptors.extend(value[0] for value in struct.iter_unpack("i", payload[:usable]))
    return descriptors


def _start_broker(
    endpoint: BrokerSocketEndpoint,
    identity: ProcessEntry,
    pidfd: int,
    action: Callable[[socket.socket, _Broker, ProcessEntry], None],
) -> _Broker:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(os.fspath(endpoint.path))
    endpoint.path.chmod(0o660)
    listener.listen(1)
    broker = _Broker(listener=listener, thread=threading.Thread())

    def run() -> None:
        try:
            with listener.accept()[0] as peer:
                _packet, ancillary, flags, _address = peer.recvmsg(
                    MAX_PACKET_BYTES, socket.CMSG_SPACE(3 * _INT_BYTES)
                )
                if flags:
                    raise AssertionError("fixture broker received a truncated launch")
                broker.received_fds.extend(_received_descriptors(ancillary))
                peer.sendmsg(
                    [_prepared(identity)],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
                )
                acknowledgement = peer.recv(MAX_PACKET_BYTES)
                if not acknowledgement.startswith(b"PILK\x01"):
                    raise AssertionError("proxy did not acknowledge the held scope")
                peer.sendall(_release(identity))
                action(peer, broker, identity)
        except BaseException as error:
            broker.error = error

    broker.thread = threading.Thread(target=run)
    broker.thread.start()
    return broker


def _drain(descriptor: int, output: bytearray) -> None:
    while True:
        chunk = os.read(descriptor, 16_384)
        if not chunk:
            return
        output.extend(chunk)


def test_proxy_module_exposes_the_frozen_result_type() -> None:
    """Removing the terminal result boundary must break callers before any relay starts."""
    from privilege_terminal_proxy import InteractiveProxyResult

    assert InteractiveProxyResult.__name__ == "InteractiveProxyResult"


def test_pipe_proxy_relays_large_concurrent_output_and_closes_stdin_on_eof(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Removing bounded real pipe forwarding loses bytes or leaves the child stdin open."""
    _child, pidfd, identity = launcher_identity
    expected_stdout = b"out-" * 30_000
    expected_stderr = b"err-" * 30_000
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    observed_stdout = bytearray()
    observed_stderr = bytearray()
    stdout_reader = threading.Thread(target=_drain, args=(stdout_read, observed_stdout))
    stderr_reader = threading.Thread(target=_drain, args=(stderr_read, observed_stderr))

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()

        def write(descriptor: int, payload: bytes) -> None:
            offset = 0
            while offset < len(payload):
                offset += os.write(descriptor, payload[offset:])
            os.close(descriptor)

        stdout_writer = threading.Thread(target=write, args=(child_stdout, expected_stdout))
        stderr_writer = threading.Thread(target=write, args=(child_stderr, expected_stderr))
        stdout_writer.start()
        stderr_writer.start()
        while chunk := os.read(child_stdin, 16_384):
            broker.received_stdin.extend(chunk)
        os.close(child_stdin)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_exited(current, 42))
        stdout_writer.join(timeout=3.0)
        stderr_writer.join(timeout=3.0)
        if stdout_writer.is_alive() or stderr_writer.is_alive():
            raise AssertionError("fixture output writer did not finish")

    broker = _start_broker(endpoint, identity, pidfd, action)
    os.write(stdin_write, b"stdin survives")
    os.close(stdin_write)
    stdout_reader.start()
    stderr_reader.start()
    try:
        result = InteractiveTerminalProxy(InteractiveScopeClient.for_test(endpoint)).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_write,
            stderr_fd=stderr_write,
        )
    finally:
        os.close(stdin_read)
        os.close(stdout_write)
        os.close(stderr_write)
    stdout_reader.join(timeout=3.0)
    stderr_reader.join(timeout=3.0)
    os.close(stdout_read)
    os.close(stderr_read)
    broker.close()
    assert not stdout_reader.is_alive()
    assert not stderr_reader.is_alive()
    assert bytes(broker.received_stdin) == b"stdin survives"
    assert bytes(observed_stdout) == expected_stdout
    assert bytes(observed_stderr) == expected_stderr
    assert result.terminal is not None
    assert result.terminal.kind is InteractiveExitKind.EXITED
    assert result.terminal.code == 42
    assert result.output_complete
    assert result.client_exit_status == 42
    assert result.diagnostic is None


def test_pty_proxy_passes_a_fresh_slave_and_restores_the_caller_terminal(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Passing the caller tty or leaving it raw would expose session authority or break it."""
    _child, pidfd, identity = launcher_identity
    caller_master, caller_slave = os.openpty()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    caller_name = os.ttyname(caller_slave)
    original_settings = termios.tcgetattr(caller_slave)
    expected_window = struct.pack("HHHH", 31, 101, 0, 0)
    resized_window = struct.pack("HHHH", 41, 111, 0, 0)
    fcntl.ioctl(caller_slave, termios.TIOCSWINSZ, expected_window)
    received_name: list[str] = []
    received_window: list[bytes] = []
    resized_received_window: list[bytes] = []

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        (fresh_slave,) = broker.received_fds
        broker.received_fds.clear()
        received_name.append(os.ttyname(fresh_slave))
        received_window.append(fcntl.ioctl(fresh_slave, termios.TIOCGWINSZ, b"\0" * 8))
        raw_deadline = time.monotonic() + 1.0
        while termios.tcgetattr(caller_slave)[3] & termios.ICANON:
            if time.monotonic() >= raw_deadline:
                raise AssertionError("proxy did not activate raw mode after release")
            time.sleep(0.005)
        fcntl.ioctl(caller_slave, termios.TIOCSWINSZ, resized_window)
        os.kill(os.getpid(), signal.SIGWINCH)
        time.sleep(0.02)
        resized_received_window.append(
            fcntl.ioctl(fresh_slave, termios.TIOCGWINSZ, b"\0" * 8)
        )
        assert os.read(fresh_slave, 64) == b"typed\n"
        os.write(fresh_slave, b"reply\n")
        os.close(fresh_slave)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_exited(current, 0))

    broker = _start_broker(endpoint, identity, pidfd, action)
    os.write(caller_master, b"typed\n")
    try:
        result = InteractiveTerminalProxy(InteractiveScopeClient.for_test(endpoint)).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=caller_slave,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
        restored_settings = termios.tcgetattr(caller_slave)
    finally:
        os.close(caller_master)
        os.close(caller_slave)
        os.close(stdout_write)
        os.close(stderr_fd)
    observed = os.read(stdout_read, 4096)
    os.close(stdout_read)
    broker.close()
    assert received_name != [caller_name]
    assert received_window == [expected_window]
    assert resized_received_window == [resized_window]
    assert b"reply\r\n" in observed
    assert result.output_complete
    assert result.client_exit_status == 0
    assert restored_settings == original_settings


def test_output_loss_keeps_the_native_exit_record_but_returns_client_status_74(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Treating a local EPIPE as a command failure would replace the broker's outcome."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)
    os.close(stdout_read)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()
        os.close(child_stdin)
        os.write(child_stdout, b"lost output")
        os.close(child_stdout)
        os.close(child_stderr)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_exited(current, 42))

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(InteractiveScopeClient.for_test(endpoint)).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
    finally:
        os.close(stdin_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    broker.close()
    assert result.terminal is not None
    assert result.terminal.kind is InteractiveExitKind.EXITED
    assert result.terminal.code == 42
    assert not result.output_complete
    assert result.client_exit_status == 74
    assert result.diagnostic == "interactive output is incomplete"


def test_native_unknown_exit_never_invents_a_local_status(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Replacing a native unknown record with PID readiness would fabricate an outcome."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()
        os.close(child_stdin)
        os.close(child_stdout)
        os.close(child_stderr)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_unknown(current))

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(InteractiveScopeClient.for_test(endpoint)).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
    finally:
        os.close(stdin_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    assert os.read(stdout_read, 1) == b""
    os.close(stdout_read)
    broker.close()
    assert result.terminal is not None
    assert result.terminal.kind is InteractiveExitKind.UNKNOWN
    assert result.output_complete
    assert result.client_exit_status == 74
    assert result.diagnostic == "interactive terminal state is unknown"

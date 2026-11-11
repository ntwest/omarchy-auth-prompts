"""Real descriptor tests for the unprivileged interactive terminal proxy."""

from __future__ import annotations

import fcntl
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
from dataclasses import dataclass, field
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
    from types import FrameType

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
def endpoint(tmp_path_factory: pytest.TempPathFactory) -> BrokerSocketEndpoint:
    # Keep the Unix socket path short even when the test name is long.
    tmp_path = tmp_path_factory.mktemp("proxy")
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


def _prepared(
    identity: ProcessEntry, *, remaining_lifetime_ns: int = 2_000_000_000
) -> bytes:
    return b"".join(
        (
            b"PILA\x01\0",
            _ROUTE,
            _SCOPE,
            _NONCE,
            (1000).to_bytes(4, "big"),
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            remaining_lifetime_ns.to_bytes(8, "big"),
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


def _running(identity: ProcessEntry) -> bytes:
    return b"".join(
        (
            b"PILX\x01\0",
            _ROUTE,
            _SCOPE,
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            b"\0",
        )
    )


def _signaled(identity: ProcessEntry, signal_number: int) -> bytes:
    return b"".join(
        (
            b"PILX\x01\0",
            _ROUTE,
            _SCOPE,
            identity.pid.to_bytes(4, "big"),
            identity.start_time.to_bytes(8, "big"),
            b"\x02",
            bytes((signal_number,)),
        )
    )


def _received_descriptors(ancillary: list[tuple[int, int, bytes]]) -> list[int]:
    descriptors: list[int] = []
    for level, control_type, payload in ancillary:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            continue
        usable = len(payload) - len(payload) % _INT_BYTES
        descriptors.extend(
            value[0] for value in struct.iter_unpack("i", payload[:usable])
        )
    return descriptors


def _start_broker(
    endpoint: BrokerSocketEndpoint,
    identity: ProcessEntry,
    pidfd: int,
    action: Callable[[socket.socket, _Broker, ProcessEntry], None],
    *,
    remaining_lifetime_ns: int = 2_000_000_000,
    release_packet: bytes | None = None,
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
                    [_prepared(identity, remaining_lifetime_ns=remaining_lifetime_ns)],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
                )
                challenge = InboxRegistrationChallenge(
                    route_id=_ROUTE,
                    scope_id=_SCOPE,
                    inbox_nonce=b"i" * 32,
                    selected_key=b"\x04\x07",
                    common_generation=9,
                )
                if peer.recv(MAX_PACKET_BYTES) != encode_inbox_registration_request(
                    InboxRegistrationRequest(_ROUTE, _SCOPE)
                ):
                    raise AssertionError("proxy did not create an inbox registration")
                peer.sendall(encode_inbox_registration_reply(challenge))
                verification = InboxRegistrationVerification(_ROUTE, _SCOPE, b"i" * 32)
                if peer.recv(
                    MAX_PACKET_BYTES
                ) != encode_inbox_registration_verification(verification):
                    raise AssertionError("proxy did not verify its inbox registration")
                peer.sendall(encode_inbox_registration_verification_reply(verification))
                acknowledgement = peer.recv(MAX_PACKET_BYTES)
                if not acknowledgement.startswith(b"PILK\x01"):
                    raise AssertionError("proxy did not acknowledge the held scope")
                peer.sendall(
                    _release(identity) if release_packet is None else release_packet
                )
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
    fcntl.fcntl(stdout_write, fcntl.F_SETPIPE_SZ, 4_096)
    fcntl.fcntl(stderr_write, fcntl.F_SETPIPE_SZ, 4_096)
    stdout_flags = fcntl.fcntl(stdout_write, fcntl.F_GETFL)
    stderr_flags = fcntl.fcntl(stderr_write, fcntl.F_GETFL)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()

        def write(descriptor: int, payload: bytes) -> None:
            offset = 0
            while offset < len(payload):
                offset += os.write(descriptor, payload[offset:])
            os.close(descriptor)

        stdout_writer = threading.Thread(
            target=write, args=(child_stdout, expected_stdout)
        )
        stderr_writer = threading.Thread(
            target=write, args=(child_stderr, expected_stderr)
        )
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
    registrations: list[InboxRegistrationChallenge] = []
    os.write(stdin_write, b"stdin survives")
    os.close(stdin_write)
    stdout_reader.start()
    stderr_reader.start()
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint),
            after_inbox_release=lambda session: registrations.append(
                session.inbox_registration
            ),
        ).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_write,
            stderr_fd=stderr_write,
        )
        restored_stdout_flags = fcntl.fcntl(stdout_write, fcntl.F_GETFL)
        restored_stderr_flags = fcntl.fcntl(stderr_write, fcntl.F_GETFL)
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
    assert registrations == [
        InboxRegistrationChallenge(_ROUTE, _SCOPE, b"i" * 32, b"\x04\x07", 9)
    ]
    assert bytes(broker.received_stdin) == b"stdin survives"
    assert bytes(observed_stdout) == expected_stdout
    assert bytes(observed_stderr) == expected_stderr
    assert result.terminal is not None
    assert result.terminal.kind is InteractiveExitKind.EXITED
    assert result.terminal.code == 42
    assert result.output_complete
    assert result.client_exit_status == 42
    assert result.diagnostic is None
    assert restored_stdout_flags == stdout_flags
    assert restored_stderr_flags == stderr_flags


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
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=caller_slave,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
        broker.close()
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
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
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
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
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


def test_withheld_native_exit_keeps_relaying_output_until_the_local_deadline(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Replacing the nonblocking query with a receive stalls output before deadline expiry."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    observed_stdout = bytearray()
    stdout_reader = threading.Thread(target=_drain, args=(stdout_read, observed_stdout))
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, _current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()
        os.close(child_stdin)
        os.write(child_stdout, b"output before terminal record")
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        assert peer.recv(1) == b""
        os.close(child_stdout)
        os.close(child_stderr)

    broker = _start_broker(
        endpoint,
        identity,
        pidfd,
        action,
        remaining_lifetime_ns=100_000_000,
    )
    stdout_reader.start()
    started = time.monotonic()
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
    finally:
        os.close(stdin_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    elapsed = time.monotonic() - started
    stdout_reader.join(timeout=1.0)
    os.close(stdout_read)
    broker.close()
    assert not stdout_reader.is_alive()
    assert bytes(observed_stdout) == b"output before terminal record"
    assert elapsed < 0.5
    assert result.terminal is None
    assert not result.output_complete
    assert result.client_exit_status == 74
    assert result.diagnostic == "interactive terminal state is unknown"


def test_interrupt_after_native_exit_retains_the_known_exit_record(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Dropping a decoded PILX on interrupt would replace native evidence with unknown."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()
        os.close(child_stdin)
        os.close(child_stderr)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_exited(current, 23))
        time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGINT)
        assert peer.recv(1) == b""
        os.close(child_stdout)

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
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
    assert result.terminal.kind is InteractiveExitKind.EXITED
    assert result.terminal.code == 23
    assert not result.output_complete
    assert result.client_exit_status == 74
    assert result.diagnostic == "interactive terminal relay interrupted"


def test_regular_file_sink_preserves_the_caller_offset_and_open_file_flags(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
    tmp_path: Path,
) -> None:
    """Reopening a regular file would reset its caller-owned offset or file description."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    output_path = tmp_path / "output"
    output_fd = os.open(output_path, os.O_RDWR | os.O_CREAT, 0o600)
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.write(output_fd, b"xxxxxxxx")
    os.lseek(output_fd, 2, os.SEEK_SET)
    original_flags = fcntl.fcntl(output_fd, fcntl.F_GETFL)
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()
        os.close(child_stdin)
        os.write(child_stdout, b"regular")
        os.close(child_stdout)
        os.close(child_stderr)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_exited(current, 0))

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=output_fd,
            stderr_fd=stderr_fd,
        )
        final_flags = fcntl.fcntl(output_fd, fcntl.F_GETFL)
        final_offset = os.lseek(output_fd, 0, os.SEEK_CUR)
        os.lseek(output_fd, 0, os.SEEK_SET)
        contents = os.read(output_fd, 32)
    finally:
        os.close(stdin_read)
        os.close(output_fd)
        os.close(stderr_fd)
    broker.close()
    assert result.output_complete
    assert result.client_exit_status == 0
    assert contents == b"xxregular"
    assert final_offset == len(b"xxregular")
    assert final_flags == original_flags


def test_fresh_descriptor_setup_failure_closes_every_allocated_endpoint(
    endpoint: BrokerSocketEndpoint,
) -> None:
    """Failing sink validation after PTY creation must not leak the fresh master or slave."""
    stdin_read, stdin_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    baseline = len(tuple(Path("/proc/self/fd").iterdir()))
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=stdin_read,
            stdout_fd=1_000_000_000,
            stderr_fd=stderr_fd,
        )
        assert len(tuple(Path("/proc/self/fd").iterdir())) == baseline
    finally:
        os.close(stdin_read)
        os.close(stdin_write)
        os.close(stderr_fd)
    assert result.terminal is None
    assert not result.output_complete
    assert result.diagnostic == "interactive terminal state is unknown"


def test_partial_signal_handler_install_restores_the_first_handler(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A SIGTERM install failure must not leave the process with the proxy SIGINT handler."""
    _child, pidfd, identity = launcher_identity
    original_signal = signal.signal
    original_sigint = signal.getsignal(signal.SIGINT)

    def fail_sigterm(
        watched: signal.Signals,
        handler: signal.Handlers | int | Callable[[int, FrameType | None], None] | None,
    ) -> signal.Handlers | int | Callable[[int, FrameType | None], None] | None:
        if watched is signal.SIGTERM:
            raise OSError("test signal install failure")
        return original_signal(watched, handler)

    stdin_read, stdin_write = os.pipe()
    stdout_fd = os.open(os.devnull, os.O_WRONLY)
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, _current: ProcessEntry) -> None:
        for descriptor in broker.received_fds:
            os.close(descriptor)
        broker.received_fds.clear()
        assert peer.recv(1) == b""

    broker = _start_broker(endpoint, identity, pidfd, action)
    monkeypatch.setattr(signal, "signal", fail_sigterm)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_fd,
            stderr_fd=stderr_fd,
        )
    finally:
        os.close(stdin_read)
        os.close(stdout_fd)
        os.close(stderr_fd)
    broker.close()
    assert signal.getsignal(signal.SIGINT) is original_sigint
    assert result.terminal is None
    assert result.diagnostic == "interactive terminal state is unknown"


def test_exit_query_transport_loss_returns_unknown_without_closing_caller_streams(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """A closed PILX socket must not manufacture status or close the caller's output pipe."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, _current: ProcessEntry) -> None:
        for descriptor in broker.received_fds:
            os.close(descriptor)
        broker.received_fds.clear()
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PIPES),
            stdin_fd=stdin_read,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
        os.write(stdout_write, b"caller still owns this")
    finally:
        os.close(stdin_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    assert os.read(stdout_read, 64) == b"caller still owns this"
    os.close(stdout_read)
    broker.close()
    assert result.terminal is None
    assert not result.output_complete
    assert result.client_exit_status == 74
    assert result.diagnostic == "interactive terminal state is unknown"


def test_running_records_are_polled_until_the_native_exit_record_arrives(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Stopping after a RUNNING record loses the later authenticated exit status."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)

    def receive_or_interrupt(peer: socket.socket) -> bytes:
        poller = select.poll()
        poller.register(peer.fileno(), select.POLLIN | select.POLLHUP)
        if poller.poll(250):
            return peer.recv(MAX_PACKET_BYTES)
        os.kill(os.getpid(), signal.SIGINT)
        return peer.recv(1)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        for descriptor in broker.received_fds:
            os.close(descriptor)
        broker.received_fds.clear()
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_running(current))
        assert receive_or_interrupt(peer).startswith(b"PILQ\x01")
        peer.sendall(_running(current))
        assert receive_or_interrupt(peer).startswith(b"PILQ\x01")
        peer.sendall(_exited(current, 42))

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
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
    assert result.terminal.kind is InteractiveExitKind.EXITED
    assert result.terminal.code == 42
    assert result.output_complete
    assert result.client_exit_status == 42


def test_running_record_with_held_output_still_respects_the_local_deadline(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """A RUNNING record is not terminal evidence and cannot suspend the local deadline."""
    _child, pidfd, identity = launcher_identity
    stdin_read, stdin_write = os.pipe()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    os.close(stdin_write)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        child_stdin, child_stdout, child_stderr = broker.received_fds
        broker.received_fds.clear()
        os.close(child_stdin)
        os.close(child_stderr)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_running(current))
        time.sleep(0.2)
        poller = select.poll()
        poller.register(peer.fileno(), select.POLLIN | select.POLLHUP)
        if poller.poll(50):
            peer.recv(MAX_PACKET_BYTES)
            assert peer.recv(1) == b""
        else:
            os.kill(os.getpid(), signal.SIGINT)
            assert peer.recv(1) == b""
        os.close(child_stdout)

    broker = _start_broker(
        endpoint,
        identity,
        pidfd,
        action,
        remaining_lifetime_ns=100_000_000,
    )
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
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
    assert result.terminal is None
    assert not result.output_complete
    assert result.client_exit_status == 74
    assert result.diagnostic == "interactive terminal state is unknown"


def test_pty_release_refusal_restores_caller_terminal_flags_and_handlers(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """A rejected PILR must not leave the isolated caller PTY or handlers altered."""
    _child, pidfd, identity = launcher_identity
    caller_master, caller_slave = os.openpty()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    original_settings = termios.tcgetattr(caller_slave)
    original_flags = fcntl.fcntl(caller_slave, fcntl.F_GETFL)
    original_handlers = tuple(
        signal.getsignal(watched)
        for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGWINCH)
    )

    def action(peer: socket.socket, broker: _Broker, _current: ProcessEntry) -> None:
        for descriptor in broker.received_fds:
            os.close(descriptor)
        broker.received_fds.clear()
        assert peer.recv(1) == b""

    broker = _start_broker(
        endpoint,
        identity,
        pidfd,
        action,
        release_packet=b"PILR\x01\x01\x02",
    )
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=caller_slave,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
        broker.close()
        restored_settings = termios.tcgetattr(caller_slave)
        restored_flags = fcntl.fcntl(caller_slave, fcntl.F_GETFL)
        restored_handlers = tuple(
            signal.getsignal(watched)
            for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGWINCH)
        )
    finally:
        os.close(caller_master)
        os.close(caller_slave)
        os.close(stdout_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    assert result.terminal is None
    assert not result.output_complete
    assert result.diagnostic == "interactive terminal state is unknown"
    assert restored_settings == original_settings
    assert restored_flags == original_flags
    assert restored_handlers == original_handlers


def test_pty_prepare_failure_restores_caller_terminal_flags_and_handlers(
    endpoint: BrokerSocketEndpoint,
) -> None:
    """A failed preparation must clean fresh descriptors before raw mode or handlers change."""
    caller_master, caller_slave = os.openpty()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    original_settings = termios.tcgetattr(caller_slave)
    original_flags = fcntl.fcntl(caller_slave, fcntl.F_GETFL)
    original_handlers = tuple(
        signal.getsignal(watched)
        for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGWINCH)
    )
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=caller_slave,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
        restored_settings = termios.tcgetattr(caller_slave)
        restored_flags = fcntl.fcntl(caller_slave, fcntl.F_GETFL)
        restored_handlers = tuple(
            signal.getsignal(watched)
            for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGWINCH)
        )
    finally:
        os.close(caller_master)
        os.close(caller_slave)
        os.close(stdout_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    assert result.terminal is None
    assert not result.output_complete
    assert result.diagnostic == "interactive terminal state is unknown"
    assert restored_settings == original_settings
    assert restored_flags == original_flags
    assert restored_handlers == original_handlers


def test_pty_interrupt_restores_caller_terminal_flags_handlers_and_owned_fds(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Interrupting an active isolated PTY relay must restore every caller-visible state."""
    _child, pidfd, identity = launcher_identity
    caller_master, caller_slave = os.openpty()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)
    original_settings = termios.tcgetattr(caller_slave)
    original_flags = fcntl.fcntl(caller_slave, fcntl.F_GETFL)
    original_handlers = tuple(
        signal.getsignal(watched)
        for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGWINCH)
    )
    baseline = len(tuple(Path("/proc/self/fd").iterdir()))

    def action(peer: socket.socket, broker: _Broker, _current: ProcessEntry) -> None:
        (fresh_slave,) = broker.received_fds
        broker.received_fds.clear()
        raw_deadline = time.monotonic() + 1.0
        while termios.tcgetattr(caller_slave)[3] & termios.ICANON:
            if time.monotonic() >= raw_deadline:
                raise AssertionError("proxy did not enter raw mode")
            time.sleep(0.005)
        os.kill(os.getpid(), signal.SIGINT)
        assert peer.recv(1) == b""
        os.close(fresh_slave)

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=caller_slave,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
        restored_settings = termios.tcgetattr(caller_slave)
        restored_flags = fcntl.fcntl(caller_slave, fcntl.F_GETFL)
        restored_handlers = tuple(
            signal.getsignal(watched)
            for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGWINCH)
        )
        broker.close()
        assert len(tuple(Path("/proc/self/fd").iterdir())) == baseline
    finally:
        os.close(caller_master)
        os.close(caller_slave)
        os.close(stdout_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    assert result.terminal is None
    assert not result.output_complete
    assert result.diagnostic == "interactive terminal relay interrupted"
    assert restored_settings == original_settings
    assert restored_flags == original_flags
    assert restored_handlers == original_handlers


def test_ctrl_c_crosses_the_fresh_pty_line_discipline_to_its_foreground_child(
    endpoint: BrokerSocketEndpoint,
    launcher_identity: tuple[subprocess.Popen[bytes], int, ProcessEntry],
) -> None:
    """Forwarding Ctrl-C as a PID signal would not terminate this fresh PTY foreground child."""
    _child, pidfd, identity = launcher_identity
    caller_master, caller_slave = os.openpty()
    stdout_read, stdout_write = os.pipe()
    stderr_fd = os.open(os.devnull, os.O_WRONLY)

    def action(peer: socket.socket, broker: _Broker, current: ProcessEntry) -> None:
        (fresh_slave,) = broker.received_fds
        broker.received_fds.clear()
        raw_deadline = time.monotonic() + 1.0
        while termios.tcgetattr(caller_slave)[3] & termios.ICANON:
            if time.monotonic() >= raw_deadline:
                raise AssertionError("proxy did not enter raw mode")
            time.sleep(0.005)

        def make_controlling_terminal() -> None:
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            os.tcsetpgrp(0, os.getpgrp())

        foreground = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=fresh_slave,
            stdout=fresh_slave,
            stderr=fresh_slave,
            preexec_fn=make_controlling_terminal,
        )
        os.write(caller_master, b"\x03")
        assert foreground.wait(timeout=1.0) == -signal.SIGINT
        os.close(fresh_slave)
        assert peer.recv(MAX_PACKET_BYTES).startswith(b"PILQ\x01")
        peer.sendall(_signaled(current, signal.SIGINT))

    broker = _start_broker(endpoint, identity, pidfd, action)
    try:
        result = InteractiveTerminalProxy(
            InteractiveScopeClient.for_test(endpoint)
        ).run(
            _request(InteractiveTopology.PTY),
            stdin_fd=caller_slave,
            stdout_fd=stdout_write,
            stderr_fd=stderr_fd,
        )
    finally:
        os.close(caller_master)
        os.close(caller_slave)
        os.close(stdout_read)
        os.close(stdout_write)
        os.close(stderr_fd)
    broker.close()
    assert result.terminal is not None
    assert result.terminal.kind is InteractiveExitKind.SIGNALED
    assert result.terminal.code == signal.SIGINT
    assert result.client_exit_status == 128 + signal.SIGINT

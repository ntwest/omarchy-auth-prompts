"""Unit contracts for the uninstalled direct queued guest runtime.

These tests exercise only local Unix-domain IPC codecs and kernel peer
credentials.  They are not an installed guest proof and do not contact a
Broker, a target, a seat signer, or an outcome store.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import socket
import sys
import threading
import time
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import TYPE_CHECKING

import pytest
from privilege_direct_queued_wire import QueuedCommandMode
from privilege_queued_requester_wire import (
    QueueCommandReceipt,
    QueuedCommandStatus,
    QueuedCommandTerminal,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_REPOSITORY = Path(__file__).resolve().parents[1]
_DRIVER_PATH = _REPOSITORY / "privilege/lab/direct-queued-proof.py"
_NONCE = bytes(range(32))
_ROUTE_ID = bytes(range(16))
_REQUEST_ID = bytes(range(16, 32))
_DIGEST = bytes(range(32))
_TEST_PIPE_CAPACITY = 4_096
_NATIVE_PIPE2 = os.pipe2


def _small_pipe(flags: int) -> tuple[int, int]:
    """Return a pipe with a known capacity for output-bound fixture tests."""
    reader, writer = _NATIVE_PIPE2(flags)
    try:
        fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, _TEST_PIPE_CAPACITY)
    except OSError:
        os.close(reader)
        os.close(writer)
        raise
    return reader, writer


@dataclass(slots=True)
class _LeafConnection:
    """Controlled local notification endpoint for a runtime boundary test."""

    received: list[bytes]
    sent: list[bytes] = dataclass_field(default_factory=list)
    timeouts: list[float | None] = dataclass_field(default_factory=list)
    close_count: int = 0

    def settimeout(self, value: float | None) -> None:
        self.timeouts.append(value)

    def send(self, frame: bytes) -> int:
        self.sent.append(frame)
        return len(frame)

    def close(self) -> None:
        self.close_count += 1


@dataclass(slots=True)
class _TurnLock:
    """Test-owned stand-in for the local turn lock."""

    close_count: int = 0

    def close(self) -> None:
        self.close_count += 1


@dataclass(slots=True)
class _LeafRequester:
    """One receipt-owning requester boundary; it never stands in for a Broker."""

    receipt: QueueCommandReceipt
    terminal_replies: list[QueuedCommandTerminal] = dataclass_field(
        default_factory=list
    )
    submit_action: Callable[[int, int], None] | None = None
    submissions: list[tuple[int, int]] = dataclass_field(default_factory=list)
    queries: int = 0

    def submit(
        self, _invocation: object, *, stdout_fd: int, stderr_fd: int
    ) -> QueueCommandReceipt:
        self.submissions.append((stdout_fd, stderr_fd))
        if self.submit_action is not None:
            self.submit_action(stdout_fd, stderr_fd)
        return self.receipt

    def query(self) -> QueuedCommandTerminal:
        self.queries += 1
        if not self.terminal_replies:
            raise AssertionError("unexpected PIRW query")
        return self.terminal_replies.pop(0)


def _receipt() -> QueueCommandReceipt:
    return QueueCommandReceipt(
        request_id=_REQUEST_ID,
        ticket=b"t" * 32,
        route_id=_ROUTE_ID,
        invocation_digest=b"d" * 32,
        mode=QueuedCommandMode.direct,
    )


def _prepared_frame(driver: ModuleType) -> bytes:
    return driver.encode_leaf_prepared(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        challenge_digest=_DIGEST,
    )


def _install_leaf_runtime(
    monkeypatch: pytest.MonkeyPatch,
    driver: ModuleType,
    *,
    connection: _LeafConnection,
    requester: _LeafRequester,
    attach_action: Callable[[], None] | None = None,
) -> _TurnLock:
    """Keep the real leaf control flow while replacing only external endpoints."""
    import privilege_queued_requester_client
    import privilege_scoped_relay

    lock = _TurnLock()

    def connect(_path: Path, *, nonce: bytes) -> _LeafConnection:
        del nonce
        return connection

    def receive(_connected: _LeafConnection) -> bytes:
        if not connection.received:
            raise AssertionError("unexpected leaf notification receive")
        return connection.received.pop(0)

    def requester_client(_route_id: bytes) -> _LeafRequester:
        return requester

    def attach(*_arguments: object, **_keywords: object) -> None:
        if attach_action is not None:
            attach_action()

    monkeypatch.setattr(driver, "_connect_leaf_notification", connect)
    monkeypatch.setattr(driver, "_receive_leaf_frame", receive)
    monkeypatch.setattr(
        privilege_queued_requester_client, "QueuedRequesterClient", requester_client
    )
    monkeypatch.setattr(
        privilege_scoped_relay, "acquire_authentication_turn_lock", lambda: lock
    )
    monkeypatch.setattr(privilege_scoped_relay, "attach_authentication_turn", attach)
    return lock


def _load_driver() -> ModuleType:
    module = ModuleType("direct_queued_runtime")
    sys.modules[module.__name__] = module
    SourceFileLoader(module.__name__, str(_DRIVER_PATH)).exec_module(module)
    return module


def test_leaf_notification_frames_bind_the_exact_attempt_and_prepared_command() -> None:
    """A leaf cannot acknowledge a different nonce, request, route, or digest."""
    driver = _load_driver()
    hello = driver.encode_leaf_hello(nonce=_NONCE, client_socket_inode=4)
    assert driver.decode_leaf_hello(hello, expected_nonce=_NONCE) == 4
    with pytest.raises(driver.DirectQueuedProofRuntimeError, match="nonce"):
        driver.decode_leaf_hello(hello, expected_nonce=b"x" * 32)

    prepared = driver.encode_leaf_prepared(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        challenge_digest=_DIGEST,
    )
    assert (
        driver.decode_leaf_prepared(
            prepared,
            expected_request_id=_REQUEST_ID,
            expected_route_id=_ROUTE_ID,
            expected_challenge_digest=_DIGEST,
        )
        is None
    )
    attached = driver.encode_leaf_turn_attached(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
    )
    assert (
        driver.decode_leaf_turn_attached(
            attached,
            expected_request_id=_REQUEST_ID,
            expected_route_id=_ROUTE_ID,
        )
        is None
    )

    ticket_digest = bytes(reversed(range(32)))
    receipt = driver.encode_leaf_receipt(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        ticket_digest=ticket_digest,
        stdout_read_fd=41,
        stdout_pipe_device=73,
        stdout_pipe_inode=101,
        stderr_read_fd=42,
        stderr_pipe_device=73,
        stderr_pipe_inode=102,
    )
    observed_receipt = driver.decode_leaf_receipt(
        receipt,
        expected_request_id=_REQUEST_ID,
        expected_route_id=_ROUTE_ID,
        expected_ticket_digest=ticket_digest,
    )
    assert (
        observed_receipt.stdout_read_fd,
        observed_receipt.stdout_pipe_device,
        observed_receipt.stdout_pipe_inode,
    ) == (41, 73, 101)
    assert (
        observed_receipt.stderr_read_fd,
        observed_receipt.stderr_pipe_device,
        observed_receipt.stderr_pipe_inode,
    ) == (42, 73, 102)

    output = driver.encode_leaf_output(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        ticket_digest=ticket_digest,
        stdout_pipe_inode=101,
        stderr_pipe_inode=102,
        stdout=b"present\n",
        stderr=b"absent\n",
        terminal_status=3,
        terminal_code=2,
    )
    observed = driver.decode_leaf_output(
        output,
        expected_request_id=_REQUEST_ID,
        expected_route_id=_ROUTE_ID,
        expected_ticket_digest=ticket_digest,
    )
    assert observed.stdout == b"present\n"
    assert observed.stderr == b"absent\n"
    assert observed.terminal_status == 3
    assert observed.terminal_code == 2
    assert (observed.stdout_pipe_inode, observed.stderr_pipe_inode) == (101, 102)


def test_leaf_output_maximum_streams_round_trip_through_a_kernel_packet() -> None:
    """The receive buffer must carry two maximum observed streams without truncation."""
    driver = _load_driver()
    ticket_digest = hashlib.sha256(b"t" * 32).digest()
    frame = driver.encode_leaf_output(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        ticket_digest=ticket_digest,
        stdout_pipe_inode=201,
        stderr_pipe_inode=202,
        stdout=b"o" * 8_192,
        stderr=b"e" * 8_192,
        terminal_status=int(QueuedCommandStatus.exited),
        terminal_code=255,
    )
    receiver, sender = socket.socketpair(
        socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
    )
    try:
        assert sender.send(frame) == len(frame)
        observed = driver.decode_leaf_output(
            driver._receive_leaf_frame(receiver),
            expected_request_id=_REQUEST_ID,
            expected_route_id=_ROUTE_ID,
            expected_ticket_digest=ticket_digest,
        )
    finally:
        receiver.close()
        sender.close()

    assert len(frame) == 16_558
    assert observed.stdout == b"o" * 8_192
    assert observed.stderr == b"e" * 8_192
    assert observed.terminal_code == 255


def test_root_asset_validator_uses_opened_descriptors_for_the_consumed_assets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later pathname read may not replace the manifest, hash, or private key bytes."""
    driver = _load_driver()
    root = tmp_path / "proof-assets"
    root.mkdir(mode=0o700)
    key = b"seat-private-key"
    document: dict[str, object] = {
        "version": 1,
        "enrollment_plan_sha256": "a" * 64,
        "public_enrollment_sha256": "b" * 64,
        "route_id": "c" * 32,
        "target_broker_pin": "target-pin",
        "seat_broker_pin": "seat-pin",
        "profile_source_sha256": "d" * 64,
        "profile_review_sha256": "e" * 64,
        "profile_boot_sha256": "f" * 64,
        "profile_generation": 1,
        "owner_handles_sha256": {"0406": "1" * 64, "0407": "2" * 64},
        "seat_private_key_sha256": hashlib.sha256(key).hexdigest(),
    }
    manifest = (
        json.dumps(document, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    for name, contents in (
        ("seat-broker-ed25519", key),
        ("proof-assets.json", manifest),
        (
            "proof-assets.sha256",
            hashlib.sha256(manifest).hexdigest().encode() + b"  proof-assets.json\n",
        ),
    ):
        path = root / name
        path.write_bytes(contents)
        path.chmod(0o600)

    def fail_path_read(_path: Path) -> bytes:
        raise AssertionError("asset path was read after validation began")

    monkeypatch.setattr(Path, "read_bytes", fail_path_read)
    assets = driver.validate_frozen_proof_assets(
        proof_root=root,
        plan_sha256="a" * 64,
        expected_public_enrollment_sha256="b" * 64,
        expected_route_id="c" * 32,
        expected_target_broker_pin="target-pin",
        expected_seat_broker_pin="seat-pin",
        expected_profile_source_sha256="d" * 64,
        expected_profile_review_sha256="e" * 64,
        expected_profile_boot_sha256="f" * 64,
        expected_profile_generation=1,
        expected_owner_handles_sha256=MappingProxyType(
            {"0406": "1" * 64, "0407": "2" * 64}
        ),
        expected_uid=os.getuid(),
        expected_gid=os.getgid(),
    )

    assert assets.seat_private_key == key


def test_listener_accepts_only_one_uid_1000_leaf_with_the_exact_nonce(
    tmp_path: Path,
) -> None:
    """The outside-S2 driver identifies its leaf by kernel credentials and nonce."""
    if os.getuid() != 1000:
        pytest.skip("the runtime contract is specifically for UID 1000")
    driver = _load_driver()
    listener = driver.LeafNotificationListener.create(
        directory=tmp_path,
        nonce=_NONCE,
    )
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        client.sendall(
            driver.encode_leaf_hello(
                nonce=_NONCE, client_socket_inode=os.fstat(client.fileno()).st_ino
            )
        )
        peer = listener.accept_original_leaf()
        assert peer.uid == 1000
        assert peer.pid > 1
        assert peer.accepted_socket_inode > 0
        assert peer.client_socket_inode == os.fstat(client.fileno()).st_ino
        assert peer.accepted_socket_inode != peer.client_socket_inode
        with pytest.raises(
            driver.DirectQueuedProofRuntimeError, match="already accepted"
        ):
            listener.accept_original_leaf()
    finally:
        client.close()
        listener.close()


def test_listener_rejects_a_leaf_hello_for_another_attempt(tmp_path: Path) -> None:
    """A notification listener cannot be reused across scope-release attempts."""
    if os.getuid() != 1000:
        pytest.skip("the runtime contract is specifically for UID 1000")
    driver = _load_driver()
    listener = driver.LeafNotificationListener.create(
        directory=tmp_path,
        nonce=_NONCE,
    )
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        client.sendall(
            driver.encode_leaf_hello(
                nonce=b"x" * 32,
                client_socket_inode=os.fstat(client.fileno()).st_ino,
            )
        )
        with pytest.raises(driver.DirectQueuedProofRuntimeError, match="nonce"):
            listener.accept_original_leaf()
        client.settimeout(0.2)
        assert client.recv(1) == b""
        with pytest.raises(
            driver.DirectQueuedProofRuntimeError, match="already accepted"
        ):
            listener.accept_original_leaf()
    finally:
        client.close()
        listener.close()


def test_listener_times_out_when_no_leaf_connects(tmp_path: Path) -> None:
    """A missing S2 leaf cannot leave the outside-S2 driver blocked forever."""
    driver = _load_driver()
    listener = driver.LeafNotificationListener.create(
        directory=tmp_path,
        nonce=_NONCE,
        timeout_seconds=0.01,
    )
    try:
        with pytest.raises(driver.DirectQueuedProofRuntimeError, match="timed out"):
            listener.accept_original_leaf()
    finally:
        listener.close()


def test_listener_times_out_and_closes_an_accepted_silent_leaf(tmp_path: Path) -> None:
    """The hello deadline includes both accept and receive, with no second allowance."""
    if os.getuid() != 1000:
        pytest.skip("the runtime contract is specifically for UID 1000")
    driver = _load_driver()
    listener = driver.LeafNotificationListener.create(
        directory=tmp_path,
        nonce=_NONCE,
        timeout_seconds=0.01,
    )
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        with pytest.raises(driver.DirectQueuedProofRuntimeError, match="timed out"):
            listener.accept_original_leaf()
        client.settimeout(0.2)
        assert client.recv(1) == b""
    finally:
        client.close()
        listener.close()


def test_listener_replaces_the_short_hello_timeout_for_a_later_leaf_frame(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid hello may be followed by a frame after the short admission window."""
    if os.getuid() != 1000:
        pytest.skip("the runtime contract is specifically for UID 1000")
    driver = _load_driver()
    monkeypatch.setattr(driver, "_LEAF_ATTEMPT_TIMEOUT_SECONDS", 0.1)
    listener = driver.LeafNotificationListener.create(
        directory=tmp_path,
        nonce=_NONCE,
        timeout_seconds=0.01,
    )
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        client.sendall(
            driver.encode_leaf_hello(
                nonce=_NONCE, client_socket_inode=os.fstat(client.fileno()).st_ino
            )
        )
        listener.accept_original_leaf()
        time.sleep(0.02)
        client.sendall(
            driver.encode_leaf_turn_attached(
                request_id=_REQUEST_ID,
                route_id=_ROUTE_ID,
            )
        )
        listener.receive_turn_attached(
            expected_request_id=_REQUEST_ID,
            expected_route_id=_ROUTE_ID,
        )
    finally:
        client.close()
        listener.close()


def test_listener_closes_the_leaf_when_its_post_hello_attempt_deadline_expires(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later leaf frame cannot extend a shared attempt deadline or retain its socket."""
    if os.getuid() != 1000:
        pytest.skip("the runtime contract is specifically for UID 1000")
    driver = _load_driver()
    monkeypatch.setattr(driver, "_LEAF_ATTEMPT_TIMEOUT_SECONDS", 0.01)
    listener = driver.LeafNotificationListener.create(
        directory=tmp_path,
        nonce=_NONCE,
        timeout_seconds=0.01,
    )
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        client.sendall(
            driver.encode_leaf_hello(
                nonce=_NONCE, client_socket_inode=os.fstat(client.fileno()).st_ino
            )
        )
        listener.accept_original_leaf()
        time.sleep(0.02)
        with pytest.raises(
            driver.DirectQueuedProofRuntimeError, match="attempt timed out"
        ):
            listener.receive_turn_attached(
                expected_request_id=_REQUEST_ID,
                expected_route_id=_ROUTE_ID,
            )
        client.settimeout(0.2)
        assert client.recv(1) == b""
    finally:
        client.close()
        listener.close()


def test_listener_closes_accepted_leaf_after_peer_credential_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A credential-read error cannot retain the accepted leaf socket."""
    if os.getuid() != 1000:
        pytest.skip("the runtime contract is specifically for UID 1000")
    driver = _load_driver()
    listener = driver.LeafNotificationListener.create(directory=tmp_path, nonce=_NONCE)

    def fail_credentials(_connected: socket.socket) -> tuple[int, int, int]:
        raise OSError("credential lookup failed")

    monkeypatch.setattr(driver, "_leaf_peer_credentials", fail_credentials)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        with pytest.raises(driver.DirectQueuedProofRuntimeError, match="accept failed"):
            listener.accept_original_leaf()
        client.settimeout(0.2)
        assert client.recv(1) == b""
    finally:
        client.close()
        listener.close()


def test_leaf_drains_two_pipe_readers_to_distinct_eof() -> None:
    """The original leaf retains and drains both output readers concurrently."""
    driver = _load_driver()
    stdout_read, stdout_write = os.pipe2(os.O_CLOEXEC)
    stderr_read, stderr_write = os.pipe2(os.O_CLOEXEC)

    def write_stream(descriptor: int, contents: bytes) -> None:
        os.write(descriptor, contents)
        os.close(descriptor)

    first = threading.Thread(target=write_stream, args=(stdout_write, b"stdout\n"))
    second = threading.Thread(target=write_stream, args=(stderr_write, b"stderr\n"))
    first.start()
    second.start()
    stdout, stderr = driver._read_leaf_output(stdout_read, stderr_read)
    first.join()
    second.join()
    assert stdout == b"stdout\n"
    assert stderr == b"stderr\n"
    with pytest.raises(OSError):
        os.fstat(stdout_read)
    with pytest.raises(OSError):
        os.fstat(stderr_read)


def test_leaf_rejects_and_closes_a_pipe_that_exceeds_its_output_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bounded fixture does not depend on the host's default pipe capacity."""
    driver = _load_driver()
    monkeypatch.setattr(driver, "_MAX_OBSERVED_STREAM_BYTES", 128)
    stdout_read, stdout_write = _small_pipe(os.O_CLOEXEC)
    stderr_read, stderr_write = _small_pipe(os.O_CLOEXEC)
    os.write(stdout_write, b"x" * 129)
    os.close(stdout_write)
    os.close(stderr_write)
    with pytest.raises(driver.DirectQueuedProofRuntimeError, match="exceeds"):
        driver._read_leaf_output(stdout_read, stderr_read)
    with pytest.raises(OSError):
        os.fstat(stdout_read)
    with pytest.raises(OSError):
        os.fstat(stderr_read)


def test_run_original_leaf_preserves_output_failure_while_closing_readers_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reader-cleanup error cannot replace the leaf's output-bound failure."""
    driver = _load_driver()
    monkeypatch.setattr(driver, "_MAX_OBSERVED_STREAM_BYTES", 128)
    connection = _LeafConnection([_prepared_frame(driver)])
    held_stderr_writers: list[int] = []

    def write_oversized_stdout(stdout_fd: int, stderr_fd: int) -> None:
        os.write(stdout_fd, b"x" * 129)
        held_stderr_writers.append(os.dup(stderr_fd))

    requester = _LeafRequester(_receipt(), submit_action=write_oversized_stdout)
    _install_leaf_runtime(
        monkeypatch,
        driver,
        connection=connection,
        requester=requester,
    )
    native_close = os.close
    readers: list[int] = []
    close_calls: list[int] = []

    def pipe2(flags: int) -> tuple[int, int]:
        reader, writer = _small_pipe(flags)
        readers.append(reader)
        return reader, writer

    def close(descriptor: int) -> None:
        close_calls.append(descriptor)
        native_close(descriptor)
        if descriptor in readers:
            raise OSError("simulated post-close reader cleanup error")

    monkeypatch.setattr(driver.os, "pipe2", pipe2)
    monkeypatch.setattr(driver.os, "close", close)
    try:
        with pytest.raises(driver.DirectQueuedProofRuntimeError, match="exceeds"):
            driver.run_original_leaf(
                notification_path=Path("/unused"),
                nonce=_NONCE,
                route_id=_ROUTE_ID,
                invocation=object(),
            )
    finally:
        for descriptor in held_stderr_writers:
            native_close(descriptor)

    assert len(readers) == 2
    assert [close_calls.count(descriptor) for descriptor in readers] == [1, 1]
    for descriptor in readers:
        with pytest.raises(OSError):
            os.fstat(descriptor)


def test_run_original_leaf_prepared_wait_uses_remaining_attempt_deadline_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PREPARED cannot receive a fresh 180-second wait after PIRQ has consumed time."""
    driver = _load_driver()
    connection = _LeafConnection([_prepared_frame(driver)])
    requester = _LeafRequester(_receipt())

    def stop_after_prepared() -> None:
        raise RuntimeError("stop after prepared")

    _install_leaf_runtime(
        monkeypatch,
        driver,
        connection=connection,
        requester=requester,
        attach_action=stop_after_prepared,
    )
    times = iter((10.0, 12.0))
    monkeypatch.setattr(driver.time, "monotonic", lambda: next(times))

    with pytest.raises(RuntimeError, match="stop after prepared"):
        driver.run_original_leaf(
            notification_path=Path("/unused"),
            nonce=_NONCE,
            route_id=_ROUTE_ID,
            invocation=object(),
        )

    assert connection.timeouts == [178.0]
    assert len(requester.submissions) == 1
    assert connection.sent[0][:6] == b"DQLF\x01\x04"


def test_run_original_leaf_rejects_an_elapsed_prepared_attempt_without_pirq_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An elapsed PREPARED phase must fail before another PIRQ or notification read."""
    driver = _load_driver()
    connection = _LeafConnection([])
    requester = _LeafRequester(_receipt())
    _install_leaf_runtime(
        monkeypatch,
        driver,
        connection=connection,
        requester=requester,
    )
    times = iter((10.0, 190.0))
    monkeypatch.setattr(driver.time, "monotonic", lambda: next(times))

    with pytest.raises(driver.DirectQueuedProofRuntimeError, match="attempt deadline"):
        driver.run_original_leaf(
            notification_path=Path("/unused"),
            nonce=_NONCE,
            route_id=_ROUTE_ID,
            invocation=object(),
        )

    assert connection.received == []
    assert len(requester.submissions) == 1


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (QueuedCommandStatus.exited, 17),
        (QueuedCommandStatus.signaled, 9),
    ],
)
def test_run_original_leaf_polls_the_receipt_until_a_terminal_pirw_status(
    monkeypatch: pytest.MonkeyPatch,
    status: QueuedCommandStatus,
    code: int,
) -> None:
    """Committed PIRW replies lead only to a correlated exited or signaled output report."""
    driver = _load_driver()
    connection = _LeafConnection([_prepared_frame(driver)])
    requester = _LeafRequester(
        _receipt(),
        terminal_replies=[
            QueuedCommandTerminal(
                request_id=_REQUEST_ID,
                route_id=_ROUTE_ID,
                status=QueuedCommandStatus.committed,
            ),
            QueuedCommandTerminal(
                request_id=_REQUEST_ID,
                route_id=_ROUTE_ID,
                status=status,
                code=code,
            ),
        ],
    )
    _install_leaf_runtime(
        monkeypatch,
        driver,
        connection=connection,
        requester=requester,
    )

    def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(driver.time, "sleep", no_sleep)

    driver.run_original_leaf(
        notification_path=Path("/unused"),
        nonce=_NONCE,
        route_id=_ROUTE_ID,
        invocation=object(),
    )

    ticket_digest = hashlib.sha256(b"t" * 32).digest()
    output = driver.decode_leaf_output(
        connection.sent[-1],
        expected_request_id=_REQUEST_ID,
        expected_route_id=_ROUTE_ID,
        expected_ticket_digest=ticket_digest,
    )
    assert requester.queries == 2
    assert output.terminal_status == int(status)
    assert output.terminal_code == code


def test_run_original_leaf_refuses_unknown_pirw_before_a_later_reply_or_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unknown PIRW result ends the receipt attempt and may not be retried as NotStarted."""
    driver = _load_driver()
    connection = _LeafConnection([_prepared_frame(driver)])
    requester = _LeafRequester(
        _receipt(),
        terminal_replies=[
            QueuedCommandTerminal(
                request_id=_REQUEST_ID,
                route_id=_ROUTE_ID,
                status=QueuedCommandStatus.unknown,
            ),
            QueuedCommandTerminal(
                request_id=_REQUEST_ID,
                route_id=_ROUTE_ID,
                status=QueuedCommandStatus.exited,
                code=0,
            ),
        ],
    )
    _install_leaf_runtime(
        monkeypatch,
        driver,
        connection=connection,
        requester=requester,
    )

    def empty_output(_stdout: int, _stderr: int) -> tuple[bytes, bytes]:
        return b"", b""

    monkeypatch.setattr(driver, "_read_leaf_output", empty_output)

    with pytest.raises(driver.DirectQueuedProofRuntimeError, match="unknown"):
        driver.run_original_leaf(
            notification_path=Path("/unused"),
            nonce=_NONCE,
            route_id=_ROUTE_ID,
            invocation=object(),
        )

    assert requester.queries == 1
    assert len(requester.submissions) == 1
    assert all(frame[:6] != b"DQLF\x01\x05" for frame in connection.sent)


@pytest.mark.parametrize(
    "terminal",
    [
        QueuedCommandTerminal(
            request_id=b"m" * 16,
            route_id=_ROUTE_ID,
            status=QueuedCommandStatus.exited,
            code=1,
        ),
        QueuedCommandTerminal(
            request_id=_REQUEST_ID,
            route_id=_ROUTE_ID,
            status=QueuedCommandStatus.not_started,
        ),
    ],
)
def test_run_original_leaf_refuses_uncorrelated_or_nonterminal_pirw_before_output(
    monkeypatch: pytest.MonkeyPatch,
    terminal: QueuedCommandTerminal,
) -> None:
    """PIRW may not turn a mismatched or nonterminal receipt state into leaf output."""
    driver = _load_driver()
    connection = _LeafConnection([_prepared_frame(driver)])
    requester = _LeafRequester(_receipt(), terminal_replies=[terminal])
    _install_leaf_runtime(
        monkeypatch,
        driver,
        connection=connection,
        requester=requester,
    )

    def empty_output(_stdout: int, _stderr: int) -> tuple[bytes, bytes]:
        return b"", b""

    monkeypatch.setattr(driver, "_read_leaf_output", empty_output)
    times = iter((10.0, 10.0, 10.0, 190.0))
    monkeypatch.setattr(driver.time, "monotonic", lambda: next(times))

    with pytest.raises(driver.DirectQueuedProofRuntimeError):
        driver.run_original_leaf(
            notification_path=Path("/unused"),
            nonce=_NONCE,
            route_id=_ROUTE_ID,
            invocation=object(),
        )

    assert all(frame[:6] != b"DQLF\x01\x05" for frame in connection.sent)


def test_leaf_closes_first_pipe_when_second_pipe_allocation_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Partial S2 pipe allocation cannot leak the original leaf's first two FDs."""
    driver = _load_driver()
    allocated: list[int] = []

    class _Connection:
        def close(self) -> None:
            return None

    calls = 0

    def pipe2(_flags: int) -> tuple[int, int]:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("second pipe failed")
        first, second = os.pipe2(os.O_CLOEXEC)
        allocated.extend((first, second))
        return first, second

    def connect(_path: Path, *, nonce: bytes) -> _Connection:
        del nonce
        return _Connection()

    monkeypatch.setattr(driver, "_connect_leaf_notification", connect)
    monkeypatch.setattr(driver.os, "pipe2", pipe2)
    with pytest.raises(OSError, match="second pipe failed"):
        driver.run_original_leaf(
            notification_path=Path("/unused"),
            nonce=_NONCE,
            route_id=_ROUTE_ID,
            invocation=object(),
        )
    for descriptor in allocated:
        with pytest.raises(OSError):
            os.fstat(descriptor)


def test_root_asset_validator_rejects_a_tampered_frozen_route_binding(
    tmp_path: Path,
) -> None:
    """Root-only proof inputs must agree with the selected public enrollment facts."""
    driver = _load_driver()
    root = tmp_path / "proof-assets"
    root.mkdir(mode=0o700)
    key = b"seat-private-key"
    document: dict[str, object] = {
        "version": 1,
        "enrollment_plan_sha256": "a" * 64,
        "public_enrollment_sha256": "b" * 64,
        "route_id": "c" * 32,
        "target_broker_pin": "target-pin",
        "seat_broker_pin": "seat-pin",
        "profile_source_sha256": "d" * 64,
        "profile_review_sha256": "e" * 64,
        "profile_boot_sha256": "f" * 64,
        "profile_generation": 1,
        "owner_handles_sha256": {"0406": "1" * 64, "0407": "2" * 64},
        "seat_private_key_sha256": hashlib.sha256(key).hexdigest(),
    }
    manifest = (
        json.dumps(document, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    for name, contents in (
        ("seat-broker-ed25519", key),
        ("proof-assets.json", manifest),
        (
            "proof-assets.sha256",
            hashlib.sha256(manifest).hexdigest().encode() + b"  proof-assets.json\n",
        ),
    ):
        path = root / name
        path.write_bytes(contents)
        path.chmod(0o600)
    arguments: dict[str, object] = {
        "proof_root": root,
        "plan_sha256": "a" * 64,
        "expected_public_enrollment_sha256": "b" * 64,
        "expected_route_id": "c" * 32,
        "expected_target_broker_pin": "target-pin",
        "expected_seat_broker_pin": "seat-pin",
        "expected_profile_source_sha256": "d" * 64,
        "expected_profile_review_sha256": "e" * 64,
        "expected_profile_boot_sha256": "f" * 64,
        "expected_profile_generation": 1,
        "expected_owner_handles_sha256": {"0406": "1" * 64, "0407": "2" * 64},
        "expected_uid": os.getuid(),
        "expected_gid": os.getgid(),
    }
    driver.validate_frozen_proof_assets(**arguments)
    for field, replacement in (
        ("expected_route_id", "d" * 32),
        ("expected_target_broker_pin", "other-target"),
        ("expected_seat_broker_pin", "other-seat"),
        ("expected_profile_source_sha256", "0" * 64),
        ("expected_profile_review_sha256", "0" * 64),
        ("expected_profile_boot_sha256", "0" * 64),
        ("expected_profile_generation", 2),
        ("expected_owner_handles_sha256", {"0406": "0" * 64, "0407": "2" * 64}),
    ):
        changed = dict(arguments)
        changed[field] = replacement
        with pytest.raises(driver.DirectQueuedProofRuntimeError):
            driver.validate_frozen_proof_assets(**changed)

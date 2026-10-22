"""Verified capture and isolated forwarding of SSH agent session bindings."""

from __future__ import annotations

import base64
import os
import socket
import struct
import threading
import time
from typing import TYPE_CHECKING, final

import pytest
import seat_agent_wire
import seat_policy
import seat_session_lab

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _packet(message: bytes) -> bytes:
    return struct.pack(">I", len(message)) + message


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("peer closed")
        data.extend(part)
    return bytes(data)


def _read_packet(sock: socket.socket) -> bytes:
    return _read_exact(sock, struct.unpack(">I", _read_exact(sock, 4))[0])


def _public_key(fill: bytes = b"q") -> tuple[str, str, bytes]:
    blob = (
        struct.pack(">I", len(b"ssh-ed25519"))
        + b"ssh-ed25519"
        + struct.pack(">I", 32)
        + (fill * 32)
    )
    key = "ssh-ed25519 " + base64.b64encode(blob).decode()
    _, fingerprint, parsed = seat_policy.public_identity(key)
    return key, fingerprint, parsed


def _requester() -> seat_policy.HostPin:
    key, fingerprint, _ = _public_key()
    return seat_policy.HostPin(
        "requester", "Requester", (), "127.0.0.1", 22, key, fingerprint
    )


def _binding(requester: seat_policy.HostPin, *, forwarded: bool = True) -> bytes:
    _, _, key = seat_policy.public_identity(requester.public_key)
    return (
        b"\x1b"
        + struct.pack(">I", len(b"session-bind@openssh.com"))
        + b"session-bind@openssh.com"
        + struct.pack(">I", len(key))
        + key
        + struct.pack(">I", 1)
        + b"s"
        + struct.pack(">I", 1)
        + b"x"
        + bytes([forwarded])
    )


def _connect(path: Path) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(1)
    sock.connect(str(path))
    return sock


def _send_capture(path: Path, binding: bytes) -> bytes:
    with _connect(path) as sock:
        sock.sendall(_packet(binding))
        return _read_packet(sock)


def _current_start() -> int:
    found = seat_agent_wire.procs.stat(os.getpid())
    assert found is not None
    return found.start


def _capture(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> seat_agent_wire.CaptureEndpoint:
    capture = seat_agent_wire.CaptureEndpoint(path, _requester())
    capture.bind_master(os.getpid(), _current_start())
    monkeypatch.setattr(seat_agent_wire, "_validate_binding", _validator_success)
    return capture


def _validator_success(
    packet: bytes, deadline: float, cancelled: Callable[[], bool], runtime: Path
) -> bool:
    del packet, deadline, cancelled, runtime
    return True


def _validator_failure(
    packet: bytes, deadline: float, cancelled: Callable[[], bool], runtime: Path
) -> bool:
    del packet, deadline, cancelled, runtime
    return False


def test_capture_only_accepts_bound_live_master(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = _capture(tmp_path / "capture", monkeypatch)
    try:
        with _connect(capture.path) as sock:
            sock.sendall(_packet(_binding(_requester())))
            assert _read_packet(sock) == b"\x06"
            sock.sendall(_packet(b"\x0b"))
            assert _read_packet(sock) == b"\x0c\0\0\0\0"
        result = capture.wait(time.monotonic() + 1, lambda: False)
        assert result.packet == _binding(_requester())
        assert result.requester_fingerprint == _requester().fingerprint
    finally:
        capture.close()


@pytest.mark.parametrize("start", [_current_start() + 1])
def test_capture_rejects_wrong_master_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, start: int
) -> None:
    capture = seat_agent_wire.CaptureEndpoint(tmp_path / "capture", _requester())
    capture.bind_master(os.getpid(), start)
    monkeypatch.setattr(seat_agent_wire, "_validate_binding", _validator_success)
    try:
        with _connect(capture.path) as sock:
            sock.sendall(_packet(_binding(_requester())))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_packet(sock)
        with pytest.raises(TimeoutError):
            capture.wait(time.monotonic() + 0.04, lambda: False)
    finally:
        capture.close()


def test_capture_rejects_wrong_master_pid_and_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wrong_pid = seat_agent_wire.CaptureEndpoint(tmp_path / "wrong-pid", _requester())
    wrong_pid.bind_master(os.getpid() + 1, _current_start())
    monkeypatch.setattr(seat_agent_wire, "_validate_binding", _validator_success)
    try:
        with _connect(wrong_pid.path) as sock:
            sock.sendall(_packet(_binding(_requester())))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_packet(sock)
    finally:
        wrong_pid.close()

    wrong_uid = _capture(tmp_path / "wrong-uid", monkeypatch)
    actual_uid = os.getuid()
    monkeypatch.setattr(seat_agent_wire.os, "getuid", lambda: actual_uid + 1)
    try:
        with _connect(wrong_uid.path) as sock:
            sock.sendall(_packet(_binding(_requester())))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_packet(sock)
    finally:
        monkeypatch.undo()
        wrong_uid.close()


def test_capture_rejects_wrong_host_forwarding_and_malformed_frames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = _capture(tmp_path / "capture", monkeypatch)
    wrong = _requester()
    different_key, different_fingerprint, _ = _public_key(b"z")
    wrong = seat_policy.HostPin(
        "other", "Other", (), "127.0.0.2", 22, different_key, different_fingerprint
    )
    try:
        assert _send_capture(capture.path, _binding(wrong)) == b"\x05"
        assert (
            _send_capture(capture.path, _binding(_requester(), forwarded=False))
            == b"\x05"
        )
        with _connect(capture.path) as sock:
            sock.sendall(struct.pack(">I", 262145))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_packet(sock)
        with _connect(capture.path) as sock:
            sock.sendall(_packet(b"\x1b\0\0"))
            assert _read_packet(sock) == b"\x05"
        assert _send_capture(capture.path, b"\x0b") == b"\x05"
    finally:
        capture.close()


def test_capture_partial_read_validator_failure_and_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = _capture(tmp_path / "capture", monkeypatch)
    try:
        with _connect(capture.path) as sock:
            encoded = _packet(_binding(_requester()))
            sock.sendall(encoded[:3])
            time.sleep(0.03)
            sock.sendall(encoded[3:])
            assert _read_packet(sock) == b"\x06"
        assert capture.wait(time.monotonic() + 1, lambda: False).packet == _binding(
            _requester()
        )
    finally:
        capture.close()

    rejected = _capture(tmp_path / "rejected", monkeypatch)
    monkeypatch.setattr(seat_agent_wire, "_validate_binding", _validator_failure)
    try:
        assert _send_capture(rejected.path, _binding(_requester())) == b"\x05"
        with pytest.raises(TimeoutError):
            rejected.wait(time.monotonic() + 0.04, lambda: False)
        with pytest.raises(TimeoutError):
            rejected.wait(time.monotonic() + 1, lambda: True)
    finally:
        rejected.close()


def test_socket_limit_counts_encoded_bytes(tmp_path: Path) -> None:
    name = "é" * 54
    path = tmp_path / name
    assert len(os.fsencode(path)) > 107
    with pytest.raises(ValueError, match="encoded"):
        seat_agent_wire.CaptureEndpoint(path, _requester())
    with pytest.raises(ValueError, match="encoded"):
        seat_agent_wire.JobAgentRelay(
            path,
            tmp_path / "target",
            _unverified_binding(),
            os.getpid(),
            _current_start(),
            time.monotonic() + 1,
        )


def test_listener_preserves_existing_socket_and_rejects_unsafe_parent(
    tmp_path: Path,
) -> None:
    existing = tmp_path / "existing"
    socket_owner = socket.socket(socket.AF_UNIX)
    socket_owner.bind(str(existing))
    try:
        with pytest.raises(FileExistsError):
            seat_agent_wire.CaptureEndpoint(existing, _requester())
        assert existing.is_socket()
    finally:
        socket_owner.close()
        existing.unlink()

    public = tmp_path / "public"
    public.mkdir()
    public.chmod(0o755)
    with pytest.raises(PermissionError, match="parent"):
        seat_agent_wire.CaptureEndpoint(public / "capture", _requester())

    private = tmp_path / "private"
    private.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(private, target_is_directory=True)
    with pytest.raises(PermissionError, match="parent"):
        seat_agent_wire.CaptureEndpoint(linked / "capture", _requester())


def test_close_preserves_a_socket_replacing_its_owned_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "capture"
    capture = _capture(path, monkeypatch)
    replacement = socket.socket(socket.AF_UNIX)
    try:
        path.unlink()
        replacement.bind(str(path))
        capture.close()
        assert path.is_socket()
    finally:
        replacement.close()
        path.unlink(missing_ok=True)


def _unverified_binding() -> seat_agent_wire.RequesterBinding:
    return seat_agent_wire.RequesterBinding(
        _binding(_requester()), _requester().fingerprint
    )


@final
class _Target:
    def __init__(
        self, path: Path, *, bind_success: bool = True, oversized_response: bool = False
    ) -> None:
        self.path = path
        self.bind_success = bind_success
        self.oversized_response = oversized_response
        self.requests: list[bytes] = []
        self.bindings: list[bytes] = []
        self.frame_sizes: list[int] = []
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        self.listener.listen()
        self.listener.settimeout(0.03)
        self.closed = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.closed:
            try:
                peer, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._handle, args=(peer,), daemon=True)
            thread.start()

    def _handle(self, peer: socket.socket) -> None:
        with peer:
            try:
                binding = _read_packet(peer)
                self.bindings.append(binding)
                peer.sendall(_packet(b"\x06" if self.bind_success else b"\x05"))
                if not self.bind_success:
                    return
                while True:
                    size = struct.unpack(">I", _read_exact(peer, 4))[0]
                    self.frame_sizes.append(size)
                    if size > seat_agent_wire.MAX_FRAME:
                        return
                    request = _read_exact(peer, size)
                    self.requests.append(request)
                    if self.oversized_response:
                        peer.sendall(struct.pack(">I", seat_agent_wire.MAX_FRAME + 1))
                        return
                    peer.sendall(_packet(request))
            except EOFError, OSError:
                return

    def close(self) -> None:
        self.closed = True
        self.listener.close()
        self.thread.join(timeout=1)
        self.path.unlink(missing_ok=True)


def _verified_binding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> seat_agent_wire.RequesterBinding:
    capture = _capture(tmp_path / "capture", monkeypatch)
    try:
        assert _send_capture(capture.path, _binding(_requester())) == b"\x06"
        return capture.wait(time.monotonic() + 1, lambda: False)
    finally:
        capture.close()


def test_relay_requires_verified_binding(tmp_path: Path) -> None:
    target = _Target(tmp_path / "target")
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        _unverified_binding(),
        os.getpid(),
        _current_start(),
        time.monotonic() + 1,
    )
    try:
        with _connect(relay.path) as client:
            client.sendall(_packet(b"request"))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_packet(client)
        time.sleep(0.05)
        assert target.requests == []
        assert target.bindings == []
    finally:
        relay.close()
        target.close()


def test_relay_replays_before_each_connection_and_preserves_framing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    target = _Target(tmp_path / "target")
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 1,
    )
    try:
        for request in (b"first", b"second"):
            with _connect(relay.path) as client:
                client.sendall(_packet(request))
                assert _read_packet(client) == request
        deadline = time.monotonic() + 1
        while len(target.requests) != 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert target.bindings == [binding.packet, binding.packet]
        assert target.requests == [b"first", b"second"]
    finally:
        relay.close()
        target.close()


def test_two_relays_keep_targets_and_requests_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    first_target = _Target(tmp_path / "first-target")
    second_target = _Target(tmp_path / "second-target")
    first_relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "first-relay",
        first_target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 2,
    )
    second_relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "second-relay",
        second_target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 2,
    )
    try:
        with _connect(first_relay.path) as client:
            client.sendall(_packet(b"first"))
            assert _read_packet(client) == b"first"
        with _connect(second_relay.path) as client:
            client.sendall(_packet(b"second"))
            assert _read_packet(client) == b"second"
        first_relay.close()
        with _connect(second_relay.path) as client:
            client.sendall(_packet(b"second-again"))
            assert _read_packet(client) == b"second-again"
        deadline = time.monotonic() + 1
        while len(second_target.requests) != 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert first_target.bindings == [binding.packet]
        assert first_target.requests == [b"first"]
        assert second_target.bindings == [binding.packet, binding.packet]
        assert second_target.requests == [b"second", b"second-again"]
    finally:
        first_relay.close()
        second_relay.close()
        first_target.close()
        second_target.close()


def test_relay_rejects_oversized_request_after_binding_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    target = _Target(tmp_path / "target")
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 1,
    )
    try:
        with _connect(relay.path) as client:
            client.sendall(struct.pack(">I", seat_agent_wire.MAX_FRAME + 1))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_exact(client, 4)
        deadline = time.monotonic() + 1
        while len(target.bindings) != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert target.bindings == [binding.packet]
        assert target.frame_sizes == []
        assert target.requests == []
    finally:
        relay.close()
        target.close()


def test_relay_rejects_oversized_response_after_binding_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    target = _Target(tmp_path / "target", oversized_response=True)
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 1,
    )
    try:
        with _connect(relay.path) as client:
            client.sendall(_packet(b"request"))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_exact(client, 4)
        deadline = time.monotonic() + 1
        while target.requests != [b"request"] and time.monotonic() < deadline:
            time.sleep(0.01)
        assert target.requests == [b"request"]
    finally:
        relay.close()
        target.close()


@pytest.mark.parametrize(("expired", "bind_success"), [(True, True), (False, False)])
def test_relay_refuses_expiry_or_failed_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, expired: bool, bind_success: bool
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    target = _Target(tmp_path / "target", bind_success=bind_success)
    deadline = time.monotonic() - 1 if expired else time.monotonic() + 1
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        binding,
        os.getpid(),
        _current_start(),
        deadline,
    )
    try:
        with _connect(relay.path) as client:
            client.sendall(_packet(b"request"))
            with pytest.raises((ConnectionResetError, EOFError)):
                _read_packet(client)
        time.sleep(0.05)
        assert target.requests == []
    finally:
        relay.close()
        target.close()


def test_relay_close_is_bounded_with_stalled_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    target = _Target(tmp_path / "target")
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 2,
    )
    client = _connect(relay.path)
    try:
        started = time.monotonic()
        relay.close()
        assert time.monotonic() - started < 1
    finally:
        client.close()
        target.close()


def test_relay_close_is_bounded_with_many_stalled_readers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _verified_binding(monkeypatch, tmp_path)
    target = _Target(tmp_path / "target")
    relay = seat_agent_wire.JobAgentRelay(
        tmp_path / "relay",
        target.path,
        binding,
        os.getpid(),
        _current_start(),
        time.monotonic() + 2,
    )
    clients = [_connect(relay.path) for _ in range(12)]
    try:
        started = time.monotonic()
        relay.close()
        assert time.monotonic() - started < 1
    finally:
        for client in clients:
            client.close()
        target.close()


def test_relay_replays_genuine_captured_binding_to_compiled_proof_agent(
    tmp_path: Path,
) -> None:
    with seat_session_lab.create_session_lab(tmp_path / "fixture") as lab:
        public_key = " ".join((lab.path / "host-r.pub").read_text().split()[:2])
        _, fingerprint, _ = seat_policy.public_identity(public_key)
        requester = seat_policy.HostPin(
            "requester", "Requester", (), "127.0.0.1", 22, public_key, fingerprint
        )
        capture = seat_agent_wire.CaptureEndpoint(tmp_path / "capture", requester)
        capture.bind_master(os.getpid(), _current_start())
        try:
            captured = lab.capture.binding
            assert captured is not None
            assert _send_capture(capture.path, captured) == b"\x06"
            binding = capture.wait(time.monotonic() + 2, lambda: False)
        finally:
            capture.close()

        first_job = lab.job("wire-first")
        second_job = lab.job("wire-second")
        first_relay = seat_agent_wire.JobAgentRelay(
            tmp_path / "first-relay",
            first_job.socket_path,
            binding,
            os.getpid(),
            _current_start(),
            time.monotonic() + 2,
        )
        second_relay = seat_agent_wire.JobAgentRelay(
            tmp_path / "second-relay",
            second_job.socket_path,
            binding,
            os.getpid(),
            _current_start(),
            time.monotonic() + 2,
        )
        try:
            with _connect(first_relay.path) as client:
                client.sendall(_packet(b"\x0b"))
                assert _read_packet(client).startswith(b"\x0c")
            with _connect(second_relay.path) as client:
                client.sendall(_packet(b"\x0b"))
                assert _read_packet(client).startswith(b"\x0c")
            first_relay.close()
            with _connect(second_relay.path) as client:
                client.sendall(_packet(b"\x0b"))
                assert _read_packet(client).startswith(b"\x0c")
        finally:
            first_relay.close()
            second_relay.close()

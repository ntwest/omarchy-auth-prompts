"""Capture a verified SSH session binding and replay it to private job agents."""

from __future__ import annotations

import contextlib
import errno
import os
import queue
import select
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, final

import procs
from seat_policy import public_identity

if TYPE_CHECKING:
    from collections.abc import Callable

    from seat_policy import HostPin

MAX_FRAME = 262_144
MAX_SOCKET_PATH_BYTES = 107
_SUCCESS = b"\x06"
_FAILURE = b"\x05"
_LIST_IDENTITIES = b"\x0b"
_EMPTY_IDENTITIES = b"\x0c\0\0\0\0"
_SESSION_BIND = b"session-bind@openssh.com"
EXEC_BARRIER = "import os,sys,json; fd=int(sys.argv[1]); ok=os.read(fd,1); os.close(fd); ok == b'1' or sys.exit(125); argv=json.loads(sys.argv[2]); os.execve(argv[0],argv,os.environ)"

# Run in a fresh interpreter, never preexec_fn from the capture worker thread.
# The parent check closes the fork-to-prctl race before the keyless agent exec.
PARENT_DEATH_EXEC = """import ctypes, os, signal, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != int(sys.argv[1]):
    sys.exit(125)
os.execv(sys.argv[2], sys.argv[2:])
"""


@final
class EmptyAgent:
    """A private SSH agent endpoint that can neither list nor sign identities."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        path.chmod(0o600)
        self.listener.listen(4)
        self.listener.settimeout(0.05)
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.done.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(0.1)
                try:
                    while not self.done.is_set():
                        header = connection.recv(4, socket.MSG_WAITALL)
                        if len(header) != 4:
                            break
                        size = struct.unpack(">I", header)[0]
                        if not 0 < size <= 16_384:
                            break
                        packet = connection.recv(size, socket.MSG_WAITALL)
                        if len(packet) != size:
                            break
                        reply = b"\x0c\0\0\0\0" if packet == _LIST_IDENTITIES else _FAILURE
                        connection.sendall(struct.pack(">I", len(reply)) + reply)
                except OSError:
                    continue

    def close(self) -> None:
        self.done.set()
        _close_socket(self.listener)
        self.thread.join(timeout=0.3)
        identity = _path_identity(self.path)
        if identity is not None:
            _unlink_owned(self.path, identity)


@dataclass(frozen=True, slots=True)
class RequesterBinding:
    """A requester session binding that only CaptureEndpoint can mark verified."""

    packet: bytes
    requester_fingerprint: str
    _verified: bool = field(default=False, init=False, repr=False, compare=False)

    def verified_for_relay(self) -> bool:
        return self._verified


def _encoded_path(path: Path) -> str:
    encoded = os.fsencode(path)
    if len(encoded) > MAX_SOCKET_PATH_BYTES:
        raise ValueError("socket path exceeds 107 encoded bytes")
    return os.fsdecode(encoded)


type PathIdentity = tuple[int, int]


def _path_identity(path: Path) -> PathIdentity | None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    return metadata.st_dev, metadata.st_ino


def _unlink_owned(path: Path, identity: PathIdentity) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if (
        (metadata.st_dev, metadata.st_ino) == identity
        and stat.S_ISSOCK(metadata.st_mode)
        and metadata.st_uid == os.getuid()
    ):
        path.unlink()


def _private_parent(path: Path) -> None:
    metadata = path.parent.lstat()
    if (
        path.parent.is_symlink()
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_mode & 0o077
    ):
        raise PermissionError("agent socket parent is not private and owned")
    if _path_identity(path) is not None:
        raise FileExistsError("agent socket path already exists")


def _listen(path: Path) -> tuple[socket.socket, PathIdentity]:
    rendered = _encoded_path(path)
    _private_parent(path)
    listener = socket.socket(socket.AF_UNIX)
    identity: PathIdentity | None = None
    try:
        listener.bind(rendered)
        identity = _path_identity(path)
        if identity is None:
            raise OSError("agent socket disappeared after bind")
        path.chmod(0o600)
        metadata = path.lstat()
        if (
            (metadata.st_dev, metadata.st_ino) != identity
            or not stat.S_ISSOCK(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077
        ):
            raise PermissionError("agent socket is not private and owned")
        listener.listen()
        listener.settimeout(0.02)
        return listener, identity
    except OSError:
        listener.close()
        if identity is not None:
            _unlink_owned(path, identity)
        raise


def _close_socket(connection: socket.socket) -> None:
    with contextlib.suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        connection.close()


def _readiness(
    connection: socket.socket,
    deadline: float,
    stopped: Callable[[], bool],
    *,
    writing: bool = False,
) -> None:
    while True:
        remaining = deadline - time.monotonic()
        if stopped() or remaining <= 0:
            raise TimeoutError("agent socket operation cancelled or expired")
        readable, writable, _ = select.select(
            [] if writing else [connection],
            [connection] if writing else [],
            [],
            min(0.02, remaining),
        )
        if readable or writable:
            return


def _read_exact(
    connection: socket.socket,
    size: int,
    deadline: float,
    stopped: Callable[[], bool],
) -> bytes:
    data = bytearray()
    while len(data) < size:
        _readiness(connection, deadline, stopped)
        try:
            part = connection.recv(size - len(data))
        except BlockingIOError:
            continue
        if not part:
            raise EOFError("agent peer disconnected")
        data.extend(part)
    return bytes(data)


def _read_frame(
    connection: socket.socket, deadline: float, stopped: Callable[[], bool]
) -> bytes:
    size = struct.unpack(">I", _read_exact(connection, 4, deadline, stopped))[0]
    if size > MAX_FRAME:
        raise ValueError("agent frame exceeds limit")
    return _read_exact(connection, size, deadline, stopped)


def _write_all(
    connection: socket.socket,
    data: bytes,
    deadline: float,
    stopped: Callable[[], bool],
) -> None:
    sent = 0
    while sent < len(data):
        _readiness(connection, deadline, stopped, writing=True)
        try:
            count = connection.send(data[sent:])
        except BlockingIOError:
            continue
        if count == 0:
            raise EOFError("agent peer disconnected")
        sent += count


def _write_frame(
    connection: socket.socket,
    message: bytes,
    deadline: float,
    stopped: Callable[[], bool],
) -> None:
    if len(message) > MAX_FRAME:
        raise ValueError("agent frame exceeds limit")
    _write_all(connection, struct.pack(">I", len(message)) + message, deadline, stopped)


def _read_string(packet: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(packet):
        raise ValueError("truncated SSH string")
    size = struct.unpack(">I", packet[offset : offset + 4])[0]
    start = offset + 4
    end = start + size
    if end > len(packet):
        raise ValueError("truncated SSH string")
    return packet[start:end], end


def _valid_session_binding(packet: bytes, requester: HostPin) -> bool:
    """Check the complete local pin before asking stock ssh-agent to verify its signature."""
    try:
        _, calculated_fingerprint, pinned_key = public_identity(requester.public_key)
        if (
            requester.fingerprint != calculated_fingerprint
            or not packet
            or packet[0] != 27
        ):
            return False
        name, offset = _read_string(packet, 1)
        host_key, offset = _read_string(packet, offset)
        session, offset = _read_string(packet, offset)
        signature, offset = _read_string(packet, offset)
        return (
            name == _SESSION_BIND
            and host_key == pinned_key
            and bool(session)
            and bool(signature)
            and packet[offset:] == b"\x01"
        )
    except ValueError:
        return False


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=0.2)


def _validate_binding(
    packet: bytes, deadline: float, cancelled: Callable[[], bool], runtime: Path
) -> bool:
    """Ask a fresh, keyless stock agent to authenticate one session-bind packet."""
    directory = Path(tempfile.mkdtemp(prefix="v-", dir=runtime))
    (directory / ".nobackup").touch()
    socket_path = directory / "agent"
    process: subprocess.Popen[bytes] | None = None
    try:
        _encoded_path(socket_path)
        process = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-c", PARENT_DEATH_EXEC, str(os.getpid()),
             "/usr/bin/ssh-agent", "-D", "-a", str(socket_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        while not socket_path.exists():
            if (
                cancelled()
                or time.monotonic() >= deadline
                or process.poll() is not None
            ):
                return False
            time.sleep(0.01)
        with socket.socket(socket.AF_UNIX) as validator:
            validator.setblocking(False)
            _connect(validator, socket_path, deadline, cancelled)
            _write_frame(validator, _LIST_IDENTITIES, deadline, cancelled)
            if _read_frame(validator, deadline, cancelled) != _EMPTY_IDENTITIES:
                return False
            _write_frame(validator, packet, deadline, cancelled)
            return _read_frame(validator, deadline, cancelled) == _SUCCESS
    except EOFError, OSError, TimeoutError, ValueError:
        return False
    finally:
        if process is not None:
            _stop_process(process)
        shutil.rmtree(directory, ignore_errors=True)


def _connect(
    connection: socket.socket,
    path: Path,
    deadline: float,
    stopped: Callable[[], bool],
) -> None:
    result = connection.connect_ex(str(path))
    if result in (0, errno.EISCONN):
        return
    if result not in (
        errno.EINPROGRESS,
        errno.EALREADY,
        errno.EAGAIN,
        errno.EWOULDBLOCK,
    ):
        raise OSError(result, os.strerror(result))
    while True:
        _readiness(connection, deadline, stopped, writing=True)
        result = connection.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if result == 0:
            return
        if result not in (
            errno.EINPROGRESS,
            errno.EALREADY,
            errno.EAGAIN,
            errno.EWOULDBLOCK,
        ):
            raise OSError(result, os.strerror(result))


@final
class CaptureEndpoint:
    """Private no-identity endpoint that admits only a bound SSH master."""

    def __init__(self, path: Path, requester: HostPin) -> None:
        self.path = path
        self._requester = requester
        self._listener, self._path_identity = _listen(path)
        self._master: tuple[int, int] | None = None
        self._stopped = threading.Event()
        self._bindings: queue.SimpleQueue[RequesterBinding] = queue.SimpleQueue()
        self._connections: set[socket.socket] = set()
        self._threads: set[threading.Thread] = set()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def bind_master(self, pid: int, start: int) -> None:
        if pid <= 0 or start <= 0 or self._master is not None:
            raise ValueError("capture master must be bound once")
        self._master = (pid, start)

    def wait(self, deadline: float, cancelled: Callable[[], bool]) -> RequesterBinding:
        while True:
            if cancelled() or self._stopped.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("requester binding capture cancelled or expired")
            try:
                return self._bindings.get(
                    timeout=min(0.02, deadline - time.monotonic())
                )
            except queue.Empty:
                continue

    def close(self) -> None:
        joined_by = time.monotonic() + 1
        self._stopped.set()
        _close_socket(self._listener)
        with self._lock:
            connections = tuple(self._connections)
            threads = tuple(self._threads)
        for connection in connections:
            _close_socket(connection)
        self._thread.join(timeout=max(0, joined_by - time.monotonic()))
        for thread in threads:
            thread.join(timeout=max(0, joined_by - time.monotonic()))
        _unlink_owned(self.path, self._path_identity)

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            connection.setblocking(False)
            thread = threading.Thread(
                target=self._handle, args=(connection,), daemon=True
            )
            with self._lock:
                if self._stopped.is_set():
                    _close_socket(connection)
                    return
                self._connections.add(connection)
                self._threads.add(thread)
                thread.start()

    def _authorized(self, connection: socket.socket) -> bool:
        master = self._master
        if master is None or not procs.alive(*master):
            return False
        pid, uid, _ = struct.unpack(
            "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        return pid == master[0] and uid == os.getuid()

    def _handle(self, connection: socket.socket) -> None:
        deadline = time.monotonic() + 2
        stopped = self._stopped.is_set
        try:
            if not self._authorized(connection):
                return
            packet = _read_frame(connection, deadline, stopped)
            if not self._authorized(connection) or not _valid_session_binding(
                packet, self._requester
            ):
                _write_frame(connection, _FAILURE, deadline, stopped)
                return
            if not _validate_binding(packet, deadline, stopped, self.path.parent):
                _write_frame(connection, _FAILURE, deadline, stopped)
                return
            binding = RequesterBinding(packet, self._requester.fingerprint)
            object.__setattr__(binding, "_verified", True)
            _write_frame(connection, _SUCCESS, deadline, stopped)
            self._bindings.put(binding)
            while not stopped():
                message = _read_frame(connection, deadline, stopped)
                reply = _EMPTY_IDENTITIES if message == _LIST_IDENTITIES else _FAILURE
                _write_frame(connection, reply, deadline, stopped)
                if reply == _FAILURE:
                    return
        except EOFError, OSError, TimeoutError, ValueError, struct.error:
            return
        finally:
            with self._lock:
                self._connections.discard(connection)
                self._threads.discard(threading.current_thread())
            _close_socket(connection)


@final
class JobAgentRelay:
    """Private relay that replays a captured binding before every upstream request."""

    def __init__(
        self,
        path: Path,
        target: Path,
        binding: RequesterBinding,
        master_pid: int,
        master_start: int,
        deadline: float,
    ) -> None:
        if master_pid <= 0 or master_start <= 0:
            raise ValueError("relay master identity is invalid")
        self.path = path
        self._target = target
        self._binding = binding
        self._master = (master_pid, master_start)
        self._deadline = deadline
        self._listener, self._path_identity = _listen(path)
        self._stopped = threading.Event()
        self._connections: set[socket.socket] = set()
        self._threads: set[threading.Thread] = set()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        joined_by = time.monotonic() + 1
        self._stopped.set()
        _close_socket(self._listener)
        with self._lock:
            connections = tuple(self._connections)
            threads = tuple(self._threads)
        for connection in connections:
            _close_socket(connection)
        self._thread.join(timeout=max(0, joined_by - time.monotonic()))
        for thread in threads:
            thread.join(timeout=max(0, joined_by - time.monotonic()))
        _unlink_owned(self.path, self._path_identity)

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                client, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            client.setblocking(False)
            thread = threading.Thread(target=self._handle, args=(client,), daemon=True)
            with self._lock:
                if self._stopped.is_set():
                    _close_socket(client)
                    return
                self._connections.add(client)
                self._threads.add(thread)
                thread.start()

    def _usable(self) -> bool:
        return (
            self._binding.verified_for_relay()
            and time.monotonic() < self._deadline
            and procs.alive(*self._master)
            and not self._stopped.is_set()
        )

    def _handle(self, client: socket.socket) -> None:
        target = socket.socket(socket.AF_UNIX)
        target.setblocking(False)
        with self._lock:
            if self._stopped.is_set():
                _close_socket(target)
                _close_socket(client)
                return
            self._connections.add(target)
        try:
            if not self._usable():
                return
            _connect(target, self._target, self._deadline, self._stopped.is_set)
            _write_frame(
                target, self._binding.packet, self._deadline, self._stopped.is_set
            )
            if _read_frame(target, self._deadline, self._stopped.is_set) != _SUCCESS:
                return
            while self._usable():
                readable, _, _ = select.select((client, target), (), (), 0.02)
                for source in readable:
                    destination = target if source is client else client
                    message = _read_frame(source, self._deadline, self._stopped.is_set)
                    _write_frame(
                        destination, message, self._deadline, self._stopped.is_set
                    )
        except EOFError, OSError, TimeoutError, ValueError:
            return
        finally:
            with self._lock:
                self._connections.discard(client)
                self._connections.discard(target)
                self._threads.discard(threading.current_thread())
            _close_socket(target)
            _close_socket(client)

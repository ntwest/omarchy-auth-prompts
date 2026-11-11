"""Owner-only, finite lifecycle management for reusable SSH masters."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import time
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, final

import procs
import settings
from diagnostics import DiagnosticRelay, emit
from seat_agent_wire import CaptureEndpoint, EmptyAgent, JobAgentRelay, RequesterBinding
from seat_policy import (
    DestinationPin,
    HostPin,
    JobPolicy,
    Json,
    KeyPin,
    SeatRoster,
    duration,
    quote_command,
)
from seat_profiles import RemoteProfile, require_socket
from seat_session_protocol import capability, mux_argv, session_frame
from seat_session_runtime import ProcessIdentity, SessionWatchdog
from seat_supervisor import seat_unlocked

if TYPE_CHECKING:
    from collections.abc import Callable, Generator


MAX_SOCKET_PATH_BYTES = 107
_SESSION_DIRECTORY = "seats"
_RECORD_FIELDS = frozenset(
    (
        "v",
        "session_id",
        "control_path",
        "mux_path",
        "master_pid",
        "master_start",
        "deadline",
        "identity_digest",
        "requester_fingerprint",
        "binding",
    )
)


@dataclass(frozen=True, slots=True)
class SessionLease:
    session_id: str
    control_path: Path
    mux_path: Path
    master_pid: int
    master_start: int
    deadline: float
    identity_digest: str
    binding: RequesterBinding


@dataclass(slots=True)
class OwnedSession:
    lease: SessionLease
    watchdog: SessionWatchdog
    capture: CaptureEndpoint
    empty: EmptyAgent
    bootstrap: ProcessIdentity
    diagnostics: DiagnosticRelay
    bootstrap_input: int
    bootstrap_output: int

    def close(self) -> None:
        self.watchdog.close()
        self.diagnostics.close()
        self.capture.close()
        self.empty.close()
        os.close(self.bootstrap_input)
        os.close(self.bootstrap_output)


@final
class SessionManager:
    """Create one private master for one immutable requester identity.

    Records intentionally carry an *unverified* binding copy for clients.  The
    verified object stays in the daemon's ``OwnedSession`` for later job relays.
    """

    def __init__(self, root: Path | None = None) -> None:
        self.root: Path = root if root is not None else settings.runtime_dir() / _SESSION_DIRECTORY

    def identity_digest(self, roster: SeatRoster, on: str) -> str:
        requester = roster.resolve(on)
        material = {
            "v": 1, "seat": _host_spec(roster.seat), "requester": _host_spec(requester),
            "user": "ntw", "key": roster.key.public_key, "capability": capability(),
        }
        encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    def open(
        self,
        roster: SeatRoster,
        on: str,
        ttl: str,
        cancelled: Callable[[], bool],
    ) -> SessionLease:
        self._validate_socket_paths()
        lifetime = duration(ttl)
        identity = self.identity_digest(roster, on)
        self._ensure_root()
        deadline = time.monotonic() + lifetime
        with self._opening_lock(deadline, cancelled):
            found = self._find_identity(identity)
            if found is not None:
                return found
            if cancelled() or not seat_unlocked():
                raise InterruptedError("session opening cancelled or seat is locked")
            agent = settings.tool("seat-agent")
            if agent is None:
                raise RuntimeError("validated seat agent bundle is required before session opening")
            try:
                checked = subprocess.run([agent, "--validate-only"], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
            except subprocess.SubprocessError as exc:
                raise RuntimeError("seat agent bundle validation failed before session opening") from exc
            if checked.returncode != 0:
                raise RuntimeError("seat agent bundle validation failed before session opening")
            if cancelled() or time.monotonic() >= deadline:
                raise InterruptedError("session opening cancelled or expired during bundle validation")
            return self._launch(roster, on, deadline, cancelled)

    def find(self, roster: SeatRoster, on: str) -> SessionLease | None:
        self._ensure_root()
        return self._find_identity(self.identity_digest(roster, on))

    def list(self) -> tuple[SessionLease, ...]:
        self._ensure_root()
        result: list[SessionLease] = []
        for path in self.root.iterdir():
            if path.name == ".nobackup" or path.name == ".opening.lock":
                continue
            if path.is_dir() and not path.is_symlink():
                continue
            if path.name.startswith(".opening-") or (path.name.startswith(".") and path.name.endswith(".tmp")):
                continue
            if not path.name.endswith(".json"):
                raise ValueError("unexpected session runtime entry")
            lease = self._read_record(path)
            if lease is not None and self._rpc(lease, b"S"):
                result.append(lease)
        return tuple(sorted(result, key=lambda lease: lease.deadline))

    def close(self, session_id: str) -> None:
        if secrets.compare_digest(session_id, "") or len(session_id) != 32:
            raise ValueError("invalid session ID")
        self._ensure_root()
        for lease in self.list():
            if secrets.compare_digest(lease.session_id, session_id):
                if not self._rpc(lease, b"C"):
                    raise RuntimeError("session owner did not acknowledge close")
                deadline = time.monotonic() + 4
                while (self.record_path(lease.identity_digest).exists()
                       or lease.control_path.parent.exists()
                       or procs.alive(lease.master_pid, lease.master_start)):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("session cleanup timed out")
                    time.sleep(0.02)
                return
        raise ValueError("unknown reusable session")

    def register_job(self, lease: SessionLease, policy: JobPolicy, agent_socket: Path,
                     owner_pid: int, owner_start: int) -> str:
        token = secrets.token_hex(16)
        request: dict[str, Json] = {
            "operation": "register", "job": token, "policy_id": policy.job_id,
            "owner_pid": owner_pid, "owner_start": owner_start,
            "agent_socket": str(agent_socket), "deadline": min(policy.deadline, lease.deadline),
            "seat": _host_spec(policy.seat), "requester": _host_spec(policy.requester),
            "key": policy.key.public_key, "profile": RemoteProfile.for_job(policy).encode().decode(),
            "users": [pin.user for pin in policy.destinations],
        }
        try:
            self._job_rpc(lease, request)
        except BaseException:
            self.cancel_job(lease, token)
            raise
        return token

    def attach_job(self, lease: SessionLease, job_id: str, pid: int, start: int) -> None:
        self._job_rpc(lease, {"operation": "attach", "job": job_id, "pid": pid, "start": start})

    def forward_job(self, lease: SessionLease, job_id: str, remote_socket: Path) -> None:
        self._job_rpc(lease, {"operation": "forward", "job": job_id, "socket": str(remote_socket)})

    def check_job(self, lease: SessionLease, job_id: str) -> None:
        self._job_rpc(lease, {"operation": "check", "job": job_id})

    def cancel_job(self, lease: SessionLease, job_id: str) -> None:
        # If the owner has already died, its watchdog tears down the complete master.
        # A surviving owner must acknowledge cancellation; never report success on timeout.
        if not lease.mux_path.exists() and not procs.alive(lease.master_pid, lease.master_start):
            return
        self._job_rpc(lease, {"operation": "cancel", "job": job_id})

    def _job_rpc(self, lease: SessionLease, fields: dict[str, Json]) -> None:
        fields = {**fields, "lease": _lease_bytes(lease).decode()}
        raw = b"J" + json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
        if len(raw) > 65536:
            raise ValueError("oversize job registration")
        metadata = lease.mux_path.lstat()
        if lease.mux_path.is_symlink() or not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise ValueError("unsafe session owner socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(2)
            client.connect(str(lease.mux_path))
            _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != os.getuid():
                raise ValueError("session owner UID mismatch")
            client.sendall(raw)
            reply = client.recv(1024)
            if reply != b"1":
                raise RuntimeError("session job request refused: " + reply[1:].decode(errors="replace"))

    def record_path(self, identity_digest: str) -> Path:
        if len(identity_digest) != 64 or any(ch not in "0123456789abcdef" for ch in identity_digest):
            raise ValueError("invalid session identity digest")
        return self.root / f"{identity_digest}.json"

    def _launch(
        self,
        roster: SeatRoster,
        on: str,
        deadline: float,
        cancelled: Callable[[], bool],
    ) -> SessionLease:
        if cancelled():
            raise InterruptedError("session opening cancelled")
        spec = self.root / f".opening-{os.getpid()}-{secrets.token_hex(8)}.json"
        diagnostic_path = spec.with_suffix(".log")
        diagnostic_fd = os.open(diagnostic_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        ready_read, ready_write = os.pipe()
        daemon: subprocess.Popen[bytes] | None = None
        try:
            self._write_private(spec, _encode_spec(self.root, roster, on, deadline))
            launcher = settings.tool("seat-session")
            if launcher is None:
                raise RuntimeError("session daemon launcher is unavailable")
            daemon = subprocess.Popen(
                ["/usr/bin/python3", "-I", str(launcher), "--daemon", str(spec), str(ready_write)],
                pass_fds=(ready_write,),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=diagnostic_fd,
                start_new_session=True,
            )
            os.close(ready_write)
            ready_write = -1
            payload = _read_ready(ready_read, deadline, cancelled)
            if payload != b"ready":
                raise RuntimeError("session daemon did not report readiness")
            lease = self._find_identity(self.identity_digest(roster, on))
            if lease is None:
                raise RuntimeError("session daemon published no live lease")
            diagnostic_path.replace(lease.control_path.parent / "diagnostics")
            return lease
        except BaseException:
            if daemon is not None and daemon.poll() is None:
                os.killpg(daemon.pid, signal.SIGTERM)
                daemon.wait(timeout=1)
            raise
        finally:
            os.close(diagnostic_fd)
            if diagnostic_path.exists():
                with diagnostic_path.open("rb") as stream:
                    relay = DiagnosticRelay(stream.fileno())
                    relay.close()
                diagnostic_path.unlink()
            os.close(ready_read)
            if ready_write != -1:
                os.close(ready_write)
            if spec.exists() and not spec.is_symlink():
                spec.unlink()

    def start_owner(
        self, roster: SeatRoster, on: str, deadline: float,
        cancelled: Callable[[], bool],
    ) -> OwnedSession:
        """Daemon-only ownership; the verified binding never crosses client JSON."""
        self._validate_socket_paths()
        requester = roster.resolve(on)
        identity = self.identity_digest(roster, on)
        session_id = secrets.token_hex(16)
        runtime = self.root / session_id
        self._private_directory(runtime)
        control, mux = runtime / "control", runtime / "mux"
        capture: CaptureEndpoint | None = None
        empty: EmptyAgent | None = None
        diagnostic: DiagnosticRelay | None = None
        watchdog: SessionWatchdog | None = None
        descriptors: list[int] = []
        try:
            self._socket_path(control)
            self._socket_path(mux)
            policy = JobPolicy(session_id, roster.seat, requester,
                (DestinationPin("ntw", requester),), roster.key,
                f"Open reusable SSH session for ntw@{requester.name}", deadline, 1)
            watchdog = SessionWatchdog(policy, runtime, self.record_path(identity))
            key_path = runtime / "key-handle"
            self._write_private(key_path, roster.key.validate_handle())
            pins = runtime / "known-hosts"
            self._write_private(pins, f"{requester.id} {requester.public_key}\n".encode())
            empty = EmptyAgent(runtime / "empty-agent")
            capture = CaptureEndpoint(runtime / "capture-agent", requester)
            config = runtime / "config"
            self._write_private(config, self._master_config(requester.id, requester.address,
                requester.port, key_path, empty.path, capture.path, pins).encode())
            ssh, helper = settings.tool("seat-ssh"), settings.tool("seat-remote")
            if ssh is None or helper is None:
                raise RuntimeError("isolated SSH and remote helper tools are required")
            null = os.open('/dev/null', os.O_RDWR)
            error_read, error_write = os.pipe()
            descriptors.extend((null, error_read, error_write))
            diagnostic = DiagnosticRelay(error_read)
            master = watchdog.spawn([ssh, "-F", str(config), "-M", "-N", "-S", str(control),
                "--", requester.id], (null, null, error_write), "master")
            capture.bind_master(master.pid, master.start)
            watchdog.release(master)
            self._wait_for_mux(ssh, config, control, requester.id, master, deadline, cancelled)
            input_read, input_write = os.pipe()
            output_read, output_write = os.pipe()
            descriptors.extend((input_read, input_write, output_read, output_write))
            bootstrap = watchdog.spawn([ssh, "-F", str(config), "-S", str(control), "-A",
                "-o", "ControlMaster=no", "-o", "ProxyCommand=/usr/bin/false",
                "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no", "--", requester.id,
                quote_command([helper, "--seat-session"])],
                (input_read, output_write, error_write), "bootstrap")
            watchdog.release(bootstrap)
            token = session_id
            hello = session_frame("hello", token)
            os.write(input_write, hello)
            def interrupted() -> bool:
                return cancelled() or not master.alive() or not bootstrap.alive()
            _read_message(output_read, session_frame("ready", token), deadline, interrupted)
            binding = capture.wait(deadline, interrupted)
            os.write(input_write, session_frame("accept", token))
            _read_message(output_read, session_frame("ready", token), deadline, interrupted)
            watchdog.authenticated()
            lease = SessionLease(session_id, control, mux, master.pid, master.start,
                deadline, identity, binding)
            descriptors.remove(input_write)
            descriptors.remove(output_read)
            return OwnedSession(lease, watchdog, capture, empty, bootstrap, diagnostic,
                input_write, output_read)
        except BaseException:
            if watchdog is not None:
                watchdog.close()
            else:
                self._remove_tree(runtime)
            if diagnostic is not None:
                diagnostic.close()
            if capture is not None:
                capture.close()
            if empty is not None:
                empty.close()
            raise
        finally:
            for fd in descriptors:
                os.close(fd)

    def _find_identity(self, identity: str) -> SessionLease | None:
        path = self.record_path(identity)
        if not path.exists() and not path.is_symlink():
            return None
        lease = self._read_record(path)
        if lease is None:
            self._remove_record(identity)
            return None
        if not self._rpc(lease, b"S"):
            raise RuntimeError("live session owner is unavailable; refusing fresh authentication")
        if lease.deadline <= time.monotonic():
            raise RuntimeError("expired session still owns live processes; wait for cleanup")
        return lease

    def _read_record(self, path: Path) -> SessionLease | None:
        metadata = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
            raise ValueError("session record must be an owned private regular file")
        if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise PermissionError("session record must be private and owned")
        with path.open("rb") as stream:
            raw = stream.read(8193)
        if len(raw) > 8192 or b"\0" in raw:
            raise ValueError("invalid session record size")
        value = _json_object(raw)
        if set(value) != set(_RECORD_FIELDS) or value.get("v") != 1:
            raise ValueError("invalid session record fields")
        fields = (
            "session_id", "control_path", "mux_path", "identity_digest", "requester_fingerprint", "binding"
        )
        if any(not isinstance(value[name], str) for name in fields):
            raise ValueError("invalid session record text")
        session_id_value = value["session_id"]
        digest_value = value["identity_digest"]
        control_value = value["control_path"]
        mux_value = value["mux_path"]
        binding_value = value["binding"]
        fingerprint_value = value["requester_fingerprint"]
        pid_value = value["master_pid"]
        start_value = value["master_start"]
        deadline_value = value["deadline"]
        if not isinstance(session_id_value, str) or not isinstance(digest_value, str) or not isinstance(control_value, str) or not isinstance(mux_value, str) or not isinstance(binding_value, str) or not isinstance(fingerprint_value, str) or type(pid_value) is not int or type(start_value) is not int or not isinstance(deadline_value, float) or not math.isfinite(deadline_value):
            raise ValueError("invalid session record values")
        session_id = session_id_value
        digest = digest_value
        if len(session_id) != 32 or any(ch not in "0123456789abcdef" for ch in session_id):
            raise ValueError("invalid session record ID")
        if path != self.record_path(digest):
            raise ValueError("session record identity does not match its name")
        try:
            packet = base64.b64decode(binding_value, validate=True)
        except ValueError as error:
            raise ValueError("invalid saved requester binding") from error
        binding = RequesterBinding(packet, fingerprint_value)
        lease = SessionLease(
            session_id,
            Path(control_value),
            Path(mux_value),
            pid_value,
            start_value,
            deadline_value,
            digest,
            binding,
        )
        if lease.control_path != self.root / session_id / "control" or lease.mux_path != self.root / session_id / "mux":
            raise ValueError("session socket paths are outside the owned runtime")
        directory = self.root / session_id
        try:
            metadata = directory.lstat()
        except FileNotFoundError:
            if procs.alive(lease.master_pid, lease.master_start):
                raise RuntimeError("live session runtime disappeared; refusing fresh authentication") from None
            return None
        if directory.is_symlink() or not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise ValueError("unsafe session runtime directory")
        self._socket_path(lease.control_path)
        self._socket_path(lease.mux_path)
        if (not procs.alive(lease.master_pid, lease.master_start)
                and not lease.mux_path.exists() and not lease.mux_path.is_symlink()):
            return None
        return lease

    def _write_record(self, lease: SessionLease) -> None:
        self._ensure_root()
        target = self.record_path(lease.identity_digest)
        temporary = self.root / f".{lease.identity_digest}.{os.getpid()}.tmp"
        raw = _lease_bytes(lease)
        try:
            self._write_private(temporary, raw, exclusive=True)
            temporary.replace(target)
        finally:
            if temporary.exists() and not temporary.is_symlink():
                temporary.unlink()

    def write_record(self, lease: SessionLease) -> None:
        """Write a lease record for an already authenticated owner."""
        self._write_record(lease)

    def _rpc(self, lease: SessionLease, request: bytes) -> bool:
        try:
            metadata = lease.mux_path.lstat()
            if (
                lease.mux_path.is_symlink()
                or not stat.S_ISSOCK(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077
            ):
                return False
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(0.2)
                client.connect(str(lease.mux_path))
                _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != os.getuid():
                    return False
                client.sendall(request + _lease_bytes(lease))
                return client.recv(1) == b"1"
        except OSError:
            return False

    def _ensure_root(self) -> None:
        if self.root == settings.runtime_dir() / _SESSION_DIRECTORY:
            self._private_directory(settings.runtime_dir())
        self._private_directory(self.root)

    def _private_directory(self, path: Path) -> None:
        with suppress(FileExistsError):
            path.mkdir(mode=0o700)
        metadata = path.lstat()
        if path.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("session runtime directory must be a real directory")
        if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise PermissionError("session runtime directory must be private and owned")
        marker = path / ".nobackup"
        if marker.exists() or marker.is_symlink():
            marker_metadata = marker.lstat()
            if marker.is_symlink() or not stat.S_ISREG(marker_metadata.st_mode):
                raise ValueError("session runtime marker is unsafe")
        else:
            with suppress(FileExistsError):
                self._write_private(marker, b"", exclusive=True)
            metadata = marker.lstat()
            if marker.is_symlink() or not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
                raise ValueError("session runtime marker is unsafe")

    def _write_private(self, path: Path, data: bytes, *, exclusive: bool = False) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
        flags |= os.O_EXCL if exclusive else os.O_TRUNC
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

    @contextmanager
    def _opening_lock(self, deadline: float, cancelled: Callable[[], bool]) -> Generator[None]:
        path = self.root / ".opening.lock"
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
                raise PermissionError("session opening lock must be private and owned")
            while True:
                if cancelled() or time.monotonic() >= deadline or not seat_unlocked():
                    raise InterruptedError("session lock wait cancelled or expired")
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.02)
            yield
        finally:
            os.close(descriptor)

    def _remove_record(self, identity: str) -> None:
        path = self.record_path(identity)
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            return
        if path.is_symlink() or not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
            raise ValueError("refusing to remove unsafe session record")
        path.unlink()

    def _remove_tree(self, path: Path) -> None:
        try:
            entries = tuple(path.iterdir())
        except FileNotFoundError:
            return
        for entry in entries:
            metadata = entry.lstat()
            if stat.S_ISDIR(metadata.st_mode) and not entry.is_symlink():
                self._remove_tree(entry)
            elif metadata.st_uid == os.getuid():
                entry.unlink()
            else:
                raise PermissionError("refusing to remove unowned session entry")
        path.rmdir()

    def _validate_socket_paths(self) -> None:
        # Reserve every socket before authentication, including OpenSSH's
        # temporary mux name (16 random characters) and the keyless validator.
        runtime = self.root / ("0" * 32)
        for name in ("control", "mux", "empty-agent", "capture-agent",
                     "control." + "0" * 16, "v-" + "0" * 8 + "/agent"):
            self._socket_path(runtime / name)
        self._socket_path(_job_socket_path(runtime, "0" * 32))

    def _socket_path(self, path: Path) -> None:
        if not path.is_absolute() or len(os.fsencode(path)) > MAX_SOCKET_PATH_BYTES:
            raise ValueError("session socket path is invalid")

    def _master_config(
        self,
        host_id: str,
        address: str,
        port: int,
        key_path: Path,
        empty_path: Path,
        capture_path: Path,
        pins: Path,
    ) -> str:
        return (
            "Host *\n"
            f"  HostName {address}\n  Port {port}\n  HostKeyAlias {host_id}\n"
            "  User ntw\n"
            f"  IdentityFile {key_path}\n  IdentityAgent {empty_path}\n"
            "  IdentitiesOnly yes\n  PreferredAuthentications publickey\n"
            "  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n"
            f"  ForwardAgent {capture_path}\n"
            "  ControlMaster yes\n  ControlPersist no\n"
            "  StrictHostKeyChecking yes\n"
            f"  UserKnownHostsFile {pins}\n"
            "  GlobalKnownHostsFile /dev/null\n  UpdateHostKeys no\n"
            "  VerifyHostKeyDNS no\n  RequestTTY no\n  PermitLocalCommand no\n"
            "  ProxyCommand none\n  ProxyJump none\n  ConnectTimeout 10\n"
        )

    def _wait_for_mux(
        self,
        ssh: str,
        config: Path,
        control: Path,
        host: str,
        master: ProcessIdentity,
        deadline: float,
        cancelled: Callable[[], bool],
    ) -> None:
        while time.monotonic() < deadline:
            if cancelled() or not seat_unlocked() or not master.alive():
                raise InterruptedError("session master did not become ready")
            result = subprocess.run(
                [ssh, "-F", str(config), "-S", str(control), "-o", "ControlMaster=no", "-o", "ProxyCommand=/usr/bin/false", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-O", "check", host],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=0.2,
                check=False,
            )
            if result.returncode == 0:
                return
            time.sleep(0.02)
        raise TimeoutError("session master readiness timed out")


def _lease_bytes(lease: SessionLease) -> bytes:
    data = {
        "v": 1,
        "session_id": lease.session_id,
        "control_path": str(lease.control_path),
        "mux_path": str(lease.mux_path),
        "master_pid": lease.master_pid,
        "master_start": lease.master_start,
        "deadline": lease.deadline,
        "identity_digest": lease.identity_digest,
        "requester_fingerprint": lease.binding.requester_fingerprint,
        "binding": base64.b64encode(lease.binding.packet).decode(),
    }
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _json_object(raw: bytes) -> dict[str, Json]:
    def unique(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
        result: dict[str, Json] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    value: Json = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("session JSON must be an object")
    return value


def _host_spec(host: HostPin) -> dict[str, Json]:
    return {
        "id": host.id,
        "name": host.name,
        "aliases": list(host.aliases),
        "address": host.address,
        "port": host.port,
        "public_key": host.public_key,
        "fingerprint": host.fingerprint,
    }


def _encode_spec(root: Path, roster: SeatRoster, on: str, deadline: float) -> bytes:
    value = {
        "v": 1,
        "root": str(root),
        "on": on,
        "deadline": deadline,
        "seat": _host_spec(roster.seat),
        "hosts": [_host_spec(host) for host in roster.hosts],
        "key": {
            "handle": str(roster.key.handle),
            "label": roster.key.label,
            "public_key": roster.key.public_key,
            "fingerprint": roster.key.fingerprint,
        },
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _read_ready(descriptor: int, deadline: float, cancelled: Callable[[], bool]) -> bytes:
    result = bytearray()
    while len(result) <= 16:
        if cancelled() or time.monotonic() >= deadline:
            raise TimeoutError("session daemon readiness timed out")
        readable, _, _ = select.select([descriptor], [], [], 0.05)
        if not readable:
            continue
        data = os.read(descriptor, 16 - len(result))
        if not data:
            break
        result.extend(data)
        if bytes(result) == b"ready":
            return bytes(result)
    return bytes(result)


def _parse_host(value: Json) -> HostPin:
    if not isinstance(value, dict):
        raise ValueError("invalid session daemon host")
    typed = value
    fields = {"id", "name", "aliases", "address", "port", "public_key", "fingerprint"}
    if set(typed) != fields:
        raise ValueError("invalid session daemon host fields")
    aliases = typed["aliases"]
    ident = typed["id"]
    name = typed["name"]
    address = typed["address"]
    port = typed["port"]
    public_key = typed["public_key"]
    fingerprint = typed["fingerprint"]
    if (
        not isinstance(aliases, list)
        or type(port) is not int
    ):
        raise ValueError("invalid session daemon host values")
    if not isinstance(ident, str) or not isinstance(name, str) or not isinstance(address, str) or not isinstance(public_key, str) or not isinstance(fingerprint, str) or not all(isinstance(alias, str) for alias in aliases):
        raise ValueError("invalid session daemon host values")
    return HostPin(ident, name, tuple(alias for alias in aliases if isinstance(alias, str)), address, port, public_key, fingerprint)


def _decode_spec(path: Path) -> tuple[Path, SeatRoster, str, float]:
    metadata = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("session daemon spec must be private and owned")
    with path.open("rb") as stream:
        raw = stream.read(32769)
    if len(raw) > 32768:
        raise ValueError("oversize session daemon spec")
    value = _json_object(raw)
    if set(value) != {"v", "root", "on", "deadline", "seat", "hosts", "key"} or value["v"] != 1:
        raise ValueError("invalid session daemon spec")
    hosts = value["hosts"]
    key_value = value["key"]
    root = value["root"]
    on = value["on"]
    deadline = value["deadline"]
    if not isinstance(hosts, list) or not isinstance(key_value, dict) or not isinstance(root, str) or not isinstance(on, str) or not isinstance(deadline, float) or not math.isfinite(deadline):
        raise ValueError("invalid session daemon pins")
    key = key_value
    if set(key) != {"handle", "label", "public_key", "fingerprint"}:
        raise ValueError("invalid session daemon key")
    handle, label, public_key, fingerprint = (key[name] for name in ("handle", "label", "public_key", "fingerprint"))
    if not isinstance(handle, str) or not isinstance(label, str) or not isinstance(public_key, str) or not isinstance(fingerprint, str):
        raise ValueError("invalid session daemon key values")
    roster = SeatRoster(_parse_host(value["seat"]), KeyPin(Path(handle), label, public_key, fingerprint), tuple(_parse_host(host) for host in hosts))
    return Path(root), roster, on, deadline


def _read_message(fd: int, expected: bytes, deadline: float, cancelled: Callable[[], bool]) -> None:
    result = bytearray()
    while len(result) < len(expected):
        if cancelled() or time.monotonic() >= deadline:
            raise InterruptedError("session bootstrap cancelled or expired")
        readable, _, _ = select.select([fd], [], [], 0.05)
        if not readable:
            continue
        data = os.read(fd, len(expected) - len(result))
        if not data:
            raise RuntimeError("session bootstrap disconnected")
        result.extend(data)
    if bytes(result) != expected:
        raise ValueError("session helper readiness/capability mismatch")


@dataclass(slots=True)
class OwnedJob:
    token: str
    owner_pid: int
    owner_start: int
    deadline: float
    relay: JobAgentRelay
    channel_fd: int | None = None
    remote_socket: Path | None = None

    def alive(self) -> bool:
        return time.monotonic() < self.deadline and procs.alive(self.owner_pid, self.owner_start)

    def close(self, lease: SessionLease, requester: str) -> None:
        with ExitStack() as cleanup:
            cleanup.callback(self.relay.close)
            if self.channel_fd is not None:
                cleanup.callback(os.close, self.channel_fd)
                with suppress(ProcessLookupError):
                    signal.pidfd_send_signal(self.channel_fd, signal.SIGTERM)
            if self.remote_socket is not None and procs.alive(lease.master_pid, lease.master_start):
                try:
                    _forward(lease, requester, self.remote_socket, self.relay.path, cancel=True)
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    # Relay closure revokes signing even if the mux cancel is unavailable.
                    emit(f"ssh-seat-session: forward cleanup: {error}")


def _forward(lease: SessionLease, requester: str, remote: Path, local: Path, *, cancel: bool = False) -> None:
    ssh = settings.tool("seat-ssh")
    if ssh is None:
        raise RuntimeError("isolated SSH unavailable")
    result = subprocess.run([*mux_argv(ssh, lease.control_path, requester), "-o", "ExitOnForwardFailure=yes", "-o", "StreamLocalBindUnlink=no", "-O", "cancel" if cancel else "forward", "-R", f"{remote}:{local}", "--", requester],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        timeout=0.5, check=False)
    if result.returncode != 0:
        raise RuntimeError("remote Unix forward failed: " + result.stderr.decode(errors="replace"))


def _job_socket_path(runtime: Path, token: str) -> Path:
    # Preserve all 128 bits; only the filesystem spelling differs from the RPC ID.
    compact = base64.urlsafe_b64encode(bytes.fromhex(token)).decode("ascii").rstrip("=")
    return runtime / ("j-" + compact)


def _register_job(owned: OwnedSession, roster: SeatRoster, on: str,
                  data: dict[str, Json], peer_pid: int, token: str) -> OwnedJob:
    expected = {"operation", "job", "lease", "policy_id", "owner_pid", "owner_start",
                "agent_socket", "deadline", "seat", "requester", "key", "profile", "users"}
    if set(data) != expected:
        raise ValueError("invalid job registration fields")
    pid, start, deadline, agent, profile_raw, policy_id = (data[name] for name in
        ("owner_pid", "owner_start", "deadline", "agent_socket", "profile", "policy_id"))
    if (type(pid) is not int or pid != peer_pid or type(start) is not int or not procs.alive(pid, start)
            or not isinstance(deadline, float) or not math.isfinite(deadline)
            or not time.monotonic() < deadline <= owned.lease.deadline
            or not isinstance(agent, str) or not isinstance(profile_raw, str)
            or not isinstance(policy_id, str) or re.fullmatch("[0-9a-f]{32}", policy_id) is None):
        raise ValueError("invalid job owner or deadline")
    profile = RemoteProfile.decode(profile_raw.encode())
    if (data["seat"] != _host_spec(roster.seat) or data["requester"] != _host_spec(roster.resolve(on))
            or data["key"] != roster.key.public_key or profile.public_key != roster.key.public_key
            or data["users"] != ["ntw"] * len(profile.hosts)
            or any(host not in roster.hosts for host in profile.hosts)):
        raise ValueError("job pins do not match session roster")
    target = Path(agent)
    parent = target.parent.lstat()
    if target.parent.is_symlink() or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("job agent directory must be private and owned")
    require_socket(agent)
    path = _job_socket_path(owned.lease.control_path.parent, token)
    relay = JobAgentRelay(path, target, owned.lease.binding, owned.lease.master_pid,
                          owned.lease.master_start, deadline)
    return OwnedJob(token, pid, start, deadline, relay)


def _job_request(owned: OwnedSession, roster: SeatRoster, on: str, jobs: dict[str, OwnedJob],
                 raw: bytes, peer_pid: int) -> None:
    data = _json_object(raw)
    if data.get("lease") != _lease_bytes(owned.lease).decode():
        raise ValueError("job lease does not match owner")
    token, operation = data.get("job"), data.get("operation")
    if not isinstance(token, str) or re.fullmatch("[0-9a-f]{32}", token) is None:
        raise ValueError("invalid registration ID")
    if operation == "register":
        if token in jobs:
            raise ValueError("duplicate registration ID")
        jobs[token] = _register_job(owned, roster, on, data, peer_pid, token)
        return
    job = jobs.get(token)
    if job is None and operation == "cancel" and set(data) == {"operation", "job", "lease"}:
        return
    if job is None or job.owner_pid != peer_pid or not procs.alive(job.owner_pid, job.owner_start) or (operation != "cancel" and not job.alive()):
        raise ValueError("job owner is missing or expired")
    if operation == "attach" and set(data) == {"operation", "job", "lease", "pid", "start"}:
        pid, start = data["pid"], data["start"]
        if type(pid) is not int or type(start) is not int or job.channel_fd is not None:
            raise ValueError("invalid command channel")
        descriptor = os.pidfd_open(pid)
        try:
            process = procs.stat(pid)
            if process is None or process.start != start or process.ppid != peer_pid or process.state == "Z":
                raise ValueError("command channel does not belong to caller")
        except BaseException:
            os.close(descriptor)
            raise
        job.channel_fd = descriptor
    elif operation == "forward" and set(data) == {"operation", "job", "lease", "socket"}:
        path = data["socket"]
        if not isinstance(path, str) or re.fullmatch(r"/tmp/ssh-seat-job-" + token + r"-[a-z0-9_]{8}/agent", path) is None or len(os.fsencode(path)) > MAX_SOCKET_PATH_BYTES:
            raise ValueError("invalid remote job socket")
        if job.channel_fd is None or job.remote_socket is not None:
            raise ValueError("job forward already registered or channel missing")
        # Retain the exact spec before calling SSH: timeout may follow server creation.
        job.remote_socket = Path(path)
        try:
            _forward(owned.lease, roster.resolve(on).id, job.remote_socket, job.relay.path)
        except BaseException:
            jobs.pop(token).close(owned.lease, roster.resolve(on).id)
            raise
    elif operation == "cancel" and set(data) == {"operation", "job", "lease"}:
        jobs.pop(token).close(owned.lease, roster.resolve(on).id)
    elif operation != "check" or set(data) != {"operation", "job", "lease"}:
        raise ValueError("unknown job operation")


def run_daemon(spec: Path, ready_fd: int) -> int:
    """Run the owner process; only this process retains a verified binding."""
    owned: OwnedSession | None = None
    listener: socket.socket | None = None
    jobs: dict[str, OwnedJob] = {}
    requester = ""
    try:
        root, roster, on, deadline = _decode_spec(spec)
        manager = SessionManager(root)
        requester = roster.resolve(on).id
        owned = manager.start_owner(roster, on, deadline, lambda: False)
        lease = owned.lease
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.bind(str(lease.mux_path))
        lease.mux_path.chmod(0o600)
        listener.listen(4)
        listener.setblocking(False)
        manager.write_record(lease)
        owned.watchdog.record_published()
        os.write(ready_fd, b"ready")
        os.close(ready_fd)
        ready_fd = -1
        while (time.monotonic() < lease.deadline and owned.bootstrap.alive()
               and procs.alive(lease.master_pid, lease.master_start)):
            owned.diagnostics.check()
            for token, job in tuple(jobs.items()):
                if not job.alive():
                    jobs.pop(token).close(lease, requester)
            readable, _, _ = select.select([listener], [], [], 0.05)
            if not readable:
                continue
            client, _ = listener.accept()
            with client:
                client.settimeout(0.1)
                peer_pid, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != os.getuid():
                    continue
                try:
                    request = client.recv(65538)
                    if request == b"S" + _lease_bytes(lease):
                        client.sendall(b"1")
                    elif request == b"C" + _lease_bytes(lease):
                        client.sendall(b"1")
                        break
                    elif request.startswith(b"J") and len(request) <= 65536:
                        try:
                            _job_request(owned, roster, on, jobs, request[1:], peer_pid)
                            client.sendall(b"1")
                        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                            client.sendall(b"0" + str(error).encode()[:900])
                    else:
                        client.sendall(b"0")
                except OSError:
                    continue
        return 0
    except (OSError, RuntimeError, TimeoutError, ValueError, InterruptedError) as error:
        emit(f"ssh-seat-session: {error}")
        return 1
    finally:
        if ready_fd != -1:
            os.close(ready_fd)
        if listener is not None:
            listener.close()
        if owned is not None:
            with ExitStack() as cleanup:
                cleanup.callback(owned.close)
                for job in jobs.values():
                    cleanup.callback(job.close, owned.lease, requester)

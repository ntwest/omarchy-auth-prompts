"""Dedicated, non-forwarding SSH transport primitives for privilege RPC.

This module creates and binds an explicitly requested finite control master,
then permits only no-auth passengers on that private master. It never forwards
a general agent or silently opens a fallback connection.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import dataclass, replace
from fcntl import LOCK_EX, LOCK_NB, LOCK_UN, flock
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, final

from seat_policy import KeyPin, public_identity

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping, Sequence
    from typing import Literal


MAX_LIFETIME_SECONDS = 86_400
# Runtimes live under a per-login /run/user tmpfs. Retained regular files are
# bounded to three 16 KiB files per directory: at most 48 MiB per parent.
MAX_RETAINED_PRIVILEGE_RUNTIMES = 1_024
MAX_PRIVILEGE_RUNTIME_FILE_BYTES = 16 * 1024
_RUNTIME_ATTEMPT_TOKEN_BYTES = 6
_REAPER_READY_TIMEOUT_SECONDS = 2.0
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}\Z")
_PUBLIC_KEY = re.compile(r"ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]{16,}(?: [ -~]{1,120})?\Z")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_REMOTE_WORD = re.compile(r"[A-Za-z0-9_./:=+,-]+\Z")


class PrivilegeSshError(ValueError):
    """The dedicated privilege SSH transport cannot be constructed safely."""


class ColdPrivilegeConnection(PrivilegeSshError):
    """The already-authenticated master is missing or its finite lease expired."""


class SshRunner(Protocol):
    """A narrow injected process boundary used by the unprivileged client."""

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        """Run one SSH command without retrying or adding authentication state."""
        ...


class MasterStarter(Protocol):
    """Start one dedicated SSH master without a shell or a controlling terminal."""

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        """Return the direct SSH child PID, or raise when it could not be started."""
        ...

    def stop(self, owner: ProcessEntry) -> bool:
        """Stop and confirm termination of exactly this bound master identity."""
        ...


class MasterReaper(Protocol):
    """Own a finite control master until its immutable lease expires."""

    def arm(
        self,
        *,
        lease: PrivilegeSshLease,
        owner: ProcessEntry,
        created: CreatedRuntime,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        starter: MasterStarter,
    ) -> None:
        """Arrange to stop only this still-bound master at the lease deadline."""
        ...


@dataclass(frozen=True, slots=True)
class RuntimeEntry:
    """The minimal metadata needed to validate a caller-owned SSH runtime."""

    kind: Literal["directory", "regular", "socket"]
    uid: int
    mode: int
    device: int
    inode: int


@dataclass(frozen=True, slots=True)
class ProcessEntry:
    """An observed control-master identity that rejects PID reuse."""

    pid: int
    start_time: int
    uid: int


class RuntimeInspector(Protocol):
    """An injectable runtime-metadata boundary; this module performs no I/O itself."""

    def inspect(self, path: Path) -> RuntimeEntry:
        """Return metadata for exactly one already-existing runtime path."""
        ...

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        """Return None only for an absent or exited PID, else raise when unknown."""
        ...


@final
class LocalRuntimeInspector:
    """Read local file and process identity without following runtime symlinks."""

    def inspect(self, path: Path) -> RuntimeEntry:
        try:
            metadata = os.lstat(path)
        except OSError as error:
            raise LookupError(path) from error
        if stat.S_ISDIR(metadata.st_mode):
            kind: Literal["directory", "regular", "socket"] = "directory"
        elif stat.S_ISREG(metadata.st_mode):
            kind = "regular"
        elif stat.S_ISSOCK(metadata.st_mode):
            kind = "socket"
        else:
            raise LookupError(path)
        return RuntimeEntry(
            kind=kind,
            uid=metadata.st_uid,
            mode=stat.S_IMODE(metadata.st_mode),
            device=metadata.st_dev,
            inode=metadata.st_ino,
        )

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        proc = Path(f"/proc/{pid}")
        if pid <= 0:
            raise LookupError(proc)
        try:
            metadata = proc.stat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise LookupError(proc) from error
        try:
            fields = (proc / "stat").read_text(encoding="ascii").rsplit(")", maxsplit=1)
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError) as error:
            raise LookupError(proc) from error
        if len(fields) != 2:
            raise LookupError(proc)
        values = fields[1].split()
        if len(values) < 20 or not values[19].isdigit():
            raise LookupError(proc)
        if values[0] == "Z":
            return None
        return ProcessEntry(pid=pid, start_time=int(values[19]), uid=metadata.st_uid)


@final
class SubprocessMasterStarter:
    """The narrow production launcher for an explicitly requested finite master."""

    def __init__(self) -> None:
        self._children: dict[int, subprocess.Popen[bytes]] = {}

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        try:
            child = subprocess.Popen(
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=dict(environment),
                start_new_session=True,
                close_fds=True,
            )
        except OSError as error:
            raise ColdPrivilegeConnection(
                "could not start the dedicated privilege SSH connection"
            ) from error
        self._children[child.pid] = child
        return child.pid

    def stop(self, owner: ProcessEntry) -> bool:
        child = self._children.pop(owner.pid, None)
        if child is not None and child.poll() is not None:
            return True
        return _terminate_verified_process(owner)


def _verified_pidfd(owner: ProcessEntry) -> int | None:
    """Pin a live process before acting so a recycled numeric PID is never signalled."""
    try:
        descriptor = os.pidfd_open(owner.pid)
    except AttributeError, OSError:
        return None
    try:
        observed = LocalRuntimeInspector().inspect_process(owner.pid)
    except LookupError:
        os.close(descriptor)
        return None
    if observed == owner:
        return descriptor
    os.close(descriptor)
    return None


def _pidfd_exited(descriptor: int, *, timeout_seconds: float) -> bool:
    try:
        readable, _, _ = select.select([descriptor], [], [], timeout_seconds)
    except OSError:
        return False
    return bool(readable)


def _terminate_verified_process(owner: ProcessEntry) -> bool:
    """Terminate one verified process by pidfd and wait for its pidfd to become readable."""
    descriptor = _verified_pidfd(owner)
    if descriptor is None:
        return False
    try:
        if _pidfd_exited(descriptor, timeout_seconds=0.0):
            return True
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        except AttributeError, OSError, ProcessLookupError:
            return _pidfd_exited(descriptor, timeout_seconds=0.0)
        if _pidfd_exited(descriptor, timeout_seconds=5.0):
            return True
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        except AttributeError, OSError, ProcessLookupError:
            return _pidfd_exited(descriptor, timeout_seconds=0.0)
        return _pidfd_exited(descriptor, timeout_seconds=5.0)
    finally:
        os.close(descriptor)


_REAPER_PROGRAM = r"""
import json
import os
import select
import signal
import sys
import time

spec = json.loads(sys.argv[1])

def process_matches():
    try:
        metadata = os.stat("/proc/" + str(spec["pid"]))
        with open("/proc/" + str(spec["pid"]) + "/stat", encoding="ascii") as stream:
            fields = stream.read().rsplit(")", 1)
    except (OSError, UnicodeDecodeError):
        return False
    if len(fields) != 2:
        return False
    values = fields[1].split()
    return (
        len(values) >= 20
        and values[0] != "Z"
        and values[19].isdigit()
        and int(values[19]) == spec["start"]
        and metadata.st_uid == spec["uid"]
    )

def exited(descriptor, timeout):
    try:
        readable, _, _ = select.select([descriptor], [], [], timeout)
    except (AttributeError, OSError):
        return False
    return bool(readable)

def send(descriptor, signum):
    try:
        signal.pidfd_send_signal(descriptor, signum)
    except (AttributeError, OSError, ProcessLookupError):
        return False
    return True

try:
    descriptor = os.pidfd_open(spec["pid"])
except (AttributeError, OSError):
    sys.exit(1)
try:
    if not process_matches():
        sys.exit(1)
    try:
        os.write(spec["ready_fd"], b"1")
    except (KeyError, OSError):
        sys.exit(1)
    try:
        os.close(spec["ready_fd"])
    except OSError:
        sys.exit(1)
    while time.monotonic() < spec["deadline"]:
        time.sleep(min(spec["deadline"] - time.monotonic(), 1.0))
    if not exited(descriptor, 0.0):
        if not send(descriptor, signal.SIGTERM):
            sys.exit(1)
        if not exited(descriptor, 5.0):
            if not send(descriptor, signal.SIGKILL) or not exited(descriptor, 5.0):
                sys.exit(1)
finally:
    os.close(descriptor)
"""


@final
class ProcessMasterReaper:
    """Run a detached, minimal reaper process that outlives the SSH-opening client."""

    def arm(
        self,
        *,
        lease: PrivilegeSshLease,
        owner: ProcessEntry,
        created: CreatedRuntime,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        starter: MasterStarter,
    ) -> None:
        if lease.owner != owner:
            raise PrivilegeSshError("reaper owner does not match the bound master")
        _validate_bound_master(lease=lease, inspector=inspector, uid=uid)
        now = clock()
        if not math.isfinite(now):
            raise PrivilegeSshError("reaper requires a finite monotonic deadline")
        if lease.control_device is None or lease.control_inode is None:
            raise PrivilegeSshError("reaper requires a bound control socket")
        executable = Path(sys.executable)
        if not executable.is_absolute():
            raise PrivilegeSshError("reaper requires an absolute Python executable")
        try:
            readiness_reader, readiness_writer = os.pipe2(os.O_CLOEXEC)
        except OSError as error:
            raise ColdPrivilegeConnection(
                "could not create the privilege SSH reaper readiness channel"
            ) from error
        payload = {
            "pid": owner.pid,
            "start": owner.start_time,
            "uid": uid,
            "deadline": lease.deadline_monotonic,
            "ready_fd": readiness_writer,
        }
        try:
            subprocess.Popen(
                [str(executable), "-I", "-c", _REAPER_PROGRAM, json.dumps(payload)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin"},
                start_new_session=True,
                close_fds=True,
                pass_fds=(readiness_writer,),
            )
        except OSError as error:
            os.close(readiness_reader)
            os.close(readiness_writer)
            raise ColdPrivilegeConnection(
                "could not start the privilege SSH deadline reaper"
            ) from error
        os.close(readiness_writer)
        try:
            ready, _, _ = select.select(
                [readiness_reader], [], [], _REAPER_READY_TIMEOUT_SECONDS
            )
            if not ready or os.read(readiness_reader, 1) != b"1":
                raise ColdPrivilegeConnection(
                    "privilege SSH deadline reaper did not retain a verified pidfd"
                )
        except OSError as error:
            raise ColdPrivilegeConnection(
                "could not read the privilege SSH reaper readiness channel"
            ) from error
        finally:
            os.close(readiness_reader)


def _host_text(value: str, label: str) -> str:
    if _HOST.fullmatch(value) is None:
        raise PrivilegeSshError(f"invalid {label}")
    return value


def _path_quote(path: Path) -> str:
    return (
        '"'
        + str(path).replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"')
        + '"'
    )


@dataclass(frozen=True, slots=True)
class HostEnrollment:
    """One root-enrolled SSH host pin; broker identity verification is separate."""

    host_id: str
    address: str
    port: int
    public_key: str
    identity_file: Path
    identity_public_key: str
    identity_fingerprint: str

    def __post_init__(self) -> None:
        _host_text(self.host_id, "host ID")
        _host_text(self.address, "host address")
        if not 1 <= self.port <= 65_535:
            raise PrivilegeSshError("invalid host port")
        if _PUBLIC_KEY.fullmatch(self.public_key) is None:
            raise PrivilegeSshError("invalid enrolled host key")
        if (
            not self.identity_file.is_absolute()
            or ".." in self.identity_file.parts
            or "\0" in str(self.identity_file)
        ):
            raise PrivilegeSshError("invalid enrolled identity path")
        if _FINGERPRINT.fullmatch(self.identity_fingerprint) is None:
            raise PrivilegeSshError("invalid enrolled identity fingerprint")
        try:
            _, fingerprint, _ = public_identity(
                self.identity_public_key, security_key=True
            )
        except ValueError as error:
            raise PrivilegeSshError(
                "invalid enrolled security-key public key"
            ) from error
        if fingerprint != self.identity_fingerprint:
            raise PrivilegeSshError(
                "enrolled security-key fingerprint does not match its public key"
            )


@dataclass(frozen=True, slots=True)
class PrivilegeSshPaths:
    """Private runtime paths dedicated to exactly one privilege control master."""

    root: Path
    config: Path
    known_hosts: Path
    identity: Path
    control: Path

    @classmethod
    def for_runtime(cls, runtime: Path) -> PrivilegeSshPaths:
        if (
            not runtime.is_absolute()
            or len(runtime.parts) < 2
            or ".." in runtime.parts
            or "\0" in str(runtime)
        ):
            raise PrivilegeSshError(
                "privilege SSH runtime path must be a bounded absolute path"
            )
        paths = cls(
            root=runtime,
            config=runtime / "config",
            known_hosts=runtime / "known_hosts",
            identity=runtime / "identity",
            control=runtime / "control",
        )
        if len(str(paths.control).encode()) >= 100:
            raise PrivilegeSshError("privilege SSH control path is too long")
        return paths

    def fresh_attempt(self) -> PrivilegeSshPaths:
        """Allocate a new random leaf under this fixed private runtime parent."""
        leaf = secrets.token_urlsafe(_RUNTIME_ATTEMPT_TOKEN_BYTES)
        return self.for_runtime(self.root.parent / leaf)


@dataclass(frozen=True, slots=True)
class PrivilegeSshLease:
    """A finite connection record, not proof of root broker identity."""

    paths: PrivilegeSshPaths
    host: HostEnrollment
    deadline_monotonic: float
    owner: ProcessEntry | None = None
    control_device: int | None = None
    control_inode: int | None = None

    @classmethod
    def open(
        cls,
        *,
        paths: PrivilegeSshPaths,
        host: HostEnrollment,
        now: float,
        lifetime_seconds: int,
    ) -> PrivilegeSshLease:
        if not math.isfinite(now) or not 0 < lifetime_seconds <= MAX_LIFETIME_SECONDS:
            raise PrivilegeSshError("privilege SSH lifetime must be finite and bounded")
        deadline = now + float(lifetime_seconds)
        if not math.isfinite(deadline) or deadline <= now:
            raise PrivilegeSshError(
                "privilege SSH lifetime cannot produce a finite deadline"
            )
        return cls(paths=paths, host=host, deadline_monotonic=deadline)

    def bind_master(
        self, *, inspector: RuntimeInspector, uid: int, owner_pid: int
    ) -> PrivilegeSshLease:
        """Bind the lease to the inspected private socket and live master process."""
        if owner_pid <= 0:
            raise PrivilegeSshError("invalid privilege SSH control-master PID")
        validate_private_runtime(paths=self.paths, inspector=inspector, uid=uid)
        owner = inspector.inspect_process(owner_pid)
        if (
            owner is None
            or owner.pid != owner_pid
            or owner.uid != uid
            or owner.start_time <= 0
        ):
            raise PrivilegeSshError(
                "privilege SSH control-master process is not owned and live"
            )
        control = inspector.inspect(self.paths.control)
        return replace(
            self,
            owner=owner,
            control_device=control.device,
            control_inode=control.inode,
        )


def render_known_hosts(host: HostEnrollment) -> str:
    """Return only the root-enrolled server pin for this isolated connection."""
    return f"{host.host_id} {host.public_key}\n"


def render_config(lease: PrivilegeSshLease) -> str:
    """Render a dedicated config that neither forwards nor falls back to a proxy."""
    paths = lease.paths
    host = lease.host
    return (
        f"Host {host.host_id}\n"
        f"  HostName {host.address}\n"
        f"  HostKeyAlias {host.host_id}\n"
        f"  Port {host.port}\n"
        "Host *\n"
        "  User ntw\n"
        "  StrictHostKeyChecking yes\n"
        f"  UserKnownHostsFile {_path_quote(paths.known_hosts)}\n"
        "  GlobalKnownHostsFile /dev/null\n"
        "  UpdateHostKeys no\n"
        "  VerifyHostKeyDNS no\n"
        "  ForwardAgent no\n"
        "  ClearAllForwardings yes\n"
        "  ProxyCommand none\n"
        "  ProxyJump none\n"
        "  ControlMaster no\n"
        "  ControlPath none\n"
        "  ControlPersist no\n"
        "  RequestTTY no\n"
        "  PermitLocalCommand no\n"
        "  BatchMode yes\n"
    )


def validate_private_runtime(
    *, paths: PrivilegeSshPaths, inspector: RuntimeInspector, uid: int
) -> None:
    """Refuse a reused master unless its socket and configuration are private and owned."""
    expected = (
        (paths.root, "directory", 0o700),
        (paths.config, "regular", 0o600),
        (paths.known_hosts, "regular", 0o600),
        (paths.identity, "regular", 0o600),
        (paths.control, "socket", 0o600),
    )
    for path, kind, required_mode in expected:
        entry = inspector.inspect(path)
        if (
            entry.kind != kind
            or entry.uid != uid
            or entry.mode & 0o077
            or entry.mode != required_mode
        ):
            raise PrivilegeSshError("privilege SSH runtime must be private and owned")


def _validate_runtime_parent(paths: PrivilegeSshPaths, uid: int) -> None:
    try:
        parent = LocalRuntimeInspector().inspect(paths.root.parent)
    except LookupError as error:
        raise PrivilegeSshError(
            "privilege SSH runtime parent is unavailable"
        ) from error
    if parent.kind != "directory" or parent.uid != uid or parent.mode & 0o077:
        raise PrivilegeSshError(
            "privilege SSH runtime parent must be private and owned"
        )


def _write_private_file(path: Path, contents: bytes) -> None:
    if len(contents) > MAX_PRIVILEGE_RUNTIME_FILE_BYTES:
        raise PrivilegeSshError("privilege SSH runtime file is too large")
    try:
        descriptor = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
        )
    except OSError as error:
        raise PrivilegeSshError(
            "could not create dedicated privilege SSH runtime file"
        ) from error
    failure: OSError | None = None
    try:
        position = 0
        while position < len(contents):
            written = os.write(descriptor, contents[position:])
            if written <= 0:
                raise OSError("short runtime-file write")
            position += written
        os.fsync(descriptor)
    except OSError as error:
        failure = error
    finally:
        os.close(descriptor)
    if failure is None:
        return
    raise PrivilegeSshError(
        "could not write dedicated privilege SSH runtime file"
    ) from failure


@dataclass(frozen=True, slots=True)
class CreatedRuntime:
    """The private objects this invocation created and retains for trusted cleanup."""

    root: RuntimeEntry
    files: tuple[tuple[Path, RuntimeEntry], ...]


def _entry(
    path: Path, kind: Literal["directory", "regular"], mode: int, uid: int
) -> RuntimeEntry:
    try:
        entry = LocalRuntimeInspector().inspect(path)
    except LookupError as error:
        raise PrivilegeSshError(
            "created privilege SSH runtime cannot be inspected"
        ) from error
    if entry.kind != kind or entry.uid != uid or entry.mode != mode:
        raise PrivilegeSshError("created privilege SSH runtime is not private")
    return entry


@contextmanager
def _runtime_creation_lock(parent: Path) -> Generator[None]:
    try:
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as error:
        raise PrivilegeSshError(
            "privilege SSH runtime parent cannot be locked"
        ) from error
    try:
        try:
            flock(descriptor, LOCK_EX | LOCK_NB)
        except BlockingIOError as error:
            raise PrivilegeSshError(
                "privilege SSH runtime parent is busy; retry"
            ) from error
        except OSError as error:
            raise PrivilegeSshError(
                "privilege SSH runtime parent lock failed"
            ) from error
        try:
            yield
        finally:
            flock(descriptor, LOCK_UN)
    finally:
        os.close(descriptor)


def _retained_runtime_count(parent: Path) -> int:
    try:
        with os.scandir(parent) as entries:
            return sum(entry.is_dir(follow_symlinks=False) for entry in entries)
    except OSError as error:
        raise PrivilegeSshError(
            "could not count retained privilege SSH runtimes"
        ) from error


def selected_identity_snapshot(host: HostEnrollment) -> bytes:
    """Read and validate the selected enrolled security-key handle once."""
    return _verified_identity_snapshot(host)


def _verified_identity_snapshot(host: HostEnrollment) -> bytes:
    try:
        return KeyPin(
            handle=host.identity_file,
            label="privilege SSH identity",
            public_key=host.identity_public_key,
            fingerprint=host.identity_fingerprint,
        ).validate_handle()
    except (OSError, ValueError) as error:
        raise PrivilegeSshError(
            "selected security-key identity does not match enrollment"
        ) from error


def create_private_runtime(
    *, paths: PrivilegeSshPaths, host: HostEnrollment, uid: int
) -> CreatedRuntime:
    """Create one retained private master runtime before an opt-in master starts."""
    if uid < 0:
        raise PrivilegeSshError("invalid privilege SSH runtime user")
    _validate_runtime_parent(paths, uid)
    with _runtime_creation_lock(paths.root.parent):
        if (
            _retained_runtime_count(paths.root.parent)
            >= MAX_RETAINED_PRIVILEGE_RUNTIMES
        ):
            raise PrivilegeSshError(
                "retained runtime limit reached; trusted cleanup is required"
            )
        try:
            paths.root.mkdir(mode=0o700)
        except FileExistsError as error:
            raise PrivilegeSshError(
                "dedicated privilege SSH runtime already exists"
            ) from error
        except OSError as error:
            raise PrivilegeSshError(
                "could not create dedicated privilege SSH runtime"
            ) from error
    root = _entry(paths.root, "directory", 0o700, uid)
    created_files: list[tuple[Path, RuntimeEntry]] = []
    try:
        _write_private_file(paths.identity, selected_identity_snapshot(host))
        created_files.append(
            (paths.identity, _entry(paths.identity, "regular", 0o600, uid))
        )
        _write_private_file(
            paths.config,
            render_config(
                PrivilegeSshLease(paths=paths, host=host, deadline_monotonic=0.0)
            ).encode("utf-8"),
        )
        created_files.append(
            (paths.config, _entry(paths.config, "regular", 0o600, uid))
        )
        _write_private_file(paths.known_hosts, render_known_hosts(host).encode("utf-8"))
        created_files.append(
            (paths.known_hosts, _entry(paths.known_hosts, "regular", 0o600, uid))
        )
    except PrivilegeSshError:
        raise
    except OSError as error:
        raise PrivilegeSshError(
            "could not create private privilege SSH runtime"
        ) from error
    return CreatedRuntime(root=root, files=tuple(created_files))


def _validate_bound_master(
    *, lease: PrivilegeSshLease, inspector: RuntimeInspector, uid: int
) -> None:
    if (
        lease.owner is None
        or lease.control_device is None
        or lease.control_inode is None
    ):
        raise ColdPrivilegeConnection(
            "open the dedicated privilege SSH connection first"
        )
    try:
        validate_private_runtime(paths=lease.paths, inspector=inspector, uid=uid)
        owner = inspector.inspect_process(lease.owner.pid)
        control = inspector.inspect(lease.paths.control)
    except (LookupError, OSError, PrivilegeSshError) as error:
        raise ColdPrivilegeConnection(
            "open the dedicated privilege SSH connection first"
        ) from error
    if (
        owner != lease.owner
        or control.device != lease.control_device
        or control.inode != lease.control_inode
    ):
        raise ColdPrivilegeConnection(
            "open the dedicated privilege SSH connection first"
        )


def _sterile_environment(environment: Mapping[str, str]) -> dict[str, str]:
    result = {
        key: value
        for key, value in environment.items()
        if key not in {"SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"}
    }
    result["SSH_ASKPASS_REQUIRE"] = "never"
    return result


def _master_environment(environment: Mapping[str, str]) -> dict[str, str]:
    askpass = environment.get("SSH_ASKPASS")
    if askpass is None or _ssh_path(askpass) != askpass:
        raise PrivilegeSshError(
            "a contextual SSH askpass executable is required to open the master"
        )
    result = {
        key: value
        for key, value in environment.items()
        if key not in {"SSH_AUTH_SOCK", "SSH_ASKPASS_REQUIRE"}
    }
    result["SSH_ASKPASS_REQUIRE"] = "force"
    return result


def _ssh_path(ssh: str) -> str:
    path = Path(ssh)
    if (
        not path.is_absolute()
        or "\0" in ssh
        or any(character.isspace() for character in ssh)
    ):
        raise PrivilegeSshError(
            "SSH executable path must be absolute and contain no whitespace"
        )
    return ssh


def _passenger_options(lease: PrivilegeSshLease, ssh: str) -> tuple[str, ...]:
    return (
        _ssh_path(ssh),
        "-F",
        str(lease.paths.config),
        "-S",
        str(lease.paths.control),
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPersist=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ProxyCommand=/usr/bin/false",
        "-o",
        "ProxyJump=none",
        "-o",
        "BatchMode=yes",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "HostbasedAuthentication=no",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        "IdentityAgent=none",
    )


def check_master_argv(lease: PrivilegeSshLease, ssh: str) -> tuple[str, ...]:
    """Build the no-auth master liveness check that precedes every passenger."""
    return (*_passenger_options(lease, ssh), "-O", "check", lease.host.host_id)


def master_argv(*, lease: PrivilegeSshLease, ssh: str) -> tuple[str, ...]:
    """Build the separately announced finite master; it uses no general agent."""
    return (
        _ssh_path(ssh),
        "-F",
        str(lease.paths.config),
        "-S",
        str(lease.paths.control),
        "-o",
        "ControlMaster=yes",
        "-o",
        "ControlPersist=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ProxyJump=none",
        "-o",
        "IdentityAgent=none",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        f"IdentityFile={lease.paths.identity}",
        "-o",
        "BatchMode=no",
        "-N",
        lease.host.host_id,
    )


def open_master(
    *,
    lease: PrivilegeSshLease,
    clock: Callable[[], float],
    inspector: RuntimeInspector,
    uid: int,
    starter: MasterStarter,
    ssh: str,
    environment: Mapping[str, str],
    sleep: Callable[[float], None],
    reaper: MasterReaper | None = None,
    startup_timeout_seconds: float = 120.0,
) -> PrivilegeSshLease:
    """Start and bind exactly one finite master using the contextual askpass program."""
    started_at = clock()
    if not math.isfinite(started_at) or started_at >= lease.deadline_monotonic:
        raise ColdPrivilegeConnection("privilege SSH connection is expired")
    if (
        not math.isfinite(startup_timeout_seconds)
        or not 0.0 < startup_timeout_seconds <= 120.0
    ):
        raise PrivilegeSshError(
            "privilege SSH startup timeout must be finite and bounded"
        )
    attempt = replace(lease, paths=lease.paths.fresh_attempt())
    _validate_runtime_parent(attempt.paths, uid)
    master_environment = _master_environment(environment)
    created = create_private_runtime(paths=attempt.paths, host=attempt.host, uid=uid)
    try:
        owner_pid = starter.start(
            master_argv(lease=attempt, ssh=ssh), environment=master_environment
        )
    except ColdPrivilegeConnection:
        raise
    except (OSError, PrivilegeSshError) as error:
        raise ColdPrivilegeConnection(
            "could not open the dedicated privilege SSH connection"
        ) from error
    startup_deadline = min(
        attempt.deadline_monotonic, started_at + startup_timeout_seconds
    )
    while True:
        now = clock()
        try:
            owner = inspector.inspect_process(owner_pid)
        except LookupError as error:
            raise ColdPrivilegeConnection(
                "dedicated privilege SSH master process cannot be inspected"
            ) from error
        if owner is None or owner.pid != owner_pid or owner.uid != uid:
            raise ColdPrivilegeConnection(
                "dedicated privilege SSH master stopped before becoming ready"
            )
        if not math.isfinite(now) or now >= attempt.deadline_monotonic:
            starter.stop(owner)
            raise ColdPrivilegeConnection(
                "privilege SSH connection expired while starting"
            )
        if now >= startup_deadline:
            starter.stop(owner)
            raise ColdPrivilegeConnection(
                "dedicated privilege SSH master did not become ready"
            )
        try:
            bound = attempt.bind_master(
                inspector=inspector, uid=uid, owner_pid=owner_pid
            )
        except LookupError, PrivilegeSshError:
            sleep(0.05)
            continue
        if bound.owner is None:
            starter.stop(owner)
            raise ColdPrivilegeConnection(
                "dedicated privilege SSH master lost its process identity"
            )
        try:
            (ProcessMasterReaper() if reaper is None else reaper).arm(
                lease=bound,
                owner=bound.owner,
                created=created,
                clock=clock,
                inspector=inspector,
                uid=uid,
                starter=starter,
            )
        except Exception as error:
            starter.stop(bound.owner)
            raise ColdPrivilegeConnection(
                "could not arm the finite privilege SSH connection"
            ) from error
        return bound


def stop_expired_master(
    *,
    lease: PrivilegeSshLease,
    clock: Callable[[], float],
    inspector: RuntimeInspector,
    uid: int,
    starter: MasterStarter,
    created: CreatedRuntime | None = None,
) -> bool:
    """Stop only the still-bound master once its finite lease has elapsed; retain its files."""
    now = clock()
    if math.isfinite(now) and now < lease.deadline_monotonic:
        return False
    try:
        _validate_bound_master(lease=lease, inspector=inspector, uid=uid)
    except ColdPrivilegeConnection:
        return False
    if lease.owner is None:
        return False
    return starter.stop(lease.owner)


def passenger_argv(
    lease: PrivilegeSshLease, ssh: str, command: Sequence[str]
) -> tuple[str, ...]:
    """Build a no-auth request that fails if the master disappears after the check."""
    if not command or any(_REMOTE_WORD.fullmatch(word) is None for word in command):
        raise PrivilegeSshError("privilege broker command contains unsupported bytes")
    return (*_passenger_options(lease, ssh), lease.host.host_id, *command)


@final
class _LiveLease:
    """Keep check and passenger construction together so callers cannot skip the check."""

    def __init__(self, *, lease: PrivilegeSshLease, now: float) -> None:
        if not math.isfinite(now) or now >= lease.deadline_monotonic:
            raise ColdPrivilegeConnection("privilege SSH connection is expired")
        self.lease: PrivilegeSshLease = lease

    def require_current(self, now: float) -> None:
        if not math.isfinite(now) or now >= self.lease.deadline_monotonic:
            raise ColdPrivilegeConnection("privilege SSH connection is expired")


@dataclass(frozen=True, slots=True)
class PreparedPassenger:
    """A checked no-auth SSH passenger command and its sterile environment."""

    argv: tuple[str, ...]
    environment: dict[str, str]


def prepare_passenger(
    *,
    lease: PrivilegeSshLease,
    clock: Callable[[], float],
    inspector: RuntimeInspector,
    uid: int,
    runner: SshRunner,
    ssh: str,
    command: Sequence[str],
    environment: Mapping[str, str],
) -> PreparedPassenger:
    """Check a bound master once and return its only permitted no-auth passenger."""
    live, sterile_environment = _checked_passenger(
        lease=lease,
        clock=clock,
        inspector=inspector,
        uid=uid,
        runner=runner,
        ssh=ssh,
        environment=environment,
    )
    return PreparedPassenger(
        argv=passenger_argv(live.lease, ssh, command), environment=sterile_environment
    )


def _checked_passenger(
    *,
    lease: PrivilegeSshLease,
    clock: Callable[[], float],
    inspector: RuntimeInspector,
    uid: int,
    runner: SshRunner,
    ssh: str,
    environment: Mapping[str, str],
) -> tuple[_LiveLease, dict[str, str]]:
    live = _LiveLease(lease=lease, now=clock())
    _validate_bound_master(lease=live.lease, inspector=inspector, uid=uid)
    sterile_environment = _sterile_environment(environment)
    if (
        runner.run(check_master_argv(live.lease, ssh), environment=sterile_environment)
        != 0
    ):
        raise ColdPrivilegeConnection(
            "open the dedicated privilege SSH connection first"
        )
    live.require_current(clock())
    return live, sterile_environment


def prepare_passenger_after_check(
    *,
    lease: PrivilegeSshLease,
    clock: Callable[[], float],
    inspector: RuntimeInspector,
    uid: int,
    runner: SshRunner,
    ssh: str,
    command_factory: Callable[[float], Sequence[str]],
    environment: Mapping[str, str],
) -> PreparedPassenger:
    """Build a deadline-dependent passenger only after its master check succeeds."""
    live, sterile_environment = _checked_passenger(
        lease=lease,
        clock=clock,
        inspector=inspector,
        uid=uid,
        runner=runner,
        ssh=ssh,
        environment=environment,
    )
    command = command_factory(clock())
    live.require_current(clock())
    return PreparedPassenger(
        argv=passenger_argv(live.lease, ssh, command), environment=sterile_environment
    )


def execute_passenger(
    *,
    lease: PrivilegeSshLease,
    clock: Callable[[], float],
    inspector: RuntimeInspector,
    uid: int,
    runner: SshRunner,
    ssh: str,
    command: Sequence[str],
    environment: Mapping[str, str],
) -> int:
    """Check the finite master once, then issue one passenger with no fallback auth."""
    prepared = prepare_passenger(
        lease=lease,
        clock=clock,
        inspector=inspector,
        uid=uid,
        runner=runner,
        ssh=ssh,
        command=command,
        environment=environment,
    )
    return runner.run(prepared.argv, environment=prepared.environment)

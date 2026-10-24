"""Dedicated, non-forwarding SSH transport primitives for privilege RPC.

This module only renders configuration and asks an injected runner to use an
already-open control master. It never creates a master, authenticates, or
opens a security key. The caller must create the finite master separately.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, final

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from typing import Literal


MAX_LIFETIME_SECONDS = 86_400
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}\Z")
_PUBLIC_KEY = re.compile(r"ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]{16,}(?: [ -~]{1,120})?\Z")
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
        """Return the current process identity, or None when the PID is absent."""
        ...


def _host_text(value: str, label: str) -> str:
    if _HOST.fullmatch(value) is None:
        raise PrivilegeSshError(f"invalid {label}")
    return value


def _path_quote(path: Path) -> str:
    return '"' + str(path).replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass(frozen=True, slots=True)
class HostEnrollment:
    """One root-enrolled SSH host pin; broker identity verification is separate."""

    host_id: str
    address: str
    port: int
    public_key: str
    identity_file: Path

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


@dataclass(frozen=True, slots=True)
class PrivilegeSshPaths:
    """Private runtime paths dedicated to exactly one privilege control master."""

    root: Path
    config: Path
    known_hosts: Path
    control: Path

    @classmethod
    def for_runtime(cls, runtime: Path) -> PrivilegeSshPaths:
        if (
            not runtime.is_absolute()
            or len(runtime.parts) < 2
            or ".." in runtime.parts
            or "\0" in str(runtime)
        ):
            raise PrivilegeSshError("privilege SSH runtime path must be a bounded absolute path")
        paths = cls(
            root=runtime,
            config=runtime / "config",
            known_hosts=runtime / "known_hosts",
            control=runtime / "control",
        )
        if len(str(paths.control).encode()) >= 100:
            raise PrivilegeSshError("privilege SSH control path is too long")
        return paths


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
        return cls(paths=paths, host=host, deadline_monotonic=now + float(lifetime_seconds))

    def bind_master(
        self, *, inspector: RuntimeInspector, uid: int, owner_pid: int
    ) -> PrivilegeSshLease:
        """Bind the lease to the inspected private socket and live master process."""
        if owner_pid <= 0:
            raise PrivilegeSshError("invalid privilege SSH control-master PID")
        validate_private_runtime(paths=self.paths, inspector=inspector, uid=uid)
        owner = inspector.inspect_process(owner_pid)
        if owner is None or owner.pid != owner_pid or owner.uid != uid or owner.start_time <= 0:
            raise PrivilegeSshError("privilege SSH control-master process is not owned and live")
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
        (paths.control, "socket", 0o600),
    )
    for path, kind, required_mode in expected:
        entry = inspector.inspect(path)
        if entry.kind != kind or entry.uid != uid or entry.mode & 0o077 or entry.mode != required_mode:
            raise PrivilegeSshError("privilege SSH runtime must be private and owned")


def _validate_bound_master(
    *, lease: PrivilegeSshLease, inspector: RuntimeInspector, uid: int
) -> None:
    if lease.owner is None or lease.control_device is None or lease.control_inode is None:
        raise ColdPrivilegeConnection("open the dedicated privilege SSH connection first")
    try:
        validate_private_runtime(paths=lease.paths, inspector=inspector, uid=uid)
        owner = inspector.inspect_process(lease.owner.pid)
        control = inspector.inspect(lease.paths.control)
    except (LookupError, OSError, PrivilegeSshError) as error:
        raise ColdPrivilegeConnection("open the dedicated privilege SSH connection first") from error
    if (
        owner != lease.owner
        or control.device != lease.control_device
        or control.inode != lease.control_inode
    ):
        raise ColdPrivilegeConnection("open the dedicated privilege SSH connection first")


def _sterile_environment(environment: Mapping[str, str]) -> dict[str, str]:
    result = {
        key: value
        for key, value in environment.items()
        if key not in {"SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"}
    }
    result["SSH_ASKPASS_REQUIRE"] = "never"
    return result


def _ssh_path(ssh: str) -> str:
    path = Path(ssh)
    if not path.is_absolute() or "\0" in ssh or any(character.isspace() for character in ssh):
        raise PrivilegeSshError("SSH executable path must be absolute and contain no whitespace")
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
        f"IdentityFile={lease.host.identity_file}",
        "-o",
        "BatchMode=no",
        "-N",
        lease.host.host_id,
    )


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
    live = _LiveLease(lease=lease, now=clock())
    _validate_bound_master(lease=live.lease, inspector=inspector, uid=uid)
    sterile_environment = _sterile_environment(environment)
    if runner.run(check_master_argv(live.lease, ssh), environment=sterile_environment) != 0:
        raise ColdPrivilegeConnection("open the dedicated privilege SSH connection first")
    live.require_current(clock())
    return runner.run(
        passenger_argv(live.lease, ssh, command), environment=sterile_environment
    )

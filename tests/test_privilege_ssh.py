"""Contracts for the dedicated, non-forwarding privilege SSH control connection."""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_ssh as module
import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence


@pytest.fixture(name="tmp_path")
def short_tmp_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Keep AF_UNIX control paths short under pytest-xdist worker directories."""
    return tmp_path_factory.mktemp("s")


@dataclass
class _Clock:
    value: float = 1_000.0

    def monotonic(self) -> float:
        return self.value


@dataclass
class _Runtime:
    entries: dict[Path, module.RuntimeEntry]
    processes: dict[int, module.ProcessEntry]

    def inspect(self, path: Path) -> module.RuntimeEntry:
        return self.entries[path]

    def inspect_process(self, pid: int) -> module.ProcessEntry | None:
        return self.processes.get(pid)


@dataclass
class _Runner:
    results: list[int] = field(default_factory=lambda: [0, 0])
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)
    after_run: Callable[[], None] | None = None

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls.append((tuple(argv), dict(environment)))
        if self.after_run is not None:
            self.after_run()
        if not self.results:
            raise AssertionError("test supplied too few SSH results")
        return self.results.pop(0)


@dataclass
class _SocketStarter:
    control: Path
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)
    listener: socket.socket | None = None
    stopped: list[int] = field(default_factory=list)

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls.append((tuple(argv), dict(environment)))
        self.control = Path(argv[argv.index("-S") + 1])
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.control))
        self.control.chmod(0o600)
        return os.getpid()

    def stop(self, owner: module.ProcessEntry) -> bool:
        self.stopped.append(owner.pid)
        return True


@dataclass
class _StalledStarter:
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)
    stopped: list[int] = field(default_factory=list)

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls.append((tuple(argv), dict(environment)))
        return os.getpid()

    def stop(self, owner: module.ProcessEntry) -> bool:
        self.stopped.append(owner.pid)
        return True


@dataclass
class _Reaper:
    calls: list[tuple[module.PrivilegeSshLease, module.ProcessEntry]] = field(
        default_factory=list
    )

    def arm(
        self,
        *,
        lease: module.PrivilegeSshLease,
        owner: module.ProcessEntry,
        created: object,
        clock: Callable[[], float],
        inspector: module.RuntimeInspector,
        uid: int,
        starter: module.MasterStarter,
    ) -> None:
        self.calls.append((lease, owner))


@dataclass
class _FailingReaper:
    def arm(
        self,
        *,
        lease: module.PrivilegeSshLease,
        owner: module.ProcessEntry,
        created: object,
        clock: Callable[[], float],
        inspector: module.RuntimeInspector,
        uid: int,
        starter: module.MasterStarter,
    ) -> None:
        raise module.PrivilegeSshError("injected deadline reaper failure")


def _enrollment(
    identity_file: Path = Path("/home/ntw/.ssh/id_ed25519_sk_privilege_basement"),
) -> module.HostEnrollment:
    identity_public_key, identity_fingerprint = _security_key_public(1)
    return module.HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=identity_file,
        identity_public_key=identity_public_key,
        identity_fingerprint=identity_fingerprint,
    )


def _security_key_public(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    public_key = f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public_key, fingerprint


def _security_key_handle(tmp_path: Path) -> Path:
    from test_sshkey import ED25519_SK, write_sk

    return write_sk(tmp_path / "source-handle", ED25519_SK, 0x05)


def _runtime_payload(path: Path, entry: module.RuntimeEntry) -> dict[str, str | int]:
    return {
        "path": str(path),
        "device": entry.device,
        "inode": entry.inode,
    }


def _lease(clock: _Clock) -> module.PrivilegeSshLease:
    return module.PrivilegeSshLease.open(
        paths=module.PrivilegeSshPaths.for_runtime(
            Path("/run/user/1000/omarchy-privilege/ssh-main")
        ),
        host=_enrollment(),
        now=clock.monotonic(),
        lifetime_seconds=600,
    )


def _live_runtime(lease: module.PrivilegeSshLease) -> _Runtime:
    paths = lease.paths
    return _Runtime(
        entries={
            paths.root: module.RuntimeEntry("directory", 1000, 0o700, 1, 10),
            paths.config: module.RuntimeEntry("regular", 1000, 0o600, 1, 11),
            paths.known_hosts: module.RuntimeEntry("regular", 1000, 0o600, 1, 12),
            paths.identity: module.RuntimeEntry("regular", 1000, 0o600, 1, 14),
            paths.control: module.RuntimeEntry("socket", 1000, 0o600, 1, 13),
        },
        processes={4242: module.ProcessEntry(pid=4242, start_time=99, uid=1000)},
    )


def _bound_lease(clock: _Clock) -> tuple[module.PrivilegeSshLease, _Runtime]:
    lease = _lease(clock)
    runtime = _live_runtime(lease)
    return (
        lease.bind_master(
            inspector=runtime,
            uid=1000,
            owner_pid=4242,
        ),
        runtime,
    )


def test_config_has_dedicated_host_pin_and_disables_forwarding() -> None:
    clock = _Clock()
    lease = _lease(clock)

    known_hosts = module.render_known_hosts(_enrollment())
    config = module.render_config(lease)

    assert known_hosts == (
        "basement ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement\n"
    )
    assert (
        'UserKnownHostsFile "/run/user/1000/omarchy-privilege/ssh-main/known_hosts"'
        in config
    )
    assert "GlobalKnownHostsFile /dev/null" in config
    for setting in (
        "StrictHostKeyChecking yes",
        "ForwardAgent no",
        "ClearAllForwardings yes",
        "ProxyCommand none",
        "ProxyJump none",
        "ControlMaster no",
        "ControlPath none",
        "ControlPersist no",
    ):
        assert setting in config
    assert (
        "Host basement\n  HostName 100.64.0.12\n  HostKeyAlias basement\n  Port 22\n"
        in config
    )


def test_runtime_paths_are_bounded_absolute_and_dedicated() -> None:
    paths = module.PrivilegeSshPaths.for_runtime(
        Path("/run/user/1000/omarchy-privilege/ssh-main")
    )

    assert paths.control == Path("/run/user/1000/omarchy-privilege/ssh-main/control")
    assert paths.config == Path("/run/user/1000/omarchy-privilege/ssh-main/config")
    assert paths.known_hosts == Path(
        "/run/user/1000/omarchy-privilege/ssh-main/known_hosts"
    )
    for unsafe in (Path("relative"), Path("/run/user/1000/../evil"), Path("/")):
        with pytest.raises(module.PrivilegeSshError):
            module.PrivilegeSshPaths.for_runtime(unsafe)


def test_private_runtime_validation_requires_owned_private_files_and_socket() -> None:
    paths = module.PrivilegeSshPaths.for_runtime(
        Path("/run/user/1000/omarchy-privilege/ssh-main")
    )

    inspector = _Runtime(
        entries={
            paths.root: module.RuntimeEntry("directory", 1000, 0o700, 1, 10),
            paths.config: module.RuntimeEntry("regular", 1000, 0o600, 1, 11),
            paths.known_hosts: module.RuntimeEntry("regular", 1000, 0o600, 1, 12),
            paths.identity: module.RuntimeEntry("regular", 1000, 0o600, 1, 14),
            paths.control: module.RuntimeEntry("socket", 1000, 0o600, 1, 13),
        },
        processes={},
    )
    module.validate_private_runtime(paths=paths, inspector=inspector, uid=1000)
    inspector.entries[paths.control] = module.RuntimeEntry("socket", 1001, 0o600, 1, 13)
    with pytest.raises(module.PrivilegeSshError):
        module.validate_private_runtime(paths=paths, inspector=inspector, uid=1000)


@pytest.mark.parametrize("lifetime", [0, -1, 86_401])
def test_lease_refuses_nonfinite_or_overlong_lifetime(lifetime: int) -> None:
    with pytest.raises(module.PrivilegeSshError):
        module.PrivilegeSshLease.open(
            paths=module.PrivilegeSshPaths.for_runtime(
                Path("/run/user/1000/omarchy-privilege/ssh")
            ),
            host=_enrollment(),
            now=1.0,
            lifetime_seconds=lifetime,
        )


def test_passenger_checks_live_master_then_forbids_every_fresh_auth_path() -> None:
    clock = _Clock()
    runner = _Runner()
    lease, runtime = _bound_lease(clock)

    result = module.execute_passenger(
        lease=lease,
        clock=clock.monotonic,
        inspector=runtime,
        uid=1000,
        runner=runner,
        ssh="/usr/bin/ssh",
        command=("/usr/lib/omarchy-privilege/broker-relay", "status"),
        environment={
            "SSH_AUTH_SOCK": "/tmp/agent",
            "SSH_ASKPASS": "/tmp/askpass",
            "LANG": "C",
        },
    )

    assert result == 0
    assert len(runner.calls) == 2
    check_argv, check_environment = runner.calls[0]
    passenger_argv, passenger_environment = runner.calls[1]
    assert check_argv[-3:] == ("-O", "check", "basement")
    assert "SSH_AUTH_SOCK" not in check_environment
    assert "SSH_ASKPASS" not in check_environment
    assert passenger_argv[-3:] == (
        "basement",
        "/usr/lib/omarchy-privilege/broker-relay",
        "status",
    )
    for option in (
        "ControlMaster=no",
        "ControlPersist=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ProxyCommand=/usr/bin/false",
        "ProxyJump=none",
        "BatchMode=yes",
        "PubkeyAuthentication=no",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "HostbasedAuthentication=no",
        "GSSAPIAuthentication=no",
        "IdentityAgent=none",
    ):
        assert option in passenger_argv
    assert passenger_environment["SSH_ASKPASS_REQUIRE"] == "never"


def test_master_argv_is_separate_finite_and_has_no_agent_forwarding() -> None:
    lease = _lease(_Clock())

    argv = module.master_argv(
        lease=lease,
        ssh="/usr/bin/ssh",
    )

    for option in (
        "ControlMaster=yes",
        "ControlPersist=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ProxyCommand=none",
        "ProxyJump=none",
        "IdentityAgent=none",
        "IdentitiesOnly=yes",
        "IdentityFile=/run/user/1000/omarchy-privilege/ssh-main/identity",
        "BatchMode=no",
    ):
        assert option in argv
    assert argv[-2:] == ("-N", "basement")


def test_dead_or_expired_master_fails_before_passenger_without_a_retry() -> None:
    clock = _Clock()
    lease, runtime = _bound_lease(clock)
    runner = _Runner(results=[1])

    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            runner=runner,
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )
    assert len(runner.calls) == 1

    clock.value += 600.0
    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            runner=runner,
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )
    assert len(runner.calls) == 1


def test_master_can_disappear_after_check_without_triggering_authentication() -> None:
    clock = _Clock()
    runner = _Runner(results=[0, 255])

    lease, runtime = _bound_lease(clock)
    result = module.execute_passenger(
        lease=lease,
        clock=clock.monotonic,
        inspector=runtime,
        uid=1000,
        runner=runner,
        ssh="/usr/bin/ssh",
        command=("true",),
        environment={"SSH_AUTH_SOCK": "/tmp/agent"},
    )

    assert result == 255
    assert len(runner.calls) == 2
    assert "PubkeyAuthentication=no" in runner.calls[1][0]
    assert "SSH_AUTH_SOCK" not in runner.calls[1][1]


def test_replaced_socket_or_dead_owner_refuses_before_control_check() -> None:
    clock = _Clock()
    lease, runtime = _bound_lease(clock)
    runtime.entries[lease.paths.control] = module.RuntimeEntry(
        "socket", 1000, 0o600, 1, 14
    )

    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            runner=_Runner(),
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )

    lease, runtime = _bound_lease(clock)
    del runtime.processes[4242]
    runner = _Runner()
    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            runner=runner,
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )
    assert runner.calls == []

    lease, runtime = _bound_lease(clock)
    runtime.processes[4242] = module.ProcessEntry(pid=4242, start_time=100, uid=1000)
    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            runner=_Runner(),
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )


def test_deadline_is_checked_again_after_control_check() -> None:
    clock = _Clock(value=1_000.0)
    lease, runtime = _bound_lease(clock)
    runner = _Runner(after_run=lambda: setattr(clock, "value", 1_600.0))

    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            runner=runner,
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )
    assert len(runner.calls) == 1


def test_host_or_command_injection_is_refused_before_control_check() -> None:
    clock = _Clock()
    runner = _Runner()
    with pytest.raises(module.PrivilegeSshError):
        module.HostEnrollment(
            host_id="bad host",
            address="100.64.0.12",
            port=22,
            public_key="ssh-ed25519 key",
            identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_privilege_basement"),
            identity_public_key=_security_key_public(1)[0],
            identity_fingerprint=_security_key_public(1)[1],
        )
    with pytest.raises(module.PrivilegeSshError):
        module.execute_passenger(
            lease=_lease(clock),
            clock=clock.monotonic,
            inspector=_live_runtime(_lease(clock)),
            uid=1000,
            runner=runner,
            ssh="ssh with spaces",
            command=(),
            environment={},
        )
    assert runner.calls == []


def test_open_master_creates_a_private_runtime_and_forces_contextual_askpass(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    starter = _SocketStarter(paths.control)
    reaper = _Reaper()

    bound = module.open_master(
        lease=lease,
        clock=lambda: 1_000.0,
        inspector=module.LocalRuntimeInspector(),
        uid=os.getuid(),
        starter=starter,
        ssh="/usr/bin/ssh",
        environment={
            "SSH_AUTH_SOCK": "/tmp/general-agent",
            "SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass",
            "SSH_ASKPASS_REQUIRE": "never",
            "LANG": "C",
        },
        sleep=lambda _seconds: None,
        reaper=reaper,
    )
    assert starter.listener is not None
    try:
        assert bound.owner is not None
        assert bound.owner.pid == os.getpid()
        assert bound.paths.config.read_text(encoding="utf-8") == module.render_config(
            bound
        )
        assert bound.paths.known_hosts.read_text(
            encoding="utf-8"
        ) == module.render_known_hosts(bound.host)
        assert bound.paths.root.stat().st_mode & 0o777 == 0o700
        assert bound.paths.config.stat().st_mode & 0o777 == 0o600
        assert bound.paths.known_hosts.stat().st_mode & 0o777 == 0o600
        argv, environment = starter.calls[0]
        assert "ForwardAgent=no" in argv
        assert "IdentityAgent=none" in argv
        assert environment["SSH_ASKPASS_REQUIRE"] == "force"
        assert environment["SSH_ASKPASS"] == "/home/ntw/.local/bin/omarchy-ssh-askpass"
        assert "SSH_AUTH_SOCK" not in environment
        assert reaper.calls == [(bound, bound.owner)]
    finally:
        starter.listener.close()


def test_open_master_refuses_a_missing_contextual_askpass_before_start(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    starter = _SocketStarter(paths.control)

    with pytest.raises(module.PrivilegeSshError):
        module.open_master(
            lease=lease,
            clock=lambda: 1_000.0,
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=starter,
            ssh="/usr/bin/ssh",
            environment={},
            sleep=lambda _seconds: None,
        )
    assert starter.calls == []
    assert not paths.root.exists()


def test_open_master_refuses_an_expired_lease_before_creating_runtime(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    starter = _SocketStarter(paths.control)

    with pytest.raises(module.ColdPrivilegeConnection):
        module.open_master(
            lease=lease,
            clock=lambda: 1_600.0,
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=starter,
            ssh="/usr/bin/ssh",
            environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
            sleep=lambda _seconds: None,
        )
    assert starter.calls == []
    assert not paths.root.exists()


def test_open_master_stops_a_master_that_never_creates_the_private_socket(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    clock_values = iter((1_000.0, 1_000.0, 1_000.1))
    starter = _StalledStarter()

    with pytest.raises(module.ColdPrivilegeConnection):
        module.open_master(
            lease=lease,
            clock=lambda: next(clock_values),
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=starter,
            ssh="/usr/bin/ssh",
            environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
            sleep=lambda _seconds: None,
            startup_timeout_seconds=0.05,
        )

    assert starter.stopped == [os.getpid()]
    assert not paths.control.exists()


def test_open_master_stops_when_the_lease_expires_during_startup(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=1,
    )
    clock_values = iter((1_000.0, 1_001.0))
    starter = _StalledStarter()

    with pytest.raises(module.ColdPrivilegeConnection):
        module.open_master(
            lease=lease,
            clock=lambda: next(clock_values),
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=starter,
            ssh="/usr/bin/ssh",
            environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
            sleep=lambda _seconds: None,
        )

    assert starter.stopped == [os.getpid()]


def test_expiry_stops_only_the_still_bound_control_master() -> None:
    clock = _Clock(value=1_000.0)
    lease, runtime = _bound_lease(clock)
    clock.value = 1_600.0
    starter = _StalledStarter()

    assert module.stop_expired_master(
        lease=lease,
        clock=clock.monotonic,
        inspector=runtime,
        uid=1000,
        starter=starter,
    )
    assert starter.stopped == [4242]

    runtime.processes[4242] = module.ProcessEntry(pid=4242, start_time=100, uid=1000)
    assert not module.stop_expired_master(
        lease=lease,
        clock=clock.monotonic,
        inspector=runtime,
        uid=1000,
        starter=starter,
    )
    assert starter.stopped == [4242]


def test_process_reaper_outlives_its_caller_and_cleans_only_after_master_exit(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    paths.root.mkdir(mode=0o700)
    for path in (paths.config, paths.known_hosts, paths.identity):
        path.write_bytes(b"fixture")
        path.chmod(0o600)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(paths.control))
    paths.control.chmod(0o600)
    master = subprocess.Popen(["/usr/bin/sleep", "30"], stdin=subprocess.DEVNULL)
    inspector = module.LocalRuntimeInspector()
    try:
        owner = inspector.inspect_process(master.pid)
        assert owner is not None
        control = inspector.inspect(paths.control)
        created = module.CreatedRuntime(
            root=inspector.inspect(paths.root),
            files=tuple(
                (path, inspector.inspect(path))
                for path in (paths.config, paths.known_hosts, paths.identity)
            ),
        )
        lease = module.PrivilegeSshLease.open(
            paths=paths,
            host=_enrollment(),
            now=time.monotonic(),
            lifetime_seconds=1,
        )
        expired = replace(
            lease,
            deadline_monotonic=time.monotonic() - 0.01,
            owner=owner,
            control_device=control.device,
            control_inode=control.inode,
        )

        payload = {
            "root": str(paths.root),
            "config": str(paths.config),
            "known_hosts": str(paths.known_hosts),
            "identity": str(paths.identity),
            "control": str(paths.control),
            "owner_pid": owner.pid,
            "owner_start": owner.start_time,
            "control_device": control.device,
            "control_inode": control.inode,
            "root_device": created.root.device,
            "root_inode": created.root.inode,
            "file_devices": [entry.device for _, entry in created.files],
            "file_inodes": [entry.inode for _, entry in created.files],
            "deadline": expired.deadline_monotonic,
            "uid": os.getuid(),
        }
        driver = """
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import privilege_ssh as ssh

spec = json.loads(sys.argv[2])
paths = ssh.PrivilegeSshPaths(
    root=Path(spec["root"]),
    config=Path(spec["config"]),
    known_hosts=Path(spec["known_hosts"]),
    identity=Path(spec["identity"]),
    control=Path(spec["control"]),
)
owner = ssh.ProcessEntry(spec["owner_pid"], spec["owner_start"], spec["uid"])
lease = ssh.PrivilegeSshLease(
    paths=paths,
    host=object(),
    deadline_monotonic=spec["deadline"],
    owner=owner,
    control_device=spec["control_device"],
    control_inode=spec["control_inode"],
)
files = tuple(
    (path, ssh.RuntimeEntry("regular", spec["uid"], 0o600, device, inode))
    for path, device, inode in zip(
        (paths.config, paths.known_hosts, paths.identity),
        spec["file_devices"],
        spec["file_inodes"],
        strict=True,
    )
)
created = ssh.CreatedRuntime(
    root=ssh.RuntimeEntry("directory", spec["uid"], 0o700, spec["root_device"], spec["root_inode"]),
    files=files,
)
ssh.ProcessMasterReaper().arm(
    lease=lease,
    owner=owner,
    created=created,
    clock=lambda: 1.0,
    inspector=ssh.LocalRuntimeInspector(),
    uid=spec["uid"],
    starter=object(),
)
"""
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                driver,
                str(Path(__file__).parent.parent / "lib"),
                json.dumps(payload),
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3,
        )
        assert completed.returncode == 0, completed.stderr

        deadline = time.monotonic() + 3.0
        while master.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert master.poll() is not None
        assert paths.root.exists()
    finally:
        listener.close()
        if master.poll() is None:
            master.kill()
            master.wait(timeout=3)


def test_master_startup_failure_stops_the_bound_master_and_retains_its_runtime(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    starter = _SocketStarter(paths.control)

    with pytest.raises(module.ColdPrivilegeConnection):
        module.open_master(
            lease=lease,
            clock=lambda: 1_000.0,
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=starter,
            ssh="/usr/bin/ssh",
            environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
            sleep=lambda _seconds: None,
            reaper=_FailingReaper(),
        )

    assert starter.stopped == [os.getpid()]
    assert starter.control.parent.joinpath("config").exists()
    assert starter.control.parent.exists()
    assert starter.listener is not None
    starter.listener.close()


def test_open_master_reconnects_with_a_fresh_runtime_after_reaper_failure(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    failed_starter = _SocketStarter(paths.control)

    with pytest.raises(module.ColdPrivilegeConnection):
        module.open_master(
            lease=lease,
            clock=lambda: 1_000.0,
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=failed_starter,
            ssh="/usr/bin/ssh",
            environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
            sleep=lambda _seconds: None,
            reaper=_FailingReaper(),
        )
    assert failed_starter.listener is not None
    failed_starter.listener.close()

    retry_starter = _SocketStarter(paths.control)
    retry_reaper = _Reaper()
    retry = module.open_master(
        lease=lease,
        clock=lambda: 1_000.0,
        inspector=module.LocalRuntimeInspector(),
        uid=os.getuid(),
        starter=retry_starter,
        ssh="/usr/bin/ssh",
        environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
        sleep=lambda _seconds: None,
        reaper=retry_reaper,
    )
    assert retry.paths.root != failed_starter.control.parent
    assert len(list(runtime_parent.iterdir())) == 2
    assert retry_starter.listener is not None
    retry_starter.listener.close()


def test_open_master_reconnects_with_a_fresh_runtime_after_expiry(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    first_clock = _Clock()
    first_lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=first_clock.monotonic(),
        lifetime_seconds=600,
    )
    first_starter = _SocketStarter(paths.control)
    first = module.open_master(
        lease=first_lease,
        clock=first_clock.monotonic,
        inspector=module.LocalRuntimeInspector(),
        uid=os.getuid(),
        starter=first_starter,
        ssh="/usr/bin/ssh",
        environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
        sleep=lambda _seconds: None,
        reaper=_Reaper(),
    )
    first_clock.value = 1_600.0
    assert module.stop_expired_master(
        lease=first,
        clock=first_clock.monotonic,
        inspector=module.LocalRuntimeInspector(),
        uid=os.getuid(),
        starter=first_starter,
    )
    assert first_starter.listener is not None
    first_starter.listener.close()

    retry_lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=first_lease.host,
        now=2_000.0,
        lifetime_seconds=600,
    )
    retry_starter = _SocketStarter(paths.control)
    retry = module.open_master(
        lease=retry_lease,
        clock=lambda: 2_000.0,
        inspector=module.LocalRuntimeInspector(),
        uid=os.getuid(),
        starter=retry_starter,
        ssh="/usr/bin/ssh",
        environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
        sleep=lambda _seconds: None,
        reaper=_Reaper(),
    )
    assert retry.paths.root != first.paths.root
    assert len(list(runtime_parent.iterdir())) == 2
    assert retry_starter.listener is not None
    retry_starter.listener.close()


def test_runtime_uses_a_verified_immutable_security_key_snapshot(
    tmp_path: Path,
) -> None:
    from test_sshkey import ED25519_SK, write_sk

    source = write_sk(tmp_path / "source-handle", ED25519_SK, 0x05)
    public_key, fingerprint = _security_key_public(1)
    host = module.HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=source,
        identity_public_key=public_key,
        identity_fingerprint=fingerprint,
    )
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")

    module.create_private_runtime(paths=paths, host=host, uid=os.getuid())

    assert paths.identity.read_bytes() == source.read_bytes()
    assert paths.identity.stat().st_mode & 0o777 == 0o600
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=host,
        now=1_000.0,
        lifetime_seconds=600,
    )
    assert f"IdentityFile={paths.identity}" in module.master_argv(
        lease=lease, ssh="/usr/bin/ssh"
    )


def test_runtime_rejects_a_mismatched_identity_without_publishing_an_identity(
    tmp_path: Path,
) -> None:
    from test_sshkey import ED25519_SK, write_sk

    source = write_sk(tmp_path / "source-handle", ED25519_SK, 0x05)
    public_key, fingerprint = _security_key_public(2)
    host = module.HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=source,
        identity_public_key=public_key,
        identity_fingerprint=fingerprint,
    )
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")

    with pytest.raises(module.PrivilegeSshError):
        module.create_private_runtime(paths=paths, host=host, uid=os.getuid())

    assert paths.root.exists()
    assert not paths.identity.exists()


def test_subprocess_starter_refuses_to_terminate_a_reused_pid() -> None:
    driver = """
import os
import sys

sys.path.insert(0, sys.argv[1])
import privilege_ssh as ssh

ssh.SubprocessMasterStarter().stop(
    ssh.ProcessEntry(pid=os.getpid(), start_time=-1, uid=os.getuid())
)
print("still alive")
"""

    completed = subprocess.run(
        [sys.executable, "-I", "-c", driver, str(Path(__file__).parent.parent / "lib")],
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=3,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "still alive\n"


def test_subprocess_starter_refuses_to_signal_when_process_inspection_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unreadable proc record must prevent a pidfd-backed signal."""
    owner = module.LocalRuntimeInspector().inspect_process(os.getpid())
    assert owner is not None

    def unavailable_process(
        _self: module.LocalRuntimeInspector, _pid: int
    ) -> module.ProcessEntry | None:
        raise LookupError("injected proc inspection failure")

    monkeypatch.setattr(
        module.LocalRuntimeInspector,
        "inspect_process",
        unavailable_process,
    )

    assert not module.SubprocessMasterStarter().stop(owner)


def test_local_runtime_inspector_treats_an_unreaped_zombie_as_stopped() -> None:
    """A pidfd-confirmed exit can retain a zombie proc entry until its parent reaps."""
    child = subprocess.Popen(["/usr/bin/true"], stdin=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 1.0
        state = ""
        while time.monotonic() < deadline:
            fields = (
                Path(f"/proc/{child.pid}/stat")
                .read_text(encoding="ascii")
                .rsplit(")", maxsplit=1)[1]
                .split()
            )
            state = fields[0]
            if state == "Z":
                break
            time.sleep(0.01)

        assert state == "Z"
        assert module.LocalRuntimeInspector().inspect_process(child.pid) is None
    finally:
        child.wait(timeout=3)


def test_local_runtime_inspector_refuses_an_unreadable_proc_stat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unreadable proc record is not proof that its process has exited."""
    inspector = module.LocalRuntimeInspector()

    def unreadable_stat(_path: Path, *, encoding: str) -> str:
        raise OSError(errno.EIO, "injected proc read failure")

    monkeypatch.setattr(module.Path, "read_text", unreadable_stat)

    with pytest.raises(LookupError):
        inspector.inspect_process(os.getpid())


def test_local_runtime_inspector_refuses_a_malformed_proc_stat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed proc data is not proof that its process has exited."""
    inspector = module.LocalRuntimeInspector()

    def malformed_stat(_path: Path, *, encoding: str) -> str:
        del encoding
        return "bad"

    monkeypatch.setattr(module.Path, "read_text", malformed_stat)

    with pytest.raises(LookupError):
        inspector.inspect_process(os.getpid())


def test_reaper_keeps_runtime_when_pidfd_cannot_bind_the_verified_master(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    paths.root.mkdir(mode=0o700)
    for path in (paths.config, paths.known_hosts, paths.identity):
        path.write_bytes(b"fixture")
        path.chmod(0o600)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(paths.control))
    paths.control.chmod(0o600)
    master = subprocess.Popen(["/usr/bin/sleep", "30"], stdin=subprocess.DEVNULL)
    inspector = module.LocalRuntimeInspector()
    try:
        owner = inspector.inspect_process(master.pid)
        assert owner is not None
        control = inspector.inspect(paths.control)
        created = module.CreatedRuntime(
            root=inspector.inspect(paths.root),
            files=tuple(
                (path, inspector.inspect(path))
                for path in (paths.config, paths.known_hosts, paths.identity)
            ),
        )
        payload = {
            "pid": owner.pid,
            "start": owner.start_time,
            "uid": owner.uid,
            "deadline": time.monotonic() - 0.01,
            "root": _runtime_payload(paths.root, created.root),
            "files": [_runtime_payload(path, entry) for path, entry in created.files],
            "control": {
                "path": str(paths.control),
                "device": control.device,
                "inode": control.inode,
            },
        }
        driver = """
import json
import os
import sys

sys.path.insert(0, sys.argv[1])
import privilege_ssh as ssh

def unavailable_pidfd(pid, flags=0):
    raise OSError("pidfds unavailable")

os.pidfd_open = unavailable_pidfd
sys.argv = ["reaper", sys.argv[2]]
exec(ssh._REAPER_PROGRAM, {"__name__": "__main__"})
"""
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                driver,
                str(Path(__file__).parent.parent / "lib"),
                json.dumps(payload),
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3,
        )

        assert completed.returncode == 1
        assert master.poll() is None
        assert paths.root.exists()
    finally:
        listener.close()
        if master.poll() is None:
            master.kill()
            master.wait(timeout=3)


def test_process_reaper_requires_a_verified_pidfd_readiness_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _Clock()
    lease, runtime = _bound_lease(clock)
    created = module.CreatedRuntime(
        root=runtime.entries[lease.paths.root],
        files=tuple(
            (path, runtime.entries[path])
            for path in (
                lease.paths.identity,
                lease.paths.config,
                lease.paths.known_hosts,
            )
        ),
    )
    monkeypatch.setattr(module, "_REAPER_PROGRAM", "import time\ntime.sleep(0.2)\n")
    monkeypatch.setattr(module, "_REAPER_READY_TIMEOUT_SECONDS", 0.05, raising=False)

    assert lease.owner is not None
    with pytest.raises(module.ColdPrivilegeConnection):
        module.ProcessMasterReaper().arm(
            lease=lease,
            owner=lease.owner,
            created=created,
            clock=clock.monotonic,
            inspector=runtime,
            uid=1000,
            starter=_StalledStarter(),
        )


def test_open_master_retains_runtime_when_the_reaper_misses_its_readiness_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    lease = module.PrivilegeSshLease.open(
        paths=paths,
        host=_enrollment(_security_key_handle(tmp_path)),
        now=1_000.0,
        lifetime_seconds=600,
    )
    starter = _SocketStarter(paths.control)
    monkeypatch.setattr(module, "_REAPER_PROGRAM", "import time\ntime.sleep(0.2)\n")
    monkeypatch.setattr(module, "_REAPER_READY_TIMEOUT_SECONDS", 0.05)

    with pytest.raises(module.ColdPrivilegeConnection):
        module.open_master(
            lease=lease,
            clock=lambda: 1_000.0,
            inspector=module.LocalRuntimeInspector(),
            uid=os.getuid(),
            starter=starter,
            ssh="/usr/bin/ssh",
            environment={"SSH_ASKPASS": "/home/ntw/.local/bin/omarchy-ssh-askpass"},
            sleep=lambda _seconds: None,
        )

    assert starter.stopped == [os.getpid()]
    assert starter.control.parent.exists()
    assert starter.listener is not None
    starter.listener.close()


@pytest.mark.parametrize("exit_after", [signal.SIGTERM, signal.SIGKILL])
def test_reaper_retains_one_pidfd_until_the_master_exit_is_observed(
    tmp_path: Path, exit_after: signal.Signals
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")
    paths.root.mkdir(mode=0o700)
    for path in (paths.config, paths.known_hosts, paths.identity):
        path.write_bytes(b"fixture")
        path.chmod(0o600)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(paths.control))
    paths.control.chmod(0o600)
    master = subprocess.Popen(["/usr/bin/sleep", "30"], stdin=subprocess.DEVNULL)
    inspector = module.LocalRuntimeInspector()
    try:
        owner = inspector.inspect_process(master.pid)
        assert owner is not None
        control = inspector.inspect(paths.control)
        created = module.CreatedRuntime(
            root=inspector.inspect(paths.root),
            files=tuple(
                (path, inspector.inspect(path))
                for path in (paths.config, paths.known_hosts, paths.identity)
            ),
        )
        payload = {
            "pid": owner.pid,
            "start": owner.start_time,
            "uid": owner.uid,
            "deadline": time.monotonic() - 0.01,
            "root": _runtime_payload(paths.root, created.root),
            "files": [_runtime_payload(path, entry) for path, entry in created.files],
            "control": {
                "path": str(paths.control),
                "device": control.device,
                "inode": control.inode,
            },
        }
        driver = """
import json
import os
import signal
import sys

sys.path.insert(0, sys.argv[1])
import privilege_ssh as ssh

spec = json.loads(sys.argv[2])
exit_after = int(sys.argv[3])
ready_reader, ready_writer = os.pipe()
spec["ready_fd"] = ready_writer
pidfds = []
signals = []
exited = False

def fake_pidfd(pid, flags=0):
    descriptor = os.open("/dev/null", os.O_RDONLY)
    pidfds.append(descriptor)
    return descriptor

def fake_signal(descriptor, signum, siginfo=None, flags=0):
    global exited
    signals.append((descriptor, int(signum)))
    if int(signum) == exit_after:
        exited = True

def fake_select(readers, writers, errors, timeout=None):
    if exited and readers:
        return (readers, [], [])
    return ([], [], [])

os.pidfd_open = fake_pidfd
os.kill = lambda pid, signum: None
signal.pidfd_send_signal = fake_signal
sys.modules["select"].select = fake_select
sys.argv = ["reaper", json.dumps(spec)]
exec(ssh._REAPER_PROGRAM, {"__name__": "__main__"})
os.close(ready_reader)
print(json.dumps({"pidfds": pidfds, "signals": signals}))
"""
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                driver,
                str(Path(__file__).parent.parent / "lib"),
                json.dumps(payload),
                str(int(exit_after)),
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3,
        )

        assert completed.returncode == 0, completed.stderr
        observed = json.loads(completed.stdout)
        assert len(observed["pidfds"]) == 1
        expected_signals = (
            [[observed["pidfds"][0], int(signal.SIGTERM)]]
            if exit_after == signal.SIGTERM
            else [
                [observed["pidfds"][0], int(signal.SIGTERM)],
                [observed["pidfds"][0], int(signal.SIGKILL)],
            ]
        )
        assert observed["signals"] == expected_signals
        assert paths.root.exists()
        assert master.poll() is None
    finally:
        listener.close()
        if master.poll() is None:
            master.kill()
            master.wait(timeout=3)


def test_runtime_creation_failure_retains_its_private_partial_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")

    def fail_known_hosts(_host: module.HostEnrollment) -> str:
        raise module.PrivilegeSshError("injected known-host rendering failure")

    monkeypatch.setattr(module, "render_known_hosts", fail_known_hosts)
    with pytest.raises(module.PrivilegeSshError):
        module.create_private_runtime(
            paths=paths,
            host=_enrollment(_security_key_handle(tmp_path)),
            uid=os.getuid(),
        )

    assert paths.root.exists()
    assert paths.identity.exists()
    assert paths.config.exists()
    assert not paths.known_hosts.exists()


def test_retained_runtime_limit_allows_routine_reconnects_and_prevents_unbounded_creation(
    tmp_path: Path,
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    host = _enrollment(_security_key_handle(tmp_path))

    assert module.MAX_RETAINED_PRIVILEGE_RUNTIMES == 1_024
    for slot in range(module.MAX_RETAINED_PRIVILEGE_RUNTIMES):
        (runtime_parent / f"r{slot}").mkdir(mode=0o700)

    with pytest.raises(module.PrivilegeSshError, match="retained runtime limit"):
        module.create_private_runtime(
            paths=module.PrivilegeSshPaths.for_runtime(runtime_parent / "rx"),
            host=host,
            uid=os.getuid(),
        )


def test_runtime_file_size_cap_refuses_data_before_creating_a_retained_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "runtime-file")

    def oversized_snapshot(_host: module.HostEnrollment) -> bytes:
        return b"x" * (16 * 1024 + 1)

    monkeypatch.setattr(module, "_verified_identity_snapshot", oversized_snapshot)

    with pytest.raises(module.PrivilegeSshError, match="runtime file is too large"):
        module.create_private_runtime(
            paths=paths,
            host=_enrollment(_security_key_handle(tmp_path)),
            uid=os.getuid(),
        )

    assert paths.root.exists()
    assert not paths.identity.exists()


def test_runtime_creation_lock_refuses_contention_without_waiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "runtime-file")

    def contended_lock(_descriptor: int, operation: int) -> None:
        assert operation == module.LOCK_EX | module.LOCK_NB
        raise BlockingIOError("runtime parent lock is held")

    monkeypatch.setattr(module, "flock", contended_lock)
    with pytest.raises(module.PrivilegeSshError, match="busy; retry"):
        module.create_private_runtime(
            paths=paths,
            host=_enrollment(_security_key_handle(tmp_path)),
            uid=os.getuid(),
        )

    assert not paths.root.exists()


def test_runtime_write_failure_retains_the_partially_created_identity_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime_parent = tmp_path / "runtime"
    runtime_parent.mkdir(mode=0o700)
    runtime_parent.chmod(0o700)
    paths = module.PrivilegeSshPaths.for_runtime(runtime_parent / "privilege-master")

    def fail_write(_descriptor: int, _contents: bytes) -> int:
        raise OSError("injected write failure")

    monkeypatch.setattr(module.os, "write", fail_write)
    with pytest.raises(module.PrivilegeSshError):
        module.create_private_runtime(
            paths=paths,
            host=_enrollment(_security_key_handle(tmp_path)),
            uid=os.getuid(),
        )

    assert paths.root.exists()
    assert paths.identity.exists()

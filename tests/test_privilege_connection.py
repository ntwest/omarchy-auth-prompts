"""Retained, checked ordinary-user SSH master connection contracts."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import select
import signal
import socket
import stat
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field, replace
from fcntl import LOCK_EX, LOCK_NB, LOCK_UN, flock
from pathlib import Path
from typing import TYPE_CHECKING, override

import privilege_connection
import pytest
from privilege_enrollment import KeyEnrollment, MachineEnrollment, SelectedRoute
from privilege_protocol import PublicKey
from privilege_ssh import HostEnrollment, PrivilegeSshLease, ProcessEntry, RuntimeEntry
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable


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
    return (
        f"{kind.decode()} {base64.b64encode(blob).decode()}",
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
    )


def _selected_route(*, host_id: str = "basement") -> SelectedRoute:
    public, fingerprint = _security_key_public(6)
    host = HostEnrollment(
        host_id=host_id,
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_0406"),
        identity_public_key=public,
        identity_fingerprint=fingerprint,
    )
    return SelectedRoute(
        requester=MachineEnrollment("main", "Main", PublicKey(b"r" * 51)),
        target=MachineEnrollment(host_id, "Basement", PublicKey(b"t" * 51)),
        seat=MachineEnrollment("laptop", "Laptop", PublicKey(b"s" * 51)),
        key=KeyEnrollment(fingerprint, "0406", public),
        host=host,
        route_id=bytes(range(1, 17)),
    )


@dataclass
class _Clock:
    value: float = 100.0

    def __call__(self) -> float:
        return self.value


@dataclass
class _Provider:
    runtime_root: Path
    clock: Callable[[], float]
    opened: list[int]
    verified: list[int]
    closed: list[int]
    on_open: Callable[[], None] | None = None
    on_close: Callable[[], None] | None = None

    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        self.opened.append(lifetime_seconds)
        if self.on_open is not None:
            self.on_open()
        root = self.runtime_root / "m"
        return replace(
            PrivilegeSshLease.open(
                paths=privilege_connection.PrivilegeSshPaths(
                    root=root,
                    config=root / "config",
                    known_hosts=root / "known_hosts",
                    identity=root / "identity",
                    control=root / "control",
                ),
                host=plan.host,
                now=self.clock(),
                lifetime_seconds=lifetime_seconds,
            ),
            owner=ProcessEntry(4321, 77, 1000),
            control_device=5,
            control_inode=6,
        )

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None:
        del plan
        assert lease.owner is not None
        self.closed.append(lease.owner.pid)
        if self.on_close is not None:
            self.on_close()

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        return self.open_connection(plan=plan, lifetime_seconds=lifetime_seconds)

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        del plan, lease
        self.verified.append(minimum_lifetime_seconds)


@dataclass
class _Inspector:
    owner: ProcessEntry | None = field(
        default_factory=lambda: ProcessEntry(4321, 77, 1000)
    )
    control: RuntimeEntry = field(
        default_factory=lambda: RuntimeEntry("socket", 1000, 0o600, 5, 6)
    )
    process_unavailable: bool = False

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        if self.process_unavailable:
            raise LookupError("injected proc inspection failure")
        return self.owner if pid == 4321 else None

    def inspect(self, path: Path) -> RuntimeEntry:
        del path
        return self.control


def _witnesses(lease: PrivilegeSshLease) -> tuple[RuntimeEntry, ...]:
    del lease
    return (
        RuntimeEntry("directory", 1000, 0o700, 5, 1),
        RuntimeEntry("regular", 1000, 0o600, 5, 2),
        RuntimeEntry("regular", 1000, 0o600, 5, 3),
        RuntimeEntry("regular", 1000, 0o600, 5, 4),
        RuntimeEntry("socket", 1000, 0o600, 5, 6),
        RuntimeEntry("regular", 1000, 0o600, 5, 7),
    )


def _cleanup(lease: PrivilegeSshLease, record: object, stopped: bool) -> None:
    del lease, record, stopped


@dataclass
class _FilesystemProvider:
    clock: Callable[[], float]
    root: Path | None = None
    opens: int = 0
    on_close: Callable[[], None] | None = None

    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        assert self.root is not None
        self.opens += 1
        self.root.mkdir(parents=True, mode=0o700)
        self.root.chmod(0o700)
        paths = privilege_connection.PrivilegeSshPaths(
            root=self.root,
            config=self.root / "config",
            known_hosts=self.root / "known_hosts",
            identity=self.root / "identity",
            control=self.root / "control",
        )
        for path in (paths.config, paths.known_hosts, paths.identity):
            path.write_text("fixture", encoding="ascii")
            path.chmod(0o600)
        paths.control.write_text("control", encoding="ascii")
        paths.control.chmod(0o600)
        return replace(
            PrivilegeSshLease.open(
                paths=paths,
                host=plan.host,
                now=self.clock(),
                lifetime_seconds=lifetime_seconds,
            ),
            owner=ProcessEntry(4242, 77, os.getuid()),
            control_device=os.lstat(paths.control).st_dev,
            control_inode=os.lstat(paths.control).st_ino,
        )

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None:
        del plan, lease
        if self.on_close is not None:
            self.on_close()

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        return self.open_connection(plan=plan, lifetime_seconds=lifetime_seconds)

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        del plan, lease, minimum_lifetime_seconds


@dataclass
class _FilesystemInspector:
    owner: ProcessEntry | None = None

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        return self.owner if pid == 4242 else None

    def inspect(self, path: Path) -> RuntimeEntry:
        try:
            metadata = path.lstat()
        except FileNotFoundError as error:
            raise LookupError(path) from error
        if path.is_dir():
            kind = "directory"
        elif path.name == "control":
            kind = "socket"
        else:
            kind = "regular"
        return RuntimeEntry(
            kind,
            metadata.st_uid,
            stat.S_IMODE(metadata.st_mode),
            metadata.st_dev,
            metadata.st_ino,
        )


@dataclass
class _ZombieFilesystemProvider:
    clock: Callable[[], float]
    root: Path | None = None
    child: subprocess.Popen[bytes] | None = None
    listener: socket.socket | None = None
    opens: int = 0

    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        assert self.root is not None
        self.opens += 1
        self.root.mkdir(parents=True, mode=0o700)
        self.root.chmod(0o700)
        paths = privilege_connection.PrivilegeSshPaths(
            root=self.root,
            config=self.root / "config",
            known_hosts=self.root / "known_hosts",
            identity=self.root / "identity",
            control=self.root / "control",
        )
        for path in (paths.config, paths.known_hosts, paths.identity):
            path.write_text("fixture", encoding="ascii")
            path.chmod(0o600)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(paths.control))
        paths.control.chmod(0o600)
        self.child = subprocess.Popen(
            ["/usr/bin/sleep", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        inspector = privilege_connection.LocalRuntimeInspector()
        owner = inspector.inspect_process(self.child.pid)
        assert owner is not None
        control = inspector.inspect(paths.control)
        return replace(
            PrivilegeSshLease.open(
                paths=paths,
                host=plan.host,
                now=self.clock(),
                lifetime_seconds=lifetime_seconds,
            ),
            owner=owner,
            control_device=control.device,
            control_inode=control.inode,
        )

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None:
        del plan
        self.stop_master(lease)

    def stop_master(self, lease: PrivilegeSshLease) -> None:
        assert lease.owner is not None
        assert self.listener is not None
        assert privilege_connection.LocalRuntimeInspector().inspect_process(
            lease.owner.pid
        ) == lease.owner
        descriptor = os.pidfd_open(lease.owner.pid)
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            readable, _, _ = select.select([descriptor], [], [], 3.0)
            assert readable
        finally:
            os.close(descriptor)
        self.listener.close()
        self.listener = None
        lease.paths.control.unlink()

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        return self.open_connection(plan=plan, lifetime_seconds=lifetime_seconds)

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        del plan, lease, minimum_lifetime_seconds

    def reap_child(self) -> None:
        if self.child is None:
            return
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait(timeout=3)


def _filesystem_manager(
    tmp_path: Path, clock: _Clock, *, live: bool = False
) -> tuple[privilege_connection.ManagedMasterProvider, _FilesystemProvider]:
    provider = _FilesystemProvider(clock)
    inspector = _FilesystemInspector(
        ProcessEntry(4242, 77, os.getuid()) if live else None
    )
    provider.on_close = lambda: setattr(inspector, "owner", None)
    manager = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        provider=provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=os.getuid(),
        boot_id=lambda: "boot-1",
        inspector=inspector,
        validator=lambda plan, lease: None,
    )
    provider.root = tmp_path / "runtime" / "m" / manager.cache_key[:12] / "cycle"
    return manager, provider


def _manager(
    tmp_path: Path,
    clock: _Clock,
    provider: _Provider,
    selected_route: SelectedRoute,
    *,
    inspector: _Inspector | None = None,
) -> privilege_connection.ManagedMasterProvider:
    store = privilege_connection.RuntimeConnectionStore(tmp_path / "runtime")
    resolved_inspector = _Inspector() if inspector is None else inspector
    provider.on_open = lambda: setattr(
        resolved_inspector, "owner", ProcessEntry(4321, 77, 1000)
    )
    provider.on_close = lambda: setattr(resolved_inspector, "owner", None)
    return privilege_connection.ManagedMasterProvider(
        selected_route=selected_route,
        askpass="/usr/bin/askpass",
        provider=provider,
        store=store,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=1000,
        boot_id=lambda: "boot-1",
        inspector=resolved_inspector,
        validator=lambda plan, lease: None,
        witnesser=_witnesses,
        cleanup=_cleanup,
    )


def test_connect_reuses_original_deadline_across_manager_instances(
    tmp_path: Path,
) -> None:
    """A changed TTL must not silently renew an already checked connection."""
    clock = _Clock()
    first_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    first = _manager(tmp_path, clock, first_provider, _selected_route())

    opened = first.connect(lifetime_seconds=300)
    clock.value = 150.0
    second_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    second = _manager(tmp_path, clock, second_provider, _selected_route())
    reused = second.connect(lifetime_seconds=900)

    assert opened.state == "connected"
    assert reused.state == "connected"
    assert reused.lease is not None
    assert reused.lease.deadline_monotonic == 400.0
    assert first_provider.opened == [300]
    assert second_provider.opened == []
    assert second_provider.verified == [1]


def test_pid_reuse_refuses_cached_connection_without_ssh_check_or_new_login(
    tmp_path: Path,
) -> None:
    """A recycled PID cannot be mistaken for the manager's checked SSH master."""
    clock = _Clock()
    first_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    _manager(tmp_path, clock, first_provider, _selected_route()).connect()
    reused_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    reused = _manager(
        tmp_path,
        clock,
        reused_provider,
        _selected_route(),
        inspector=_Inspector(owner=ProcessEntry(4321, 78, 1000)),
    )

    status = reused.status()

    assert status.state == "unavailable"
    assert reused_provider.verified == []
    assert reused_provider.opened == []


def test_replaced_socket_refuses_cached_connection_without_ssh_check_or_new_login(
    tmp_path: Path,
) -> None:
    """A changed control-socket inode cannot be reused by a new manager instance."""
    clock = _Clock()
    first_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    _manager(tmp_path, clock, first_provider, _selected_route()).connect()
    replaced_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    replaced = _manager(
        tmp_path,
        clock,
        replaced_provider,
        _selected_route(),
        inspector=_Inspector(control=RuntimeEntry("socket", 1000, 0o600, 5, 7)),
    )

    status = replaced.status()

    assert status.state == "unavailable"
    assert replaced_provider.verified == []
    assert replaced_provider.opened == []


def test_disconnect_expired_retires_without_opening_a_replacement(
    tmp_path: Path,
) -> None:
    """Disconnect retires an expired stopped master without opening a replacement."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    manager = _manager(tmp_path, clock, provider, _selected_route())
    manager.connect(lifetime_seconds=10)
    clock.value = 110.0

    status = manager.disconnect()

    assert status.state == "disconnected"
    assert provider.opened == [10]
    assert manager.status().state == "disconnected"


def test_expired_connection_with_unreadable_proc_refuses_cleanup_and_reconnect(
    tmp_path: Path,
) -> None:
    """Unknown process state leaves the expired manager runtime and record intact."""
    clock = _Clock()
    first_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    first = _manager(tmp_path, clock, first_provider, _selected_route())
    first.connect(lifetime_seconds=10)
    clock.value = 110.0
    unavailable_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    unavailable = _manager(
        tmp_path,
        clock,
        unavailable_provider,
        _selected_route(),
        inspector=_Inspector(process_unavailable=True),
    )
    store = privilege_connection.RuntimeConnectionStore(tmp_path / "runtime")

    status = unavailable.disconnect()

    assert status.state == "unavailable"
    assert unavailable_provider.opened == []
    assert store.record_path(unavailable.cache_key).exists()


def test_status_expiry_is_read_only_and_ensure_reconnects_for_short_command(
    tmp_path: Path,
) -> None:
    """Expiry is observable without prompting; a short command can then cold-open."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    manager = _manager(tmp_path, clock, provider, _selected_route())
    manager.connect(lifetime_seconds=10)
    clock.value = 110.0

    expired = manager.status()
    lease = manager.ensure(
        plan=PrivateRoutePlan.from_selected_route(_selected_route()),
        lifetime_seconds=120,
    )

    assert expired.state == "expired"
    assert provider.opened == [10, 3600]
    assert lease.deadline_monotonic == 3710.0


def test_expired_borrowed_master_refuses_to_bind_a_replacement_master(
    tmp_path: Path,
) -> None:
    """A session record never silently moves root approval to a later master."""
    clock = _Clock()
    control = Path("/home/ntw/.ssh/cm-ntw@basement:22")

    @dataclass
    class BorrowedProvider(_Provider):
        @override
        def open_connection(
            self, *, plan: PrivateRoutePlan, lifetime_seconds: int
        ) -> PrivilegeSshLease:
            lease = super().open_connection(
                plan=plan, lifetime_seconds=lifetime_seconds
            )
            return replace(lease, paths=replace(lease.paths, control=control))

    provider = BorrowedProvider(tmp_path / "runtime", clock, [], [], [])
    inspector = _Inspector()
    manager = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        transport="borrowed",
        borrowed_control=control,
        provider=provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=1000,
        boot_id=lambda: "boot-1",
        inspector=inspector,
        validator=lambda plan, lease: None,
        witnesser=_witnesses,
        cleanup=_cleanup,
    )
    plan = PrivateRoutePlan.from_selected_route(_selected_route())

    manager.connect(lifetime_seconds=10)
    record_path = privilege_connection.RuntimeConnectionStore(
        tmp_path / "runtime"
    ).record_path(manager.cache_key)
    record = json.loads(record_path.read_text(encoding="utf-8"))
    assert record["version"] == 2
    assert record["transport"] == "borrowed"
    assert record["borrowed_control"] == str(control)
    clock.value = 110.0

    with pytest.raises(
        privilege_connection.ConnectionError, match="did not open"
    ):
        manager.ensure(plan=plan, lifetime_seconds=120)

    assert provider.opened == [10]
    assert provider.closed == []


def test_borrowed_ensure_opens_a_lifetime_that_allows_the_requested_command(
    tmp_path: Path,
) -> None:
    """Borrowed transports have enough bounded time without using private defaults."""
    clock = _Clock()
    control = Path("/home/ntw/.ssh/cm-ntw@basement:22")

    @dataclass
    class BoundedBorrowedProvider(_Provider):
        @override
        def open_connection(
            self, *, plan: PrivateRoutePlan, lifetime_seconds: int
        ) -> PrivilegeSshLease:
            if lifetime_seconds > 600:
                raise ValueError("borrowed lifetime exceeds native limit")
            lease = super().open_connection(
                plan=plan, lifetime_seconds=lifetime_seconds
            )
            return replace(lease, paths=replace(lease.paths, control=control))

    provider = BoundedBorrowedProvider(tmp_path / "runtime", clock, [], [], [])
    manager = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        transport="borrowed",
        borrowed_control=control,
        provider=provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=1000,
        boot_id=lambda: "boot-1",
        inspector=_Inspector(),
        validator=lambda plan, lease: None,
        witnesser=_witnesses,
        cleanup=_cleanup,
    )

    lease = manager.ensure(
        plan=PrivateRoutePlan.from_selected_route(_selected_route()),
        lifetime_seconds=300,
    )

    assert provider.opened == [600]
    assert lease.deadline_monotonic - clock.value == 600


def test_borrowed_provider_preserves_a_v1_private_record_for_explicit_cleanup(
    tmp_path: Path,
) -> None:
    """A new borrowed provider never deletes or rebinds an old private master."""
    clock = _Clock()
    private_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    private = _manager(tmp_path, clock, private_provider, _selected_route())
    private.connect()
    borrowed_provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    borrowed = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        transport="borrowed",
        borrowed_control=Path("/home/ntw/.ssh/cm-ntw@basement:22"),
        provider=borrowed_provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=1000,
        boot_id=lambda: "boot-1",
        inspector=_Inspector(),
        validator=lambda plan, lease: None,
        witnesser=_witnesses,
        cleanup=_cleanup,
    )

    status = borrowed.status()

    assert status.state == "unavailable"
    assert borrowed_provider.opened == []
    assert privilege_connection.RuntimeConnectionStore(tmp_path / "runtime").record_path(
        private.cache_key
    ).exists()


def test_short_remaining_connection_refuses_without_silent_renewal(
    tmp_path: Path,
) -> None:
    """A command that needs more time requires explicit disconnect and reconnect."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    manager = _manager(tmp_path, clock, provider, _selected_route())
    manager.connect(lifetime_seconds=10)
    clock.value = 105.0

    with pytest.raises(privilege_connection.ConnectionError, match="insufficient"):
        manager.ensure(
            plan=PrivateRoutePlan.from_selected_route(_selected_route()),
            lifetime_seconds=6,
        )

    assert provider.opened == [10]


def test_changed_enrollment_refuses_cached_connection_before_opening(
    tmp_path: Path,
) -> None:
    """A cache record cannot smuggle a master into a different enrolled route."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    store = privilege_connection.RuntimeConnectionStore(tmp_path / "runtime")
    original = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        provider=provider,
        store=store,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=1000,
        boot_id=lambda: "boot-1",
        inspector=_Inspector(),
        validator=lambda plan, lease: None,
        witnesser=_witnesses,
        cleanup=_cleanup,
    )
    original.connect()
    changed = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(host_id="other"),
        askpass="/usr/bin/askpass",
        provider=provider,
        store=store,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=1000,
        boot_id=lambda: "boot-1",
        inspector=_Inspector(),
        validator=lambda plan, lease: None,
        witnesser=_witnesses,
        cleanup=_cleanup,
    )
    store.prepare()
    store.record_path(changed.cache_key).write_bytes(
        store.record_path(original.cache_key).read_bytes()
    )

    status = changed.status()

    assert status.state == "unavailable"
    assert provider.opened == [3600]
    assert provider.verified == []


def test_malformed_record_is_unavailable_without_ssh_check(tmp_path: Path) -> None:
    """Malformed untrusted runtime data must fail before any cached-master check."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    manager = _manager(tmp_path, clock, provider, _selected_route())
    store = privilege_connection.RuntimeConnectionStore(tmp_path / "runtime")
    store.prepare()
    store.record_path(manager.cache_key).write_text("not-json", encoding="utf-8")

    status = manager.status()

    assert status.state == "unavailable"
    assert provider.verified == []
    assert provider.opened == []


def test_expired_manager_runtime_is_removed_before_repeated_reconnects(
    tmp_path: Path,
) -> None:
    """Managed reconnects retire only their witnessed old leaf, avoiding runtime buildup."""
    clock = _Clock()
    manager, provider = _filesystem_manager(tmp_path, clock)

    for deadline in (101.0, 102.0, 103.0):
        manager.connect(lifetime_seconds=1)
        clock.value = deadline

    connected = manager.connect(lifetime_seconds=10)

    assert connected.state == "connected"
    assert provider.opens == 4
    assert provider.root is not None
    assert sorted(entry.name for entry in provider.root.parent.iterdir()) == ["cycle"]


def test_disconnect_removes_only_a_confirmed_stopped_manager_runtime(
    tmp_path: Path,
) -> None:
    """A normal disconnect closes the verified master before removing its witnessed leaf."""
    clock = _Clock()
    manager, provider = _filesystem_manager(tmp_path, clock, live=True)
    manager.connect()
    assert provider.root is not None

    status = manager.disconnect()

    assert status.state == "disconnected"
    assert not provider.root.exists()
    assert manager.status().state == "disconnected"


def test_disconnect_retires_a_pidfd_confirmed_zombie_without_a_new_login() -> None:
    """A just-exited master may remain a zombie until its parent reaps it."""
    clock = _Clock()
    with tempfile.TemporaryDirectory(prefix="privilege-connection-") as temporary:
        runtime_root = Path(temporary) / "runtime"
        provider = _ZombieFilesystemProvider(clock)
        manager = privilege_connection.ManagedMasterProvider(
            selected_route=_selected_route(),
            askpass="/usr/bin/askpass",
            provider=provider,
            runtime_root=runtime_root,
            clock=clock,
            uid=os.getuid(),
            boot_id=lambda: "boot-1",
            validator=lambda plan, lease: None,
        )
        provider.root = runtime_root / "m" / manager.cache_key[:12] / "master"
        try:
            manager.connect()
            status = manager.disconnect()

            assert provider.child is not None
            fields = (
                Path(f"/proc/{provider.child.pid}/stat")
                .read_text(encoding="ascii")
                .rsplit(")", maxsplit=1)[1]
                .split()
            )
            assert fields[0] == "Z"
            assert status.state == "disconnected"
            assert provider.opens == 1
            assert provider.root is not None
            assert not provider.root.exists()
            assert manager.status().state == "disconnected"
        finally:
            provider.reap_child()


def test_disconnect_retires_an_already_dead_verified_master_without_a_new_login() -> None:
    """A dead recorded master is disconnected only after its original identity is absent."""
    clock = _Clock()
    with tempfile.TemporaryDirectory(prefix="privilege-connection-") as temporary:
        runtime_root = Path(temporary) / "runtime"
        provider = _ZombieFilesystemProvider(clock)
        manager = privilege_connection.ManagedMasterProvider(
            selected_route=_selected_route(),
            askpass="/usr/bin/askpass",
            provider=provider,
            runtime_root=runtime_root,
            clock=clock,
            uid=os.getuid(),
            boot_id=lambda: "boot-1",
            validator=lambda plan, lease: None,
        )
        provider.root = runtime_root / "m" / manager.cache_key[:12] / "master"
        try:
            connected = manager.connect()
            assert connected.lease is not None
            provider.stop_master(connected.lease)

            observed = manager.status()
            disconnected = manager.disconnect()

            assert observed.state == "disconnected"
            assert disconnected.state == "disconnected"
            assert provider.opens == 1
            assert provider.root is not None
            assert not provider.root.exists()
            assert manager.status().state == "disconnected"
        finally:
            provider.reap_child()


def test_dead_master_without_a_control_socket_can_be_reconnected(
    tmp_path: Path,
) -> None:
    """OpenSSH cleanup of its own control socket is safe only after the owner is gone."""
    clock = _Clock()
    manager, provider = _filesystem_manager(tmp_path, clock)
    manager.connect(lifetime_seconds=1)
    assert provider.root is not None
    (provider.root / "control").unlink()
    clock.value = 101.0

    status = manager.connect(lifetime_seconds=10)

    assert status.state == "connected"
    assert provider.opens == 2


def test_unknown_runtime_child_blocks_reconnect_without_deleting_it(
    tmp_path: Path,
) -> None:
    """An extra path makes cleanup uncertain, so it is preserved and no new login starts."""
    clock = _Clock()
    manager, provider = _filesystem_manager(tmp_path, clock)
    manager.connect(lifetime_seconds=1)
    assert provider.root is not None
    (provider.root / "unexpected").write_text("keep", encoding="ascii")
    clock.value = 101.0

    with pytest.raises(privilege_connection.ConnectionError, match="unknown files"):
        manager.connect()

    assert (provider.root / "unexpected").read_text(encoding="ascii") == "keep"
    assert provider.opens == 1


def test_replaced_runtime_file_blocks_reconnect_without_deleting_it(
    tmp_path: Path,
) -> None:
    """A changed inode is unsafe cleanup evidence, not a reason to unlink another file."""
    clock = _Clock()
    manager, provider = _filesystem_manager(tmp_path, clock)
    manager.connect(lifetime_seconds=1)
    assert provider.root is not None
    config = provider.root / "config"
    config.unlink()
    config.write_text("replacement", encoding="ascii")
    config.chmod(0o600)
    clock.value = 101.0

    with pytest.raises(privilege_connection.ConnectionError, match="identity changed"):
        manager.connect()

    assert config.read_text(encoding="ascii") == "replacement"
    assert provider.opens == 1


def test_disconnect_closes_only_recorded_verified_master_and_removes_index(
    tmp_path: Path,
) -> None:
    """Disconnect acts on the bound master, never a newly discovered process."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    manager = _manager(tmp_path, clock, provider, _selected_route())
    manager.connect()

    disconnected = manager.disconnect()

    assert disconnected.state == "disconnected"
    assert provider.closed == [4321]
    assert manager.status().state == "disconnected"


def test_lock_contention_refuses_without_starting_a_second_login(
    tmp_path: Path,
) -> None:
    """A held per-route lock is a refusal, not permission for another prompt."""
    clock = _Clock()
    provider = _Provider(tmp_path / "runtime", clock, [], [], [])
    manager = _manager(tmp_path, clock, provider, _selected_route())
    store = privilege_connection.RuntimeConnectionStore(tmp_path / "runtime")
    store.prepare()
    descriptor = os.open(
        store.lock_path(manager.cache_key), os.O_RDWR | os.O_CREAT, 0o600
    )
    flock(descriptor, LOCK_EX | LOCK_NB)
    try:
        with pytest.raises(privilege_connection.ConnectionError, match="busy"):
            manager.connect()
    finally:
        flock(descriptor, LOCK_UN)
        os.close(descriptor)

    assert provider.opened == []


@dataclass
class _BorrowedFilesystemProvider(_FilesystemProvider):
    """Records real runtime files; the borrowed socket is the user's master, outside them."""

    master: Path | None = None
    owner_pid: int = 4242

    @override
    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        lease = super().open_connection(plan=plan, lifetime_seconds=lifetime_seconds)
        lease.paths.control.unlink()
        assert self.master is not None
        master = os.lstat(self.master)
        return replace(
            lease,
            paths=replace(lease.paths, control=self.master),
            owner=ProcessEntry(self.owner_pid, 77, os.getuid()),
            control_device=master.st_dev,
            control_inode=master.st_ino,
        )


@dataclass
class _ProcessTableInspector(_FilesystemInspector):
    live: dict[int, ProcessEntry] = field(default_factory=dict)

    @override
    def inspect_process(self, pid: int) -> ProcessEntry | None:
        return self.live.get(pid)

    @override
    def inspect(self, path: Path) -> RuntimeEntry:
        entry = super().inspect(path)
        return replace(entry, kind="socket") if path.name.startswith("cm-") else entry


def test_a_stale_borrowed_record_is_retired_after_its_master_is_replaced(
    tmp_path: Path,
) -> None:
    """A session that failed without releasing must not block later sessions on its route.

    Its master exits and a later ordinary login puts a new socket at the same path. The
    next session retires the old record, removes only the files that record created, and
    records the new master.
    """
    clock = _Clock()
    master = tmp_path / "cm-ntw@basement:22"
    master.write_text("first master", encoding="ascii")
    master.chmod(0o600)
    inspector = _ProcessTableInspector()

    def session(
        provider: _BorrowedFilesystemProvider, name: str
    ) -> privilege_connection.ManagedMasterProvider:
        manager = privilege_connection.ManagedMasterProvider(
            selected_route=_selected_route(),
            askpass="/usr/bin/askpass",
            transport="borrowed",
            borrowed_control=master,
            provider=provider,
            runtime_root=tmp_path / "runtime",
            clock=clock,
            uid=os.getuid(),
            boot_id=lambda: "boot-1",
            inspector=inspector,
            validator=lambda plan, lease: None,
        )
        provider.root = tmp_path / "runtime" / "m" / manager.cache_key[:12] / name
        return manager

    first_provider = _BorrowedFilesystemProvider(clock, master=master, owner_pid=4242)
    inspector.live[4242] = ProcessEntry(4242, 77, os.getuid())
    first = session(first_provider, "first")
    assert first.connect(lifetime_seconds=10).state == "connected"
    assert first_provider.root is not None
    stale_root = first_provider.root

    del inspector.live[4242]
    master.unlink()
    master.write_text("second master", encoding="ascii")
    master.chmod(0o600)
    second_provider = _BorrowedFilesystemProvider(clock, master=master, owner_pid=4343)
    inspector.live[4343] = ProcessEntry(4343, 77, os.getuid())
    second = session(second_provider, "second")

    status = second.connect(lifetime_seconds=10)

    assert status.state == "connected"
    assert status.lease is not None
    assert status.lease.owner == ProcessEntry(4343, 77, os.getuid())
    assert second_provider.opens == 1
    assert not stale_root.exists()
    assert master.read_text(encoding="ascii") == "second master"


def test_a_stale_borrowed_record_keeps_files_it_did_not_create(tmp_path: Path) -> None:
    """Retiring a borrowed record still refuses when its own runtime files were replaced."""
    clock = _Clock()
    master = tmp_path / "cm-ntw@basement:22"
    master.write_text("master", encoding="ascii")
    master.chmod(0o600)
    inspector = _ProcessTableInspector(live={4242: ProcessEntry(4242, 77, os.getuid())})
    provider = _BorrowedFilesystemProvider(clock, master=master)
    manager = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        transport="borrowed",
        borrowed_control=master,
        provider=provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=os.getuid(),
        boot_id=lambda: "boot-1",
        inspector=inspector,
        validator=lambda plan, lease: None,
    )
    provider.root = tmp_path / "runtime" / "m" / manager.cache_key[:12] / "cycle"
    manager.connect(lifetime_seconds=10)
    identity = provider.root / "identity"
    identity.unlink()
    identity.write_text("not ours", encoding="ascii")
    identity.chmod(0o600)
    inspector.live.clear()

    status = manager.disconnect()

    assert status.state == "unavailable"
    assert identity.read_text(encoding="ascii") == "not ours"


def test_a_stale_borrowed_record_that_cannot_be_retired_blocks_a_new_open(
    tmp_path: Path,
) -> None:
    """If its own files fail their witnesses, the record stays and nothing new opens."""
    clock = _Clock()
    master = tmp_path / "cm-ntw@basement:22"
    master.write_text("master", encoding="ascii")
    master.chmod(0o600)
    inspector = _ProcessTableInspector(live={4242: ProcessEntry(4242, 77, os.getuid())})
    provider = _BorrowedFilesystemProvider(clock, master=master)
    manager = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        transport="borrowed",
        borrowed_control=master,
        provider=provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=os.getuid(),
        boot_id=lambda: "boot-1",
        inspector=inspector,
        validator=lambda plan, lease: None,
    )
    provider.root = tmp_path / "runtime" / "m" / manager.cache_key[:12] / "cycle"
    manager.connect(lifetime_seconds=10)
    record = privilege_connection.RuntimeConnectionStore(tmp_path / "runtime").record_path(
        manager.cache_key
    )
    identity = provider.root / "identity"
    identity.unlink()
    identity.write_text("not ours", encoding="ascii")
    identity.chmod(0o600)
    inspector.live.clear()

    with pytest.raises(privilege_connection.ConnectionError):
        manager.connect(lifetime_seconds=10)

    assert record.exists()
    assert provider.opens == 1
    assert identity.read_text(encoding="ascii") == "not ours"


def test_a_dead_borrowed_master_is_retired_even_when_its_lease_no_longer_validates(
    tmp_path: Path,
) -> None:
    """A changed enrollment snapshot must not leave a dead session's record stuck forever."""
    clock = _Clock()
    master = tmp_path / "cm-ntw@basement:22"
    master.write_text("master", encoding="ascii")
    master.chmod(0o600)
    inspector = _ProcessTableInspector(live={4242: ProcessEntry(4242, 77, os.getuid())})
    valid = [True]

    def validator(plan: PrivateRoutePlan, lease: PrivilegeSshLease) -> None:
        del plan, lease
        if not valid[0]:
            raise privilege_connection.ConnectionError("retained SSH connection enrollment changed")

    provider = _BorrowedFilesystemProvider(clock, master=master)
    manager = privilege_connection.ManagedMasterProvider(
        selected_route=_selected_route(),
        askpass="/usr/bin/askpass",
        transport="borrowed",
        borrowed_control=master,
        provider=provider,
        runtime_root=tmp_path / "runtime",
        clock=clock,
        uid=os.getuid(),
        boot_id=lambda: "boot-1",
        inspector=inspector,
        validator=validator,
    )
    provider.root = tmp_path / "runtime" / "m" / manager.cache_key[:12] / "first"
    manager.connect(lifetime_seconds=10)
    stale_root = provider.root
    valid[0] = False
    inspector.live.clear()

    assert manager.status().state == "disconnected"
    valid[0] = True
    provider.root = stale_root.parent / "second"
    provider.owner_pid = 4343
    inspector.live[4343] = ProcessEntry(4343, 77, os.getuid())

    assert manager.connect(lifetime_seconds=10).state == "connected"
    assert not stale_root.exists()

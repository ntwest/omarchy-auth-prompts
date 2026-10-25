"""Persistent no-agent SSH transport contracts for target exchange."""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event, Lock, Thread
from typing import TYPE_CHECKING, final

import privilege_ssh
import privilege_transport
import pytest
from privilege_protocol import PublicKey
from privilege_target_ssh import (
    TargetExchangeSshChannel,
    TargetExchangeSshUnknownOutcome,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence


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
        f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}",
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("="),
    )


def _host() -> privilege_ssh.HostEnrollment:
    public_key, fingerprint = _security_key_public(6)
    return privilege_ssh.HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_0406"),
        identity_public_key=public_key,
        identity_fingerprint=fingerprint,
    )


def _plan() -> privilege_transport.PrivateRoutePlan:
    return privilege_transport.PrivateRoutePlan(
        route_id=bytes(range(1, 17)),
        target_machine="basement",
        selected_key_fingerprint=_host().identity_fingerprint,
        host=_host(),
        target_broker_pin=PublicKey(b"target-broker"),
    )


def _lease(tmp_path: Path) -> privilege_ssh.PrivilegeSshLease:
    return privilege_ssh.PrivilegeSshLease.open(
        paths=privilege_ssh.PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
        host=_host(),
        now=10.0,
        lifetime_seconds=120,
    )


@dataclass(slots=True)
class _Preparer:
    prepared: privilege_ssh.PreparedPassenger | None = None
    calls: list[tuple[str, ...]] = field(default_factory=list)
    now: float = 10.0

    def prepare(
        self,
        *,
        lease: privilege_ssh.PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: privilege_ssh.RuntimeInspector,
        uid: int,
        runner: privilege_ssh.SshRunner,
        ssh: str,
        command_factory: Callable[[float], Sequence[str]],
        environment: Mapping[str, str],
    ) -> privilege_ssh.PreparedPassenger:
        del lease, clock, inspector, uid, runner, ssh, environment
        command_tuple = tuple(command_factory(self.now))
        self.calls.append(command_tuple)
        return (
            self.prepared
            if self.prepared is not None
            else privilege_ssh.PreparedPassenger(
                argv=("/usr/bin/ssh", *command_tuple),
                environment={"SSH_ASKPASS_REQUIRE": "never"},
            )
        )


@dataclass(slots=True)
class _Process:
    chunks: list[bytes]
    writes: list[bytes] = field(default_factory=list)
    closed: bool = False
    failure: OSError | None = None
    after_read: Callable[[], None] | None = None

    def write(self, data: bytes, *, timeout_seconds: float) -> None:
        assert timeout_seconds > 0
        if self.failure is not None:
            raise self.failure
        self.writes.append(data)

    def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
        assert timeout_seconds > 0
        if self.failure is not None:
            raise self.failure
        if not self.chunks:
            return b""
        chunk = self.chunks[0]
        if len(chunk) <= maximum_bytes:
            result = self.chunks.pop(0)
        else:
            self.chunks[0] = chunk[maximum_bytes:]
            result = chunk[:maximum_bytes]
        if self.after_read is not None:
            callback = self.after_read
            self.after_read = None
            callback()
        return result

    def close(self) -> None:
        self.closed = True


@dataclass(slots=True)
class _Starter:
    process: _Process
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)
    after_start: Callable[[], None] | None = None

    def start(
        self, argv: tuple[str, ...], *, environment: Mapping[str, str]
    ) -> _Process:
        self.calls.append((argv, dict(environment)))
        if self.after_start is not None:
            self.after_start()
        return self.process


@dataclass(slots=True)
class _DeadlineWatcher:
    callback: Callable[[], None]
    cancelled: bool = False

    def cancel(self) -> None:
        self.cancelled = True

    def fire(self) -> None:
        self.callback()


@dataclass(slots=True)
class _DeadlineWatcherFactory:
    watchers: list[tuple[float, _DeadlineWatcher]] = field(default_factory=list)

    def arm(
        self, *, timeout_seconds: float, callback: Callable[[], None]
    ) -> _DeadlineWatcher:
        watcher = _DeadlineWatcher(callback)
        self.watchers.append((timeout_seconds, watcher))
        return watcher


@dataclass(slots=True)
class _UnusedRuntime:
    def inspect(self, path: Path) -> privilege_ssh.RuntimeEntry:
        raise AssertionError(f"unexpected runtime inspection for {path}")

    def inspect_process(self, pid: int) -> privilege_ssh.ProcessEntry | None:
        raise AssertionError(f"unexpected process inspection for {pid}")


@dataclass(slots=True)
class _UnusedRunner:
    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        del argv, environment
        raise AssertionError("unexpected control-master check")


@dataclass(slots=True)
class _Clock:
    value: float

    def now(self) -> float:
        return self.value


@dataclass(slots=True)
class _Runtime:
    entries: dict[Path, privilege_ssh.RuntimeEntry]
    owner: privilege_ssh.ProcessEntry

    def inspect(self, path: Path) -> privilege_ssh.RuntimeEntry:
        return self.entries[path]

    def inspect_process(self, pid: int) -> privilege_ssh.ProcessEntry | None:
        return self.owner if pid == self.owner.pid else None


@dataclass(slots=True)
class _Runner:
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls.append((tuple(argv), dict(environment)))
        return 0


def _bound_lease_and_runtime(
    tmp_path: Path,
) -> tuple[privilege_ssh.PrivilegeSshLease, _Runtime]:
    lease = _lease(tmp_path)
    paths = lease.paths
    owner = privilege_ssh.ProcessEntry(pid=4_242, start_time=99, uid=1_000)
    runtime = _Runtime(
        entries={
            paths.root: privilege_ssh.RuntimeEntry("directory", 1_000, 0o700, 1, 10),
            paths.config: privilege_ssh.RuntimeEntry("regular", 1_000, 0o600, 1, 11),
            paths.known_hosts: privilege_ssh.RuntimeEntry(
                "regular", 1_000, 0o600, 1, 12
            ),
            paths.identity: privilege_ssh.RuntimeEntry("regular", 1_000, 0o600, 1, 13),
            paths.control: privilege_ssh.RuntimeEntry("socket", 1_000, 0o600, 1, 14),
        },
        owner=owner,
    )
    return replace(lease, owner=owner, control_device=1, control_inode=14), runtime


def _reply(payload: bytes) -> list[bytes]:
    frame = len(payload).to_bytes(4, "big") + payload
    return [frame[:2], frame[2:]]


def test_channel_uses_one_checked_scoped_relay_for_multiple_framed_exchanges(
    tmp_path: Path,
) -> None:
    plan = _plan()
    preparer = _Preparer()
    process = _Process(chunks=[*_reply(b"first"), *_reply(b"second")])
    starter = _Starter(process)
    channel = TargetExchangeSshChannel(
        plan=plan,
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={"SSH_AUTH_SOCK": "/tmp/general-agent"},
        preparer=preparer,
        starter=starter,
    )

    assert channel.exchange(b"prepare") == b"first"
    assert channel.exchange(b"approve") == b"second"
    channel.close()

    assert len(starter.calls) == 1
    assert preparer.calls == [
        (
            "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch",
            plan.route_id.hex(),
            "120",
        )
    ]
    assert process.writes == [
        b"\x00\x00\x00\x07prepare",
        b"\x00\x00\x00\x07approve",
    ]
    assert process.closed


def test_channel_refuses_a_malformed_requester_proof_before_writing_it(
    tmp_path: Path,
) -> None:
    process = _Process(chunks=[])
    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=_Starter(process),
    )

    with pytest.raises(TargetExchangeSshUnknownOutcome, match="requester proof"):
        channel.exchange(b"PRPQ\x01malformed")

    assert process.writes == []
    channel.close()


def test_concurrent_exchanges_do_not_interleave_relay_frames(tmp_path: Path) -> None:
    @final
    class BlockingProcess:
        def __init__(self) -> None:
            self.first_read_started = Event()
            self.release_first_read = Event()
            self.second_write = Event()
            self.overlap = False
            self.closed = False
            self._read_lock = Lock()
            self._first_read = True
            self._chunks = [*_reply(b"first"), *_reply(b"second")]

        def write(self, data: bytes, *, timeout_seconds: float) -> None:
            assert timeout_seconds > 0
            if data.endswith(b"second"):
                self.overlap = not self.release_first_read.is_set()
                self.second_write.set()

        def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
            assert timeout_seconds > 0
            with self._read_lock:
                if self._first_read:
                    self._first_read = False
                    self.first_read_started.set()
                    assert self.release_first_read.wait(1.0)
                if not self._chunks:
                    return b""
                chunk = self._chunks[0]
                if len(chunk) <= maximum_bytes:
                    return self._chunks.pop(0)
                self._chunks[0] = chunk[maximum_bytes:]
                return chunk[:maximum_bytes]

        def close(self) -> None:
            self.closed = True

    @final
    class BlockingStarter:
        def __init__(self, process: BlockingProcess) -> None:
            self.process = process

        def start(
            self, argv: tuple[str, ...], *, environment: Mapping[str, str]
        ) -> BlockingProcess:
            del argv, environment
            return self.process

    process = BlockingProcess()
    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=BlockingStarter(process),
    )
    results: dict[str, bytes] = {}
    errors: list[Exception] = []
    second_started = Event()

    def first_exchange() -> None:
        try:
            results["first"] = channel.exchange(b"first")
        except Exception as error:
            errors.append(error)

    def second_exchange() -> None:
        second_started.set()
        try:
            results["second"] = channel.exchange(b"second")
        except Exception as error:
            errors.append(error)

    first = Thread(target=first_exchange)
    second = Thread(target=second_exchange)
    first.start()
    assert process.first_read_started.wait(1.0)
    second.start()
    assert second_started.wait(1.0)
    try:
        assert not process.second_write.wait(0.2)
    finally:
        process.release_first_read.set()
    first.join(timeout=2.0)
    second.join(timeout=2.0)
    channel.close()

    assert not first.is_alive()
    assert not second.is_alive()
    assert not process.overlap
    assert not errors
    assert results == {"first": b"first", "second": b"second"}


def test_deadline_close_can_interrupt_an_in_flight_exchange(tmp_path: Path) -> None:
    @final
    class BlockingProcess:
        def __init__(self) -> None:
            self.read_started = Event()
            self.release_read = Event()
            self.closed = Event()

        def write(self, data: bytes, *, timeout_seconds: float) -> None:
            assert data
            assert timeout_seconds > 0

        def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
            assert maximum_bytes > 0
            assert timeout_seconds > 0
            self.read_started.set()
            self.release_read.wait(1.0)
            return b""

        def close(self) -> None:
            self.closed.set()
            self.release_read.set()

    @final
    class BlockingStarter:
        def __init__(self, process: BlockingProcess) -> None:
            self.process = process

        def start(
            self, argv: tuple[str, ...], *, environment: Mapping[str, str]
        ) -> BlockingProcess:
            del argv, environment
            return self.process

    process = BlockingProcess()
    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=BlockingStarter(process),
    )
    errors: list[Exception] = []

    def exchange() -> None:
        try:
            channel.exchange(b"prepare")
        except Exception as error:
            errors.append(error)

    request = Thread(target=exchange)
    request.start()
    assert process.read_started.wait(1.0)
    closer = Thread(target=channel.close)
    closer.start()
    closed_before_read_finished = process.closed.wait(0.1)
    process.release_read.set()
    request.join(timeout=2.0)
    closer.join(timeout=2.0)

    assert closed_before_read_finished
    assert not request.is_alive()
    assert not closer.is_alive()
    assert errors
    assert isinstance(errors[0], TargetExchangeSshUnknownOutcome)


def test_channel_does_not_retry_a_lost_stream_or_reopen_cold_ssh(
    tmp_path: Path,
) -> None:
    process = _Process(chunks=[], failure=OSError("closed"))
    starter = _Starter(process)
    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=starter,
    )

    with pytest.raises(TargetExchangeSshUnknownOutcome):
        channel.exchange(b"prepare")
    with pytest.raises(TargetExchangeSshUnknownOutcome):
        channel.exchange(b"prepare")

    assert len(starter.calls) == 1
    assert process.writes == []


def test_relay_lifetime_is_floored_from_the_post_check_lease_time(
    tmp_path: Path,
) -> None:
    plan = _plan()
    preparer = _Preparer(now=10.9)
    channel = TargetExchangeSshChannel(
        plan=plan,
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=preparer,
        starter=_Starter(_Process(chunks=[])),
    )
    channel.close()

    assert preparer.calls == [
        (
            "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch",
            plan.route_id.hex(),
            "119",
        )
    ]


def test_delayed_relay_start_is_closed_when_the_lease_expires(tmp_path: Path) -> None:
    clock = _Clock(10.0)
    process = _Process(chunks=[])
    starter = _Starter(process, after_start=lambda: setattr(clock, "value", 130.0))

    with pytest.raises(privilege_ssh.ColdPrivilegeConnection):
        TargetExchangeSshChannel(
            plan=_plan(),
            lease=_lease(tmp_path),
            ssh="/usr/bin/ssh",
            clock=clock.now,
            uid=1_000,
            inspector=_UnusedRuntime(),
            runner=_UnusedRunner(),
            environment={},
            preparer=_Preparer(),
            starter=starter,
        )

    assert len(starter.calls) == 1
    assert process.closed


def test_deadline_watcher_closes_an_idle_relay_at_lease_expiry(
    tmp_path: Path,
) -> None:
    clock = _Clock(10.0)
    process = _Process(chunks=[])
    watcher_factory = _DeadlineWatcherFactory()
    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=clock.now,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=_Starter(process),
        watcher_factory=watcher_factory,
    )

    assert watcher_factory.watchers[0][0] == 120.0
    clock.value = 130.0
    watcher_factory.watchers[0][1].fire()

    assert process.closed
    assert watcher_factory.watchers[0][1].cancelled
    with pytest.raises(TargetExchangeSshUnknownOutcome):
        channel.exchange(b"prepare")


def test_exchange_never_accepts_a_response_after_deadline_expiry(
    tmp_path: Path,
) -> None:
    clock = _Clock(10.0)
    watcher_factory = _DeadlineWatcherFactory()
    process = _Process(chunks=_reply(b"late"))
    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=_lease(tmp_path),
        ssh="/usr/bin/ssh",
        clock=clock.now,
        uid=1_000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=_Starter(process),
        watcher_factory=watcher_factory,
    )

    def expire_lease() -> None:
        clock.value = 130.0
        watcher_factory.watchers[0][1].fire()

    process.after_read = expire_lease

    with pytest.raises(TargetExchangeSshUnknownOutcome):
        channel.exchange(b"prepare")

    assert process.closed


def test_default_preparer_checks_the_bound_master_and_strips_authentication_state(
    tmp_path: Path,
) -> None:
    lease, runtime = _bound_lease_and_runtime(tmp_path)
    runner = _Runner()
    process = _Process(chunks=[])
    starter = _Starter(process)

    channel = TargetExchangeSshChannel(
        plan=_plan(),
        lease=lease,
        ssh="/usr/bin/ssh",
        clock=lambda: 10.0,
        uid=1_000,
        inspector=runtime,
        runner=runner,
        environment={
            "SSH_AUTH_SOCK": "/tmp/general-agent",
            "SSH_ASKPASS": "/tmp/askpass",
        },
        starter=starter,
    )
    channel.close()

    assert len(runner.calls) == 1
    assert runner.calls[0][0][-3:] == ("-O", "check", "basement")
    assert "SSH_AUTH_SOCK" not in runner.calls[0][1]
    assert "SSH_ASKPASS" not in runner.calls[0][1]
    assert "SSH_AUTH_SOCK" not in starter.calls[0][1]
    assert "SSH_ASKPASS" not in starter.calls[0][1]
    assert starter.calls[0][1]["SSH_ASKPASS_REQUIRE"] == "never"
    assert starter.calls[0][0][-3:] == (
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch",
        _plan().route_id.hex(),
        "120",
    )


def test_scoped_relay_command_refuses_to_outlive_the_remaining_lease(
    tmp_path: Path,
) -> None:
    plan = _plan()
    lease = _lease(tmp_path)

    with pytest.raises(privilege_transport.PrivateRouteMismatch):
        plan.scoped_relay_command(lease, ssh="/usr/bin/ssh", lifetime_seconds=601)

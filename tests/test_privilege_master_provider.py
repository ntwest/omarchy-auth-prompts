from __future__ import annotations

import base64
import hashlib
import struct
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import events as auth_events
import privilege_master_provider
import pytest
from privilege_enrollment import KeyEnrollment, MachineEnrollment, SelectedRoute
from privilege_protocol import PublicKey
from privilege_ssh import (
    ColdPrivilegeConnection,
    HostEnrollment,
    LocalRuntimeInspector,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
    RuntimeEntry,
)
from privilege_transport import PrivateRoutePlan
from procs import Proc
from seat_context import OuterContext

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_master_provider import GatedStarter
    from privilege_ssh import MasterReaper, RuntimeInspector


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


def _selected_route() -> SelectedRoute:
    public, fingerprint = _security_key_public(6)
    host = HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_0406"),
        identity_public_key=public,
        identity_fingerprint=fingerprint,
    )
    return SelectedRoute(
        requester=MachineEnrollment("main", "Main", PublicKey(b"r" * 51)),
        target=MachineEnrollment("basement", "Basement", PublicKey(b"t" * 51)),
        seat=MachineEnrollment("laptop", "Laptop", PublicKey(b"s" * 51)),
        key=KeyEnrollment(fingerprint, "0406", public),
        host=host,
        route_id=bytes(range(1, 17)),
    )


@dataclass
class _Starter:
    events: list[str]

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.events.append("start")
        return 123

    def stop(self, owner: ProcessEntry) -> bool:
        self.events.append("stop")
        return True

    def close_turn(self) -> None:
        self.events.append("release")


@dataclass
class _Opener:
    events: list[str]
    fail: bool = False
    starts: int = 0
    environment: dict[str, str] | None = None

    def open(
        self,
        *,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        starter: GatedStarter,
        environment: Mapping[str, str],
        reaper: MasterReaper,
        sleep: Callable[[float], None],
    ) -> PrivilegeSshLease:
        self.events.append("open")
        self.starts += 1
        self.environment = dict(environment)
        starter.start(("/usr/bin/ssh",), environment={})
        if self.fail:
            raise ValueError("open failed")
        self.events.append("ready")
        return replace(
            lease, owner=ProcessEntry(123, 9, uid), control_device=1, control_inode=2
        )


@dataclass
class _Inspector:
    owner: ProcessEntry
    control: RuntimeEntry
    process_calls: int = 0
    inspect_calls: int = 0

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        self.process_calls += 1
        return self.owner if pid == self.owner.pid else None

    def inspect(self, path: Path) -> RuntimeEntry:
        self.inspect_calls += 1
        return self.control


@dataclass
class _Runner:
    calls: int = 0
    result: int = 0

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls += 1
        return self.result


@dataclass
class _Completed:
    returncode: int


@dataclass
class _AdmissionTurns:
    entries: dict[int, dict[str, object]] = field(default_factory=dict)
    removed: list[int] = field(default_factory=list)
    remove_failure: Exception | None = None

    def register(
        self,
        kind: str,
        pid: int,
        label: str,
        requester: str,
        **options: object,
    ) -> dict[str, int]:
        del kind, pid, label, requester, options
        self.entries[41] = {"seq": 41}
        return {"seq": 41}

    def get(self, seq: int) -> dict[str, object] | None:
        return self.entries.get(seq)

    def remove(self, seq: int) -> None:
        self.removed.append(seq)
        self.entries.pop(seq, None)
        if self.remove_failure is not None:
            raise self.remove_failure


def _admission_context() -> OuterContext:
    return OuterContext(
        321,
        654,
        "Laptop",
        "ntw",
        "Basement",
        "0406",
        "Laptop",
        "1" * 32,
        time.monotonic() + 10.0,
        "Open private privilege connection to Basement",
    )


def _prepare_local_admission(
    monkeypatch: pytest.MonkeyPatch, turns: _AdmissionTurns
) -> None:
    def turns_factory(*, lock_wait: float) -> _AdmissionTurns:
        assert lock_wait == 0.1
        return turns

    def alive(pid: int, start: int) -> bool:
        return (pid, start) == (321, 654)

    def stat(pid: int) -> Proc | None:
        if pid == 321:
            return Proc(321, 1, "S", 654, "barrier")
        return Proc(pid, 1, "S", 777, "pytest")

    monkeypatch.setattr(privilege_master_provider, "TurnList", turns_factory)
    monkeypatch.setattr(privilege_master_provider, "prompt_ui_ready", lambda: True)
    monkeypatch.setattr(privilege_master_provider, "seat_unlocked", lambda: True)
    monkeypatch.setattr(privilege_master_provider.procs, "alive", alive)
    monkeypatch.setattr(privilege_master_provider.procs, "stat", stat)


def test_local_admission_wait_failure_removes_registered_turn_and_notes_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    turns = _AdmissionTurns(remove_failure=OSError("remove failed"))
    _prepare_local_admission(monkeypatch, turns)

    def wait_failure(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise OSError("wait failed")

    monkeypatch.setattr(privilege_master_provider, "wait_turn", wait_failure)
    with pytest.raises(privilege_master_provider.PrivateMasterProviderError) as raised:
        privilege_master_provider.LocalOuterTurnAdmission().admit(_admission_context())
    assert turns.removed == [41]
    assert turns.entries == {}
    assert raised.value.__notes__ == ["cold SSH turn cleanup failed"]


def test_local_admission_interrupt_removes_registered_turn_and_preserves_interrupt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    turns = _AdmissionTurns(remove_failure=OSError("remove failed"))
    _prepare_local_admission(monkeypatch, turns)

    def interrupted_wait(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise KeyboardInterrupt

    monkeypatch.setattr(privilege_master_provider, "wait_turn", interrupted_wait)
    with pytest.raises(KeyboardInterrupt) as raised:
        privilege_master_provider.LocalOuterTurnAdmission().admit(_admission_context())
    assert turns.removed == [41]
    assert turns.entries == {}
    assert raised.value.__notes__ == ["cold SSH turn cleanup failed"]


def _provider(
    tmp_path: Path,
    events: list[str],
    opener: _Opener,
    inspector: _Inspector,
    runner: _Runner,
    clock: Callable[[], float] = lambda: 10.0,
) -> tuple[privilege_master_provider.PrivateMasterProvider, PrivateRoutePlan]:
    selected = _selected_route()
    plan = PrivateRoutePlan.from_selected_route(selected)
    return privilege_master_provider.PrivateMasterProvider(
        selected_route=selected,
        askpass="/usr/bin/askpass",
        clock=clock,
        uid=1000,
        opener=opener,
        inspector=inspector,
        runner=runner,
        starter_factory=lambda context: _Starter(events),
        paths_factory=lambda: PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
    ), plan


def _inspector() -> _Inspector:
    return _Inspector(
        ProcessEntry(123, 9, 1000), RuntimeEntry("socket", 1000, 0o600, 1, 2)
    )


@dataclass
class _BarrierHandle:
    closed: bool = False

    def close(self) -> None:
        self.closed = True


@dataclass
class _BarrierAdmission:
    marker: Path
    handle: _BarrierHandle = field(default_factory=_BarrierHandle)
    context: OuterContext | None = None
    refuse: bool = False

    def admit(self, context: OuterContext) -> _BarrierHandle:
        self.context = context
        assert not self.marker.exists()
        if self.refuse:
            raise privilege_master_provider.PrivateMasterProviderError("refused")
        return self.handle


@dataclass
class _MissingProcessInspector:
    def inspect_process(self, pid: int) -> ProcessEntry | None:
        return None

    def inspect(self, path: Path) -> RuntimeEntry:
        raise AssertionError("barrier start must not inspect runtime files")


def _barrier_template() -> OuterContext:
    return OuterContext(
        0,
        0,
        "Laptop",
        "ntw",
        "Basement",
        "0406",
        "Laptop",
        "0" * 32,
        time.monotonic() + 10.0,
        "Open private privilege connection to Basement",
    )


def _marker_argv(marker: Path) -> tuple[str, ...]:
    return (
        "/usr/bin/python3",
        "-I",
        "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).write_text('released')",
        str(marker),
    )


def _wait_for_marker(marker: Path) -> None:
    until = time.monotonic() + 2.0
    while not marker.exists() and time.monotonic() < until:
        time.sleep(0.01)
    assert marker.read_text() == "released"


def test_real_barrier_blocks_until_admission_then_execs_same_process(
    tmp_path: Path,
) -> None:
    (tmp_path / ".nobackup").touch()
    marker = tmp_path / "executed"
    admission = _BarrierAdmission(marker)
    starter = privilege_master_provider.GatedBarrierStarter(
        LocalRuntimeInspector(), admission, _barrier_template(), {}
    )
    pid = starter.start(_marker_argv(marker), environment={})
    assert admission.context is not None
    assert admission.context.pid == pid
    owner = LocalRuntimeInspector().inspect_process(pid)
    assert owner is not None
    assert owner.start_time == admission.context.start
    _wait_for_marker(marker)
    starter.close_turn()
    assert admission.handle.closed


def test_checked_scope_requests_a_finite_lifetime_for_the_exact_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope: list[str] = []
    monkeypatch.setattr(privilege_master_provider.time, "monotonic", lambda: 10.0)

    def run(argv: tuple[str, ...], **options: object) -> _Completed:
        assert argv[0:3] == ("/usr/bin/busctl", "--user", "--timeout=5s")
        assert argv[7] == "StartTransientUnit"
        unit = argv[9]
        assert unit.startswith("omarchy-privilege-ssh-")
        assert unit.endswith(".scope")
        assert argv[10:] == (
            "fail", "2", "PIDs", "au", "1", "4321",
            "RuntimeMaxUSec", "t", "30000000", "0",
        )
        assert options["check"] is True
        scope.append(unit)
        return _Completed(returncode=0)

    def cgroup(pid: int) -> str:
        assert pid == 4321
        assert len(scope) == 1
        return f"0::/user.slice/user-1000.slice/user@1000.service/app.slice/{scope[0]}"

    monkeypatch.setattr(privilege_master_provider.subprocess, "run", run)
    monkeypatch.setattr(privilege_master_provider.procs, "cgroup", cgroup)
    privilege_master_provider.retain_checked_master_scope(4321, 40.0)


def test_retained_barrier_moves_before_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "executed"
    moved: list[int] = []
    deadline = time.monotonic() + 60.0

    def retain(pid: int, until: float) -> None:
        assert until == deadline
        assert not marker.exists()
        moved.append(pid)

    monkeypatch.setattr(privilege_master_provider, "retain_checked_master_scope", retain)
    admission = _BarrierAdmission(marker)
    starter = privilege_master_provider.GatedBarrierStarter(
        LocalRuntimeInspector(), admission, _barrier_template(), {}, retain_until=deadline
    )
    pid = starter.start(_marker_argv(marker), environment={})
    _wait_for_marker(marker)
    assert moved == [pid]
    starter.close_turn()


def test_scope_migration_failure_reaps_child_before_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "executed"
    admission = _BarrierAdmission(marker)

    def refuse(_pid: int, _until: float) -> None:
        raise privilege_master_provider.PrivateMasterProviderError("scope migration refused")

    monkeypatch.setattr(privilege_master_provider, "retain_checked_master_scope", refuse)
    starter = privilege_master_provider.GatedBarrierStarter(
        LocalRuntimeInspector(), admission, _barrier_template(), {},
        retain_until=time.monotonic() + 60.0,
    )
    with pytest.raises(ColdPrivilegeConnection, match="scope migration refused"):
        starter.start(_marker_argv(marker), environment={})
    assert admission.context is None
    assert not marker.exists()
    assert len(starter.children) == 1
    assert next(iter(starter.children.values())).poll() is not None


def test_real_barrier_refusal_reaps_child_without_executing_marker(
    tmp_path: Path,
) -> None:
    (tmp_path / ".nobackup").touch()
    marker = tmp_path / "executed"
    admission = _BarrierAdmission(marker, refuse=True)
    starter = privilege_master_provider.GatedBarrierStarter(
        LocalRuntimeInspector(), admission, _barrier_template(), {}
    )
    with pytest.raises(ColdPrivilegeConnection):
        starter.start(_marker_argv(marker), environment={})
    assert not marker.exists()
    assert len(starter.children) == 1
    assert next(iter(starter.children.values())).poll() is not None
    starter.close_turn()
    assert not admission.handle.closed


def test_real_barrier_missing_process_identity_reaps_before_turn_admission(
    tmp_path: Path,
) -> None:
    (tmp_path / ".nobackup").touch()
    marker = tmp_path / "executed"
    admission = _BarrierAdmission(marker)
    starter = privilege_master_provider.GatedBarrierStarter(
        _MissingProcessInspector(), admission, _barrier_template(), {}
    )
    with pytest.raises(ColdPrivilegeConnection):
        starter.start(_marker_argv(marker), environment={})
    assert admission.context is None
    assert not marker.exists()
    assert len(starter.children) == 1
    assert next(iter(starter.children.values())).poll() is not None


def test_public_runner_uses_exact_environment_and_devnull_streams(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []

    def run(*args: object, **kwargs: object) -> _Completed:
        calls.append(kwargs)
        return _Completed(returncode=23)

    monkeypatch.setattr(privilege_master_provider.subprocess, "run", run)
    result = privilege_master_provider.SubprocessPrivilegeSshRunner().run(
        ("/usr/bin/ssh", "-O", "check"),
        environment={"SSH_ASKPASS_REQUIRE": "never"},
    )
    assert result == 23
    assert calls[0]["env"] == {"SSH_ASKPASS_REQUIRE": "never"}
    assert calls[0]["stdin"] is privilege_master_provider.subprocess.DEVNULL
    assert calls[0]["stdout"] is privilege_master_provider.subprocess.DEVNULL
    assert calls[0]["stderr"] is privilege_master_provider.subprocess.DEVNULL


def test_ensure_releases_turn_after_readiness(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    opener = _Opener(events)
    provider, plan = _provider(tmp_path, events, opener, _inspector(), _Runner())
    provider.ensure(plan=plan, lifetime_seconds=30)
    assert events == ["open", "start", "ready", "release"]
    assert opener.environment == {
        "PATH": "/usr/bin:/bin",
        "SSH_ASKPASS": "/usr/bin/askpass",
        "OMARCHY_PATH": "/usr/share/omarchy",
        "XDG_RUNTIME_DIR": "/run/user/1000",
    }


def test_ensure_retains_requested_lifetime_after_bounded_cold_start(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    readings = iter((10.0, 250.0))
    provider, plan = _provider(
        tmp_path,
        events,
        _Opener(events),
        _inspector(),
        _Runner(),
        clock=lambda: next(readings),
    )
    lease = provider.ensure(plan=plan, lifetime_seconds=30)
    provider.verify(plan=plan, lease=lease, minimum_lifetime_seconds=30)
    assert lease.deadline_monotonic == 280.0


def test_checked_ssh_does_not_post_an_advance_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected_notice(*args: object, **kwargs: object) -> None:
        pytest.fail(f"unexpected advance notification: {args!r} {kwargs!r}")

    monkeypatch.setattr(auth_events, "event", unexpected_notice)
    steps: list[str] = []
    opener = _Opener(steps)
    selected = _selected_route()
    provider = privilege_master_provider.PrivateMasterProvider(
        selected_route=selected,
        askpass="/usr/bin/askpass",
        opener=opener,
        inspector=_inspector(),
        runner=_Runner(),
        starter_factory=lambda context: _Starter(steps),
        paths_factory=lambda: PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
    )
    provider.open_connection(
        plan=PrivateRoutePlan.from_selected_route(selected), lifetime_seconds=900
    )

    assert steps == ["open", "start", "ready", "release"]
    assert (opener.environment or {})["SSH_ASKPASS"] == "/usr/bin/askpass"


def test_open_connection_keeps_its_exact_requested_lifetime(tmp_path: Path) -> None:
    """A retained connection must not inherit the one-shot cold-start allowance."""
    events: list[str] = []
    provider, plan = _provider(
        tmp_path, events, _Opener(events), _inspector(), _Runner()
    )

    lease = provider.open_connection(plan=plan, lifetime_seconds=3_600)

    assert lease.deadline_monotonic == 3_610.0
    assert events == ["open", "start", "ready", "release"]


def test_ensure_opener_failure_releases_turn_without_retry(tmp_path: Path) -> None:
    events: list[str] = []
    opener = _Opener(events, fail=True)
    provider, plan = _provider(tmp_path, events, opener, _inspector(), _Runner())
    with pytest.raises(ValueError, match="open failed"):
        provider.ensure(plan=plan, lifetime_seconds=30)
    assert opener.starts == 1
    assert events == ["open", "start", "release"]


def test_ensure_mismatched_plan_refuses_before_start(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    opener = _Opener(events)
    provider, plan = _provider(tmp_path, events, opener, _inspector(), _Runner())
    with pytest.raises(privilege_master_provider.PrivateMasterProviderError):
        provider.ensure(
            plan=replace(plan, target_machine="elsewhere"), lifetime_seconds=30
        )
    assert events == []
    assert opener.starts == 0


def test_verify_checks_existing_lease_without_new_start_or_prompt(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    opener = _Opener(events)
    inspector = _inspector()
    runner = _Runner()
    provider, plan = _provider(tmp_path, events, opener, inspector, runner)
    lease = replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
            host=plan.host,
            now=10.0,
            lifetime_seconds=30,
        ),
        owner=inspector.owner,
        control_device=1,
        control_inode=2,
    )
    provider.verify(plan=plan, lease=lease, minimum_lifetime_seconds=20)
    assert runner.calls == 1
    assert opener.starts == 0
    assert events == []


def test_verify_refuses_insufficient_remaining_lifetime(tmp_path: Path) -> None:
    events: list[str] = []
    opener = _Opener(events)
    inspector = _inspector()
    runner = _Runner()
    provider, plan = _provider(tmp_path, events, opener, inspector, runner)
    lease = replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
            host=plan.host,
            now=10.0,
            lifetime_seconds=5,
        ),
        owner=inspector.owner,
        control_device=1,
        control_inode=2,
    )
    with pytest.raises(privilege_master_provider.PrivateMasterProviderError):
        provider.verify(plan=plan, lease=lease, minimum_lifetime_seconds=20)
    assert runner.calls == 0
    assert opener.starts == 0
    assert events == []

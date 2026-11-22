"""Labelled, one-shot admission for a private privilege SSH control master."""

from __future__ import annotations

import json
import math
import os
import secrets
import subprocess
import time
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Protocol, final

import events
import procs
import settings
from privilege_ssh import (
    ColdPrivilegeConnection,
    LocalRuntimeInspector,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
    ProcessMasterReaper,
    SubprocessMasterStarter,
    check_master_argv,
    open_master,
    validate_private_runtime,
)
from seat_context import OuterContext, outer_identity, prompt_ui_ready
from seat_supervisor import close_prompt, seat_unlocked
from turns import LockTimeout, TurnList, ready, wait_turn

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_enrollment import SelectedRoute
    from privilege_ssh import MasterReaper, RuntimeInspector, SshRunner
    from privilege_transport import PrivateRoutePlan


_SSH = "/usr/bin/ssh"
_PYTHON = "/usr/bin/python3"
_OMARCHY_PATH = "/usr/share/omarchy"
_STARTUP_TIMEOUT_SECONDS = 120.0
_RUN_TIMEOUT_SECONDS = 5.0
_MAX_LIFETIME_SECONDS = 600
# One cold path may wait 120 seconds for the shared turn, then spend another
# 120 seconds waiting for the private SSH master to become ready.
_COLD_START_ALLOWANCE_SECONDS = 240
_BARRIER_PROGRAM = """import json, os, sys
payload = json.loads(sys.argv[1])
fd = int(payload[\"fd\"])
if os.read(fd, 1) != b\"1\":
    sys.exit(1)
os.close(fd)
os.execve(payload[\"argv\"][0], payload[\"argv\"], payload[\"env\"])
"""


class PrivateMasterProviderError(ValueError):
    """The selected route cannot obtain or verify its private SSH master."""


class TurnHandle(Protocol):
    def close(self) -> None:
        """Close only this admitted cold-login turn."""


class TurnAdmission(Protocol):
    def admit(self, context: OuterContext) -> TurnHandle:
        """Register and admit exactly the barrier child represented by ``context``."""
        ...


class ColdAnnouncement(Protocol):
    def announce(self, context: OuterContext) -> None:
        """Tell the seat user that this distinct cold login may request PIN or touch."""


class GatedStarter(Protocol):
    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int: ...

    def stop(self, owner: ProcessEntry) -> bool: ...

    def close_turn(self) -> None: ...


class MasterOpener(Protocol):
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
    ) -> PrivilegeSshLease: ...


@final
class SubprocessPrivilegeSshRunner:
    """Run one already-sterile no-auth SSH check with bounded discarded output."""

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        try:
            return subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=dict(environment),
                timeout=_RUN_TIMEOUT_SECONDS,
                check=False,
            ).returncode
        except OSError, subprocess.TimeoutExpired:
            return 255


@final
class _OpenMaster:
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
        return open_master(
            lease=lease,
            clock=clock,
            inspector=inspector,
            uid=uid,
            starter=starter,
            ssh=_SSH,
            environment=environment,
            sleep=sleep,
            reaper=reaper,
            startup_timeout_seconds=_STARTUP_TIMEOUT_SECONDS,
        )


@dataclass(slots=True)
class _OuterTurnHandle:
    turns: TurnList
    seq: int
    context: OuterContext

    def close(self) -> None:
        close_prompt(
            outer_identity(self.context.job_id, self.context.pid, self.context.start)
        )
        self.turns.remove(self.seq)


@final
class LocalOuterTurnAdmission:
    """Production turn admission with the same live-seat checks as ``OuterTurn``."""

    def admit(self, context: OuterContext) -> TurnHandle:
        if (
            not prompt_ui_ready()
            or not seat_unlocked()
            or not procs.alive(context.pid, context.start)
        ):
            raise PrivateMasterProviderError(
                "cold SSH authentication cannot be presented safely"
            )
        turns = TurnList(lock_wait=0.1)
        owner = procs.stat(os.getpid())
        if owner is None:
            raise PrivateMasterProviderError("cold SSH turn owner is unavailable")
        seq: int | None = None
        try:
            entry = turns.register(
                "ssh",
                context.pid,
                context.label(),
                context.requester,
                requesting_machine=context.requester,
                outer_context=json.dumps(asdict(context), separators=(",", ":")),
                outer_job=context.job_id,
                destination=f"{context.user}@{context.destination}",
                expected_start=context.start,
                cleanup_owner=(owner.pid, owner.start),
            )
            seq = entry["seq"]

            def cancelled() -> bool:
                current = turns.get(seq)
                return (
                    not prompt_ui_ready()
                    or not seat_unlocked()
                    or not procs.alive(context.pid, context.start)
                    or (current is not None and current.get("cancel_requested", False))
                )

            outcome = wait_turn(
                turns,
                seq,
                timeout=min(120.0, max(0.0, context.deadline - time.monotonic())),
                verdict=ready,
                cancelled=cancelled,
            )
        except BaseException as error:
            cleanup_error: Exception | None = None
            if seq is not None:
                try:
                    turns.remove(seq)
                except Exception as cleanup:
                    cleanup_error = cleanup
            if isinstance(error, (LockTimeout, OSError, ValueError)):
                primary = PrivateMasterProviderError(
                    "cold SSH turn could not be admitted"
                )
                if cleanup_error is not None:
                    primary.add_note("cold SSH turn cleanup failed")
                raise primary from error
            if cleanup_error is not None:
                error.add_note("cold SSH turn cleanup failed")
            raise
        if outcome != "turn":
            try:
                turns.remove(seq)
            except Exception as error:
                primary = PrivateMasterProviderError("cold SSH turn was refused")
                primary.add_note("cold SSH turn cleanup failed")
                raise primary from error
            raise PrivateMasterProviderError("cold SSH turn was refused")
        return _OuterTurnHandle(turns=turns, seq=seq, context=context)


@final
class EventColdAnnouncement:
    """Log the cold-login transition without creating a detached notice."""

    def announce(self, context: OuterContext) -> None:
        events.record(
            "privilege-ssh-cold",
            context.label(),
            context.requester,
            detail="Open the private privilege connection before approval.",
            action_max=1800,
        )


def retain_checked_master_scope(pid: int, deadline: float) -> None:
    """Move our still-held child to a finite user scope before SSH can start."""
    remaining = deadline - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        raise PrivateMasterProviderError("checked SSH master scope expired before start")
    unit = f"omarchy-privilege-ssh-{secrets.token_hex(12)}.scope"
    runtime = f"/run/user/{os.getuid()}"
    try:
        subprocess.run(
            (
                "/usr/bin/busctl", "--user", "--timeout=5s", "call",
                "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager", "StartTransientUnit",
                "ssa(sv)a(sa(sv))", unit, "fail", "2",
                "PIDs", "au", "1", str(pid),
                "RuntimeMaxUSec", "t", str(max(1, math.floor(remaining * 1_000_000))),
                "0",
            ),
            env={"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": runtime,
                 "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_RUN_TIMEOUT_SECONDS,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise PrivateMasterProviderError("checked SSH master scope could not start") from error
    verify_until = min(deadline, time.monotonic() + _RUN_TIMEOUT_SECONDS)
    while time.monotonic() < verify_until:
        if any(
            line.startswith("0::/") and line.endswith(f"/{unit}")
            for line in procs.cgroup(pid).splitlines()
        ):
            return
        time.sleep(0.02)
    raise PrivateMasterProviderError("checked SSH master scope migration was not verified")


@dataclass(slots=True)
class GatedBarrierStarter:
    inspector: RuntimeInspector
    admission: TurnAdmission
    context_template: OuterContext
    children: dict[int, subprocess.Popen[bytes]]
    handle: TurnHandle | None = None
    retain_until: float | None = None

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        payload_environment = dict(environment)
        reader = -1
        writer = -1
        try:
            reader, writer = os.pipe2(os.O_CLOEXEC)
            payload = json.dumps(
                {"fd": reader, "argv": list(argv), "env": payload_environment},
                separators=(",", ":"),
            )
            child = subprocess.Popen(
                [_PYTHON, "-I", "-c", _BARRIER_PROGRAM, payload],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin"},
                start_new_session=True,
                close_fds=True,
                pass_fds=(reader,),
            )
        except (OSError, ValueError) as error:
            if writer >= 0:
                os.close(writer)
            raise ColdPrivilegeConnection(
                "could not create the SSH execution barrier"
            ) from error
        finally:
            if reader >= 0:
                os.close(reader)
        self.children[child.pid] = child
        try:
            owner = self.inspector.inspect_process(child.pid)
        except LookupError:
            owner = None
        if owner is None or owner.pid != child.pid or owner.start_time <= 0:
            os.close(writer)
            self._stop_child(child)
            raise ColdPrivilegeConnection(
                "SSH execution barrier process is unavailable"
            )
        context = OuterContext(
            owner.pid,
            owner.start_time,
            self.context_template.requester,
            self.context_template.user,
            self.context_template.destination,
            self.context_template.key,
            self.context_template.seat,
            self.context_template.job_id,
            self.context_template.deadline,
            self.context_template.description,
        )
        try:
            if self.retain_until is not None:
                retain_checked_master_scope(child.pid, self.retain_until)
            self.handle = self.admission.admit(context)
            os.write(writer, b"1")
        except PrivateMasterProviderError as error:
            self._stop_child(child)
            raise ColdPrivilegeConnection(str(error)) from None
        except OSError:
            self._stop_child(child)
            raise ColdPrivilegeConnection(
                "cold SSH authentication was not admitted"
            ) from None
        finally:
            os.close(writer)
        return child.pid

    def stop(self, owner: ProcessEntry) -> bool:
        child = self.children.pop(owner.pid, None)
        if child is None:
            return False
        self._stop_child(child)
        return True

    def close_turn(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None

    @staticmethod
    def _stop_child(child: subprocess.Popen[bytes]) -> None:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=_RUN_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=_RUN_TIMEOUT_SECONDS)


@final
class PrivateMasterProvider:
    """Open one labelled cold private master for one immutable root-enrolled route."""

    def __init__(
        self,
        *,
        selected_route: SelectedRoute,
        askpass: str,
        clock: Callable[[], float] = time.monotonic,
        uid: int | None = None,
        admission: TurnAdmission | None = None,
        announcement: ColdAnnouncement | None = None,
        inspector: RuntimeInspector | None = None,
        opener: MasterOpener | None = None,
        runner: SshRunner | None = None,
        reaper: MasterReaper | None = None,
        starter_factory: Callable[[OuterContext], GatedStarter] | None = None,
        paths_factory: Callable[[], PrivilegeSshPaths] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        from privilege_transport import PrivateRoutePlan

        if not askpass.startswith("/"):
            raise PrivateMasterProviderError(
                "contextual SSH askpass path must be absolute"
            )
        self._selected_route = selected_route
        self._plan = PrivateRoutePlan.from_selected_route(selected_route)
        self._askpass = askpass
        self._clock = clock
        self._uid = os.getuid() if uid is None else uid
        self._admission = LocalOuterTurnAdmission() if admission is None else admission
        self._announcement = (
            EventColdAnnouncement() if announcement is None else announcement
        )
        self._inspector = LocalRuntimeInspector() if inspector is None else inspector
        self._opener = _OpenMaster() if opener is None else opener
        self._runner = SubprocessPrivilegeSshRunner() if runner is None else runner
        self._reaper = ProcessMasterReaper() if reaper is None else reaper
        self._starter_factory = starter_factory
        self._paths_factory = paths_factory
        self._sleep = sleep

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        self._require_plan(plan)
        if not 0 < lifetime_seconds <= _MAX_LIFETIME_SECONDS:
            raise PrivateMasterProviderError(
                "private SSH lifetime must be finite and at most 600 seconds"
            )
        return self._open(
            plan=plan, lifetime_seconds=lifetime_seconds + _COLD_START_ALLOWANCE_SECONDS
        )

    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        """Open an explicitly retained finite transport without extending its deadline."""
        self._require_plan(plan)
        if not 0 < lifetime_seconds <= 86_400:
            raise PrivateMasterProviderError(
                "private SSH connection lifetime must be finite and at most 86400 seconds"
            )
        return self._open(plan=plan, lifetime_seconds=lifetime_seconds, retain=True)

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None:
        """Stop only this still-bound private master through the pidfd-backed starter."""
        self._require_plan(plan)
        if lease.host != plan.host or lease.owner is None:
            raise PrivateMasterProviderError(
                "private SSH master is not bound to this enrolled route"
            )
        try:
            validate_private_runtime(
                paths=lease.paths, inspector=self._inspector, uid=self._uid
            )
            owner = self._inspector.inspect_process(lease.owner.pid)
            control = self._inspector.inspect(lease.paths.control)
        except (LookupError, OSError, ValueError) as error:
            raise PrivateMasterProviderError(
                "private SSH master cannot be safely closed"
            ) from error
        if (
            owner != lease.owner
            or lease.control_device is None
            or lease.control_inode is None
            or control.device != lease.control_device
            or control.inode != lease.control_inode
        ):
            raise PrivateMasterProviderError("private SSH master identity changed")
        if not SubprocessMasterStarter().stop(lease.owner):
            raise PrivateMasterProviderError(
                "private SSH master could not be stopped safely"
            )

    def _open(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int, retain: bool = False
    ) -> PrivilegeSshLease:
        now = self._clock()
        paths = self._paths()
        lease = PrivilegeSshLease.open(
            paths=paths,
            host=plan.host,
            now=now,
            lifetime_seconds=lifetime_seconds,
        )
        admission_deadline = min(
            lease.deadline_monotonic, now + _COLD_START_ALLOWANCE_SECONDS
        )
        context = OuterContext(
            0,
            0,
            self._selected_route.seat.label,
            "ntw",
            self._selected_route.target.label,
            self._selected_route.key.label,
            self._selected_route.seat.label,
            secrets.token_hex(16),
            admission_deadline,
            f"Open private privilege connection to {self._selected_route.target.label}",
        )
        self._announcement.announce(context)
        starter = self._new_starter(context, lease.deadline_monotonic if retain else None)
        try:
            bound = self._opener.open(
                lease=lease,
                clock=self._clock,
                inspector=self._inspector,
                uid=self._uid,
                starter=starter,
                environment={
                    "PATH": "/usr/bin:/bin",
                    "SSH_ASKPASS": self._askpass,
                    "OMARCHY_PATH": _OMARCHY_PATH,
                    "XDG_RUNTIME_DIR": f"/run/user/{self._uid}",
                },
                reaper=self._reaper,
                sleep=self._sleep,
            )
            if (
                bound.host != plan.host
                or bound.owner is None
                or bound.control_device is None
                or bound.control_inode is None
            ):
                raise PrivateMasterProviderError(
                    "private SSH opener did not return verified bound readiness"
                )
            if retain:
                try:
                    self.verify(plan=plan, lease=bound, minimum_lifetime_seconds=1)
                except PrivateMasterProviderError:
                    self.close_connection(plan=plan, lease=bound)
                    raise
            return bound
        finally:
            starter.close_turn()

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        self._require_plan(plan)
        now = self._clock()
        if (
            not 0 < minimum_lifetime_seconds <= _MAX_LIFETIME_SECONDS
            or not math.isfinite(now)
            or lease.deadline_monotonic - now < minimum_lifetime_seconds
        ):
            raise PrivateMasterProviderError(
                "private SSH master does not retain the requested minimum lifetime"
            )
        if (
            lease.host != plan.host
            or lease.owner is None
            or lease.control_device is None
            or lease.control_inode is None
        ):
            raise PrivateMasterProviderError(
                "private SSH master is not bound to this enrolled route"
            )
        try:
            owner = self._inspector.inspect_process(lease.owner.pid)
            control = self._inspector.inspect(lease.paths.control)
        except LookupError as error:
            raise PrivateMasterProviderError(
                "private SSH master process cannot be inspected"
            ) from error
        if owner != lease.owner:
            raise PrivateMasterProviderError(
                "private SSH master process identity changed"
            )
        if (
            control.device != lease.control_device
            or control.inode != lease.control_inode
        ):
            raise PrivateMasterProviderError(
                "private SSH control socket identity changed"
            )
        if (
            self._runner.run(
                check_master_argv(lease, _SSH),
                environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
            )
            != 0
        ):
            raise PrivateMasterProviderError("private SSH master is not live")

    def _require_plan(self, plan: PrivateRoutePlan) -> None:
        if plan != self._plan:
            raise PrivateMasterProviderError(
                "private SSH plan differs from the retained enrolled route"
            )

    def _paths(self) -> PrivilegeSshPaths:
        if self._paths_factory is not None:
            return self._paths_factory()
        return PrivilegeSshPaths.for_runtime(settings.runtime_dir() / "privilege-ssh")

    def _new_starter(self, context: OuterContext, retain_until: float | None) -> GatedStarter:
        if self._starter_factory is not None:
            return self._starter_factory(context)
        return GatedBarrierStarter(
            self._inspector, self._admission, context, {}, retain_until=retain_until
        )

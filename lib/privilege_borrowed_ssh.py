"""Use one checked ordinary SSH master without opening or owning another one."""

from __future__ import annotations

import math
import os
import re
import stat
import subprocess
import time
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Protocol, final

import settings
from privilege_connection import ConnectionStatus, ManagedMasterProvider
from privilege_ssh import (
    LocalRuntimeInspector,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
    RuntimeEntry,
    RuntimeInspector,
    create_private_runtime,
    validate_private_runtime,
)
from privilege_transport import PrivateRoutePlan, connection_record_key

if TYPE_CHECKING:
    import pathlib
    from collections.abc import Callable

    from privilege_enrollment import SelectedRoute


_CHECK_REPLY = re.compile(r"Master running \(pid=([1-9][0-9]*)\)\r?\n")
_MAX_COMMAND_LIFETIME_SECONDS = 600


class BorrowedSshError(ValueError):
    """The configured ordinary SSH master cannot carry root approval."""


class _ControlChecker(Protocol):
    def check(self, *, control_path: pathlib.Path, host: str) -> ProcessEntry:
        """Return the exact ordinary-master process owning one live socket."""
        ...


@final
class _SubprocessControlChecker:
    def __init__(self, *, inspector: RuntimeInspector, uid: int) -> None:
        self._inspector = inspector
        self._uid = uid

    def check(self, *, control_path: pathlib.Path, host: str) -> ProcessEntry:
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"}
        }
        environment["SSH_ASKPASS_REQUIRE"] = "never"
        try:
            completed = subprocess.run(
                (
                    "/usr/bin/ssh",
                    "-F",
                    "/dev/null",
                    "-S",
                    str(control_path),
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
                    "-o",
                    "ProxyCommand=/usr/bin/false",
                    "-o",
                    "ProxyJump=none",
                    "-O",
                    "check",
                    host,
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=environment,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise BorrowedSshError("ordinary SSH master is unavailable") from error
        reply = completed.stdout + completed.stderr
        matched = _CHECK_REPLY.search(reply.decode("ascii", errors="replace"))
        if completed.returncode != 0 or matched is None:
            raise BorrowedSshError("ordinary SSH master is unavailable")
        try:
            owner = self._inspector.inspect_process(int(matched.group(1)))
        except LookupError as error:
            raise BorrowedSshError("ordinary SSH master is unavailable") from error
        if owner is None or owner.uid != self._uid:
            raise BorrowedSshError("ordinary SSH master is unavailable")
        return owner


@dataclass(slots=True)
class _BorrowedOpener:
    plan: PrivateRoutePlan
    control_path: pathlib.Path
    runtime_root: pathlib.Path
    clock: Callable[[], float]
    uid: int
    inspector: RuntimeInspector
    checker: _ControlChecker

    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        self._require_plan(plan)
        if not 0 < lifetime_seconds <= _MAX_COMMAND_LIFETIME_SECONDS:
            raise BorrowedSshError("borrowed SSH lifetime is unavailable")
        owner = self._check_owner()
        control = self._control_entry()
        now = self._now()
        parent = self.runtime_root / "m" / connection_record_key(plan)[:12]
        private_runtime_directory(self.runtime_root, parent, self.uid)
        template = PrivilegeSshPaths.for_runtime(parent / "template")
        generated = template.fresh_attempt()
        paths = PrivilegeSshPaths(
            root=generated.root,
            config=generated.config,
            known_hosts=generated.known_hosts,
            identity=generated.identity,
            control=self.control_path,
        )
        create_private_runtime(paths=paths, host=plan.host, uid=self.uid)
        return replace(
            PrivilegeSshLease.open(
                paths=paths,
                host=plan.host,
                now=now,
                lifetime_seconds=lifetime_seconds,
            ),
            owner=owner,
            control_device=control.device,
            control_inode=control.inode,
        )

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None:
        self._require_plan(plan)
        if lease.host != plan.host:
            raise BorrowedSshError("borrowed SSH route changed")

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
        self._require_plan(plan)
        if (
            lease.host != plan.host
            or lease.owner is None
            or lease.control_device is None
            or lease.control_inode is None
            or not 0 < minimum_lifetime_seconds <= _MAX_COMMAND_LIFETIME_SECONDS
            or lease.deadline_monotonic - self._now() < minimum_lifetime_seconds
        ):
            raise BorrowedSshError("borrowed SSH master is unavailable")
        owner = self._check_owner()
        control = self._control_entry()
        if (
            owner != lease.owner
            or control.device != lease.control_device
            or control.inode != lease.control_inode
        ):
            raise BorrowedSshError("borrowed SSH master changed")
        try:
            validate_private_runtime(paths=lease.paths, inspector=self.inspector, uid=self.uid)
        except (LookupError, ValueError) as error:
            raise BorrowedSshError("borrowed SSH runtime changed") from error

    def _now(self) -> float:
        value = self.clock()
        if not math.isfinite(value):
            raise BorrowedSshError("borrowed SSH clock is unavailable")
        return value

    def _check_owner(self) -> ProcessEntry:
        return self.checker.check(control_path=self.control_path, host=self.plan.host.host_id)

    def _control_entry(self) -> RuntimeEntry:
        try:
            entry = self.inspector.inspect(self.control_path)
        except LookupError as error:
            raise BorrowedSshError("ordinary SSH master is unavailable") from error
        if entry.kind != "socket" or entry.uid != self.uid or entry.mode != 0o600:
            raise BorrowedSshError("ordinary SSH master is unavailable")
        return entry

    def _require_plan(self, plan: PrivateRoutePlan) -> None:
        if plan != self.plan:
            raise BorrowedSshError("borrowed SSH route differs from enrollment")

def private_runtime_directory(
    runtime_root: pathlib.Path, path: pathlib.Path, uid: int
) -> None:
    """Create and validate each managed runtime ancestor without umask leakage."""
    try:
        relative = path.relative_to(runtime_root)
    except ValueError as error:
        raise BorrowedSshError("borrowed SSH runtime is unavailable") from error
    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise BorrowedSshError("borrowed SSH runtime is unavailable")
    current = runtime_root
    for part in (".", *relative.parts):
        try:
            if part != ".":
                current = current / part
                current.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError as error:
            raise BorrowedSshError("borrowed SSH runtime is unavailable") from error
        try:
            metadata = current.stat(follow_symlinks=False)
        except OSError as error:
            raise BorrowedSshError("borrowed SSH runtime is unavailable") from error
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != uid
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise BorrowedSshError("borrowed SSH runtime is unavailable")
    try:
        (path / ".nobackup").touch(exist_ok=True)
        (path / ".nobackup").chmod(0o600)
    except OSError as error:
        raise BorrowedSshError("borrowed SSH runtime is unavailable") from error


@final
class BorrowedMasterProvider:
    """Record a checked ordinary master without taking ownership of that master."""

    def __init__(
        self,
        *,
        selected_route: SelectedRoute,
        control_path: pathlib.Path,
        checker: _ControlChecker | None = None,
        runtime_root: pathlib.Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        uid: int | None = None,
        boot_id: Callable[[], str] | None = None,
        inspector: RuntimeInspector | None = None,
    ) -> None:
        if (
            not control_path.is_absolute()
            or ".." in control_path.parts
            or "\0" in str(control_path)
        ):
            raise BorrowedSshError("borrowed SSH control path is invalid")
        resolved_uid = os.getuid() if uid is None else uid
        if resolved_uid < 0:
            raise BorrowedSshError("borrowed SSH user is invalid")
        resolved_inspector = LocalRuntimeInspector() if inspector is None else inspector
        plan = PrivateRoutePlan.from_selected_route(selected_route)
        root = (
            settings.runtime_dir() / "privilege-connection"
            if runtime_root is None
            else runtime_root
        )
        opener = _BorrowedOpener(
            plan=plan,
            control_path=control_path,
            runtime_root=root,
            clock=clock,
            uid=resolved_uid,
            inspector=resolved_inspector,
            checker=(
                _SubprocessControlChecker(inspector=resolved_inspector, uid=resolved_uid)
                if checker is None
                else checker
            ),
        )
        self._manager = ManagedMasterProvider(
            selected_route=selected_route,
            askpass="/usr/bin/false",
            transport="borrowed",
            borrowed_control=control_path,
            provider=opener,
            runtime_root=root,
            clock=clock,
            uid=resolved_uid,
            boot_id=boot_id,
            inspector=resolved_inspector,
        )

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        return self._manager.ensure(plan=plan, lifetime_seconds=lifetime_seconds)

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        self._manager.verify(
            plan=plan,
            lease=lease,
            minimum_lifetime_seconds=minimum_lifetime_seconds,
        )

    def status(self) -> ConnectionStatus:
        return self._manager.status()

    def release(self) -> ConnectionStatus:
        return self._manager.disconnect()

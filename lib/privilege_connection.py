"""A bounded, checked ordinary-user SSH master retained across approvals."""

from __future__ import annotations

import json
import math
import os
import secrets
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from fcntl import LOCK_EX, LOCK_NB, LOCK_UN, flock
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol, final

import settings
from privilege_master_provider import PrivateMasterProvider, PrivateMasterProviderError
from privilege_ssh import (
    MAX_LIFETIME_SECONDS,
    ColdPrivilegeConnection,
    LocalRuntimeInspector,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
    RuntimeEntry,
    RuntimeInspector,
    render_config,
    render_known_hosts,
    selected_identity_snapshot,
)
from privilege_transport import PrivateRoutePlan, connection_record_key

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from privilege_enrollment import SelectedRoute


DEFAULT_CONNECTION_LIFETIME_SECONDS = 3_600
MAX_CONNECTION_LIFETIME_SECONDS = MAX_LIFETIME_SECONDS
_COMMAND_LIFETIME_LIMIT_SECONDS = 600
_MAX_RECORD_BYTES = 16 * 1024
_PRIVATE_RECORD_VERSION = 1
_BORROWED_RECORD_VERSION = 2


class ConnectionError(ValueError):
    """The retained SSH connection is missing or unsafe to reuse."""


class _DeadConnection(ConnectionError):
    """A previously verified master ended without a changed bound identity."""


@dataclass(frozen=True, slots=True)
class ConnectionStatus:
    """The observable state of one exact enrolled retained master."""

    state: Literal["connected", "disconnected", "expired", "unavailable"]
    remaining_seconds: int
    lease: PrivilegeSshLease | None
    reason: str | None = None


class _MasterProvider(Protocol):
    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease: ...

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None: ...

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease: ...

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class _StoredConnection:
    transport: Literal["private", "borrowed"]
    plan_digest: str
    boot_id: str
    root_relative: str
    deadline_monotonic: float
    owner: ProcessEntry
    control_device: int
    control_inode: int
    witnesses: tuple[RuntimeEntry, ...]
    borrowed_control: str | None = None


@dataclass(frozen=True, slots=True)
class _JsonObject:
    values: dict[str, object]


@final
class RuntimeConnectionStore:
    """Strict, per-route cache records under one private runtime directory."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def prepare(self) -> None:
        _private_directory(self._root)
        _private_directory(self._root / "records")
        _private_directory(self._root / "locks")

    @contextmanager
    def locked(self, key: str) -> Generator[None]:
        self.prepare()
        path = self._root / "locks" / f"{key}.lock"
        try:
            descriptor = os.open(
                path,
                os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
            )
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection lock is unavailable"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or metadata.st_nlink != 1
            ):
                raise ConnectionError("retained SSH connection lock is not private")
            try:
                flock(descriptor, LOCK_EX | LOCK_NB)
            except BlockingIOError as error:
                raise ConnectionError("retained SSH connection is busy") from error
            except OSError as error:
                raise ConnectionError("retained SSH connection lock failed") from error
            try:
                yield
            finally:
                flock(descriptor, LOCK_UN)
        finally:
            os.close(descriptor)

    def load(self, key: str) -> _StoredConnection | None:
        if not _private_existing_directory(self._root):
            return None
        if not _private_existing_directory(self._root / "records"):
            return None
        path = self._record_path(key)
        try:
            descriptor = os.open(
                path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            )
        except FileNotFoundError:
            return None
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection record is unavailable"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or metadata.st_nlink != 1
            ):
                raise ConnectionError("retained SSH connection record is not private")
            payload = os.read(descriptor, _MAX_RECORD_BYTES + 1)
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection record cannot be read"
            ) from error
        finally:
            os.close(descriptor)
        if len(payload) > _MAX_RECORD_BYTES:
            raise ConnectionError("retained SSH connection record is too large")
        try:
            value: object = json.loads(payload, object_hook=_json_object)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ConnectionError(
                "retained SSH connection record is malformed"
            ) from error
        return _decode_record(value)

    def save(self, key: str, record: _StoredConnection) -> None:
        self.prepare()
        destination = self._record_path(key)
        payload = _encode_record(record)
        temporary = destination.with_name(f".{destination.name}.{secrets.token_hex(8)}")
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                0o600,
            )
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection record cannot be created"
            ) from error
        try:
            _write_all(descriptor, payload)
            os.fsync(descriptor)
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection record cannot be written"
            ) from error
        finally:
            os.close(descriptor)
        try:
            temporary.replace(destination)
            directory = os.open(
                destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            )
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection record cannot be committed"
            ) from error

    def remove(self, key: str) -> None:
        try:
            self._record_path(key).unlink()
        except FileNotFoundError:
            return
        except OSError as error:
            raise ConnectionError(
                "retained SSH connection record cannot be removed"
            ) from error

    def record_path(self, key: str) -> Path:
        return self._record_path(key)

    def lock_path(self, key: str) -> Path:
        return self._root / "locks" / f"{key}.lock"

    def _record_path(self, key: str) -> Path:
        return self._root / "records" / f"{key}.json"


@final
class ManagedMasterProvider:
    """Retain exactly one verified user SSH master for one selected enrollment."""

    def __init__(
        self,
        *,
        selected_route: SelectedRoute,
        askpass: str,
        transport: Literal["private", "borrowed"] = "private",
        borrowed_control: Path | None = None,
        provider: _MasterProvider | None = None,
        store: RuntimeConnectionStore | None = None,
        runtime_root: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        uid: int | None = None,
        boot_id: Callable[[], str] | None = None,
        inspector: RuntimeInspector | None = None,
        validator: Callable[[PrivateRoutePlan, PrivilegeSshLease], None] | None = None,
        witnesser: Callable[[PrivilegeSshLease], tuple[RuntimeEntry, ...]]
        | None = None,
        cleanup: Callable[[PrivilegeSshLease, _StoredConnection, bool], None]
        | None = None,
    ) -> None:
        if not askpass.startswith("/"):
            raise ConnectionError("contextual SSH askpass path must be absolute")
        if transport == "borrowed":
            if (
                borrowed_control is None
                or not borrowed_control.is_absolute()
                or ".." in borrowed_control.parts
                or "\0" in str(borrowed_control)
            ):
                raise ConnectionError("borrowed SSH control path is invalid")
        elif borrowed_control is not None:
            raise ConnectionError("private SSH connection has a borrowed control path")
        self._selected_route = selected_route
        self._transport: Literal["private", "borrowed"] = transport
        self._borrowed_control = borrowed_control
        self._plan = PrivateRoutePlan.from_selected_route(selected_route)
        self._clock = clock
        self._uid = os.getuid() if uid is None else uid
        self._boot_id = _local_boot_id if boot_id is None else boot_id
        self._inspector = LocalRuntimeInspector() if inspector is None else inspector
        self._runtime_root = (
            settings.runtime_dir() / "privilege-connection"
            if runtime_root is None
            else runtime_root
        )
        self._key = connection_record_key(self._plan)
        self._store = (
            RuntimeConnectionStore(self._runtime_root) if store is None else store
        )
        self._provider = (
            PrivateMasterProvider(
                selected_route=selected_route,
                askpass=askpass,
                clock=clock,
                uid=self._uid,
                paths_factory=self._paths_template,
            )
            if provider is None
            else provider
        )
        self._validator = self._validate_files if validator is None else validator
        self._witnesser = self._capture_witnesses if witnesser is None else witnesser
        self._runtime_cleanup = self._cleanup_runtime if cleanup is None else cleanup

    @property
    def cache_key(self) -> str:
        """Return the non-secret immutable route key used for this runtime record."""
        return self._key

    def connect(
        self, *, lifetime_seconds: int = DEFAULT_CONNECTION_LIFETIME_SECONDS
    ) -> ConnectionStatus:
        _validate_connection_lifetime(lifetime_seconds)
        with self._store.locked(self._key):
            record = self._load_record()
            if record is not None:
                status = self._status_for_record(record)
                if status.state == "connected":
                    return status
                if self._transport == "borrowed":
                    if status.state not in {"expired", "disconnected"}:
                        return status
                    self._retire(record, status)
                    self._store.remove(self._key)
                    if status.state == "expired":
                        # The master may still serve the session that recorded it: never
                        # move that session's root approval to another master silently.
                        return ConnectionStatus("disconnected", 0, None)
                    # Its master process is gone, so the session that recorded it has
                    # ended (the session's own ssh is that master). A failed session can
                    # leave its record behind; it must not block later sessions.
                else:
                    if (
                        status.state == "unavailable"
                        and status.reason != "retained SSH master stopped"
                    ):
                        return status
                    self._retire(record, status)
                    self._store.remove(self._key)
            lease = self._open(lifetime_seconds)
            record: _StoredConnection | None = None
            try:
                record = self._record_from_lease(lease)
                self._store.save(self._key, record)
            except ConnectionError:
                try:
                    self._provider.close_connection(plan=self._plan, lease=lease)
                    if record is not None:
                        self._runtime_cleanup(
                            lease,
                            record,
                            self._confirm_stopped(lease),
                        )
                except ConnectionError as rollback_error:
                    raise ConnectionError(
                        "opened SSH connection could not be recorded or safely rolled back"
                    ) from rollback_error
                raise
            return self._connected_status(lease)

    def status(self) -> ConnectionStatus:
        try:
            record = self._load_record()
            if record is None:
                return ConnectionStatus("disconnected", 0, None)
            return self._status_for_record(record)
        except _DeadConnection:
            return ConnectionStatus("disconnected", 0, None)
        except ConnectionError as error:
            return ConnectionStatus("unavailable", 0, None, str(error))

    def disconnect(self) -> ConnectionStatus:
        with self._store.locked(self._key):
            record = self._load_record()
            if record is None:
                return ConnectionStatus("disconnected", 0, None)
            status = self._status_for_record(record)
            if status.state == "expired":
                try:
                    self._retire(record, status)
                except ConnectionError as error:
                    return ConnectionStatus("unavailable", 0, None, str(error))
                self._store.remove(self._key)
                return ConnectionStatus("disconnected", 0, None)
            if status.state == "disconnected":
                try:
                    self._retire(record, status)
                except ConnectionError as error:
                    return ConnectionStatus("unavailable", 0, None, str(error))
                self._store.remove(self._key)
                return status
            if status.state != "connected" or status.lease is None:
                return status
            if record.transport == "private":
                try:
                    self._provider.close_connection(plan=self._plan, lease=status.lease)
                except (PrivateMasterProviderError, ValueError) as error:
                    return ConnectionStatus("unavailable", 0, None, str(error))
            try:
                self._runtime_cleanup(
                    status.lease,
                    record,
                    self._confirm_stopped(status.lease)
                    if record.transport == "private"
                    else False,
                )
            except ConnectionError as error:
                return ConnectionStatus("unavailable", 0, None, str(error))
            self._store.remove(self._key)
            return ConnectionStatus("disconnected", 0, None)

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        self._require_plan(plan)
        if not 0 < lifetime_seconds <= _COMMAND_LIFETIME_LIMIT_SECONDS:
            raise ConnectionError(
                "per-command SSH lifetime must be at most 600 seconds"
            )
        status = self.status()
        if status.state == "connected" and status.lease is not None:
            self.verify(
                plan=plan,
                lease=status.lease,
                minimum_lifetime_seconds=lifetime_seconds,
            )
            return status.lease
        if status.state == "unavailable":
            raise ConnectionError(
                status.reason or "retained SSH connection is unavailable"
            )
        connected = self.connect(
            lifetime_seconds=(
                _COMMAND_LIFETIME_LIMIT_SECONDS
                if self._transport == "borrowed"
                else DEFAULT_CONNECTION_LIFETIME_SECONDS
            )
        )
        if connected.lease is None:
            raise ConnectionError(
                connected.reason or "retained SSH connection did not open"
            )
        self.verify(
            plan=plan,
            lease=connected.lease,
            minimum_lifetime_seconds=lifetime_seconds,
        )
        return connected.lease

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        self._require_plan(plan)
        if not 0 < minimum_lifetime_seconds <= _COMMAND_LIFETIME_LIMIT_SECONDS:
            raise ConnectionError(
                "per-command SSH lifetime must be at most 600 seconds"
            )
        record = self._load_record()
        if record is None:
            raise ConnectionError("no retained SSH connection is recorded")
        recorded_lease = self._lease_from_record(record)
        if lease != recorded_lease:
            raise ConnectionError("SSH lease differs from retained connection record")
        self._validate_lease(recorded_lease, minimum_lifetime_seconds)

    def _open(self, lifetime_seconds: int) -> PrivilegeSshLease:
        try:
            lease = self._provider.open_connection(
                plan=self._plan, lifetime_seconds=lifetime_seconds
            )
        except ColdPrivilegeConnection as error:
            raise ConnectionError(f"could not open checked SSH connection: {error}") from error
        except ValueError as error:
            raise ConnectionError("could not open checked SSH connection") from error
        if lease.host != self._plan.host:
            raise ConnectionError(
                "opened SSH connection differs from selected enrollment"
            )
        return lease

    def _status_for_record(self, record: _StoredConnection) -> ConnectionStatus:
        try:
            lease = self._lease_from_record(record)
            now = self._finite_now()
            if now >= lease.deadline_monotonic:
                return ConnectionStatus("expired", 0, lease)
            self._validate_lease(lease, 1)
        except _DeadConnection:
            return ConnectionStatus("disconnected", 0, None)
        except ConnectionError as error:
            return ConnectionStatus("unavailable", 0, None, str(error))
        return self._connected_status(lease)

    def _connected_status(self, lease: PrivilegeSshLease) -> ConnectionStatus:
        remaining = max(0, math.ceil(lease.deadline_monotonic - self._finite_now()))
        return ConnectionStatus("connected", remaining, lease)

    def _validate_lease(
        self, lease: PrivilegeSshLease, minimum_lifetime_seconds: int
    ) -> None:
        now = self._finite_now()
        if lease.deadline_monotonic - now < minimum_lifetime_seconds:
            raise ConnectionError(
                "retained SSH connection has insufficient remaining lifetime"
            )
        if self._transport == "borrowed":
            # A borrowed master is the recording session's own ssh. When it is gone that
            # session has ended, so its record is retired even if it no longer validates.
            self._require_live_owner(lease)
        self._validator(self._plan, lease)
        if lease.owner is None:
            raise _DeadConnection("retained SSH master stopped")
        try:
            self._require_live_owner(lease)
        except LookupError as error:
            raise ConnectionError(
                "retained SSH master process is unavailable"
            ) from error
        try:
            control = self._inspector.inspect(lease.paths.control)
        except LookupError as error:
            self._require_live_owner(lease)
            raise ConnectionError(
                "retained SSH control socket is unavailable"
            ) from error
        if (
            lease.control_device is None
            or lease.control_inode is None
            or control.device != lease.control_device
            or control.inode != lease.control_inode
        ):
            raise ConnectionError("retained SSH control socket identity changed")
        try:
            self._provider.verify(
                plan=self._plan,
                lease=lease,
                minimum_lifetime_seconds=minimum_lifetime_seconds,
            )
        except (PrivateMasterProviderError, ValueError) as error:
            if "not live" in str(error):
                self._require_live_owner(lease)
            raise ConnectionError("retained SSH connection is not usable") from error

    def _require_live_owner(self, lease: PrivilegeSshLease) -> None:
        if lease.owner is None:
            raise _DeadConnection("retained SSH master stopped")
        try:
            owner = self._inspector.inspect_process(lease.owner.pid)
        except LookupError as error:
            raise ConnectionError(
                "retained SSH master process is unavailable"
            ) from error
        if owner is None:
            raise _DeadConnection("retained SSH master stopped")
        if owner != lease.owner:
            raise ConnectionError("retained SSH master process identity changed")

    def _record_from_lease(self, lease: PrivilegeSshLease) -> _StoredConnection:
        if (
            lease.owner is None
            or lease.control_device is None
            or lease.control_inode is None
            or not math.isfinite(lease.deadline_monotonic)
        ):
            raise ConnectionError(
                "opened SSH connection lacks a verified master identity"
            )
        try:
            relative = lease.paths.root.relative_to(self._runtime_root)
        except ValueError as error:
            raise ConnectionError(
                "opened SSH runtime escapes its managed directory"
            ) from error
        if not relative.parts or any(
            part in {"", ".", ".."} for part in relative.parts
        ):
            raise ConnectionError("opened SSH runtime path is unsafe")
        if self._transport == "borrowed" and lease.paths.control != self._borrowed_control:
            raise ConnectionError("borrowed SSH control path changed before recording")
        return _StoredConnection(
            transport=self._transport,
            plan_digest=self._key,
            boot_id=self._boot_identity(),
            root_relative=str(relative),
            deadline_monotonic=lease.deadline_monotonic,
            owner=lease.owner,
            control_device=lease.control_device,
            control_inode=lease.control_inode,
            witnesses=self._witnesser(lease),
            borrowed_control=(
                str(self._borrowed_control) if self._transport == "borrowed" else None
            ),
        )

    def _lease_from_record(self, record: _StoredConnection) -> PrivilegeSshLease:
        if record.plan_digest != self._key:
            raise ConnectionError("retained SSH connection enrollment changed")
        if record.transport != self._transport:
            raise ConnectionError("retained SSH connection transport differs")
        if record.boot_id != self._boot_identity():
            raise ConnectionError("retained SSH connection belongs to another boot")
        relative = Path(record.root_relative)
        if (
            relative.is_absolute()
            or not relative.parts
            or any(part in {"", ".", ".."} for part in relative.parts)
        ):
            raise ConnectionError("retained SSH connection path is unsafe")
        root = self._runtime_root / relative
        control = (
            root / "control"
            if record.transport == "private"
            else Path(record.borrowed_control or "")
        )
        paths = PrivilegeSshPaths(
            root=root,
            config=root / "config",
            known_hosts=root / "known_hosts",
            identity=root / "identity",
            control=control,
        )
        return PrivilegeSshLease(
            paths=paths,
            host=self._plan.host,
            deadline_monotonic=record.deadline_monotonic,
            owner=record.owner,
            control_device=record.control_device,
            control_inode=record.control_inode,
        )

    def _load_record(self) -> _StoredConnection | None:
        return self._store.load(self._key)

    def _require_plan(self, plan: PrivateRoutePlan) -> None:
        if plan != self._plan:
            raise ConnectionError("private SSH plan differs from selected enrollment")

    def _finite_now(self) -> float:
        now = self._clock()
        if not math.isfinite(now):
            raise ConnectionError("retained SSH connection clock is unavailable")
        return now

    def _boot_identity(self) -> str:
        value = self._boot_id()
        if not value or len(value) > 128 or "\0" in value:
            raise ConnectionError("retained SSH connection boot identity is invalid")
        return value

    def _paths_template(self) -> PrivilegeSshPaths:
        self._store.prepare()
        parent = self._runtime_root / "m" / self._key[:12]
        _private_directory(parent)
        return PrivilegeSshPaths.for_runtime(parent / "template")

    def _validate_files(self, plan: PrivateRoutePlan, lease: PrivilegeSshLease) -> None:
        if lease.host != plan.host:
            raise ConnectionError("retained SSH host differs from selected enrollment")
        expected = (
            (lease.paths.config, render_config(lease).encode("utf-8")),
            (lease.paths.known_hosts, render_known_hosts(plan.host).encode("utf-8")),
            (lease.paths.identity, selected_identity_snapshot(plan.host)),
        )
        for path, contents in expected:
            if _read_private_file(path) != contents:
                raise ConnectionError("retained SSH private file content changed")

    def _capture_witnesses(self, lease: PrivilegeSshLease) -> tuple[RuntimeEntry, ...]:
        marker = lease.paths.root / ".nobackup"
        try:
            marker.touch(exist_ok=True)
            marker.chmod(0o600)
            entries = tuple(
                self._inspector.inspect(path)
                for path in (
                    lease.paths.root,
                    lease.paths.config,
                    lease.paths.known_hosts,
                    lease.paths.identity,
                    lease.paths.control,
                    marker,
                )
            )
        except (LookupError, OSError) as error:
            raise ConnectionError(
                "opened SSH runtime cannot be captured safely"
            ) from error
        expected_kinds = (
            "directory",
            "regular",
            "regular",
            "regular",
            "socket",
            "regular",
        )
        expected_modes = (0o700, 0o600, 0o600, 0o600, 0o600, 0o600)
        if any(
            entry.uid != self._uid or entry.kind != kind or entry.mode != mode
            for entry, kind, mode in zip(
                entries, expected_kinds, expected_modes, strict=True
            )
        ):
            raise ConnectionError("opened SSH runtime is not private")
        return entries

    def _retire(self, record: _StoredConnection, status: ConnectionStatus) -> None:
        lease = self._lease_from_record(record)
        if record.transport == "borrowed":
            self._runtime_cleanup(lease, record, False)
            return
        if status.state == "expired":
            try:
                owner = self._inspector.inspect_process(record.owner.pid)
            except LookupError as error:
                raise ConnectionError(
                    "retained SSH master process is unavailable"
                ) from error
            if owner == record.owner:
                try:
                    self._provider.close_connection(plan=self._plan, lease=lease)
                except PrivateMasterProviderError as error:
                    raise ConnectionError(
                        "retained SSH master could not be retired safely"
                    ) from error
            elif owner is not None:
                raise ConnectionError("retained SSH master process identity changed")
        self._runtime_cleanup(lease, record, self._confirm_stopped(lease))

    def _confirm_stopped(self, lease: PrivilegeSshLease) -> bool:
        if lease.owner is None:
            raise ConnectionError("retained SSH master lacks an owner identity")
        try:
            owner = self._inspector.inspect_process(lease.owner.pid)
        except LookupError as error:
            raise ConnectionError(
                "retained SSH master process is unavailable"
            ) from error
        if owner is None:
            return True
        if owner != lease.owner:
            raise ConnectionError("retained SSH master process identity changed")
        raise ConnectionError("retained SSH master did not stop")

    def _cleanup_runtime(
        self, lease: PrivilegeSshLease, record: _StoredConnection, stopped: bool
    ) -> None:
        if len(record.witnesses) != 6:
            raise ConnectionError("retained SSH runtime cleanup record is unsafe")
        if lease.paths.root.parent != self._runtime_root / "m" / self._key[:12]:
            raise ConnectionError("retained SSH runtime cleanup path is unsafe")
        paths = (
            lease.paths.root,
            lease.paths.config,
            lease.paths.known_hosts,
            lease.paths.identity,
            lease.paths.control,
            lease.paths.root / ".nobackup",
        )
        observed: list[RuntimeEntry | None] = []
        for path in paths:
            if path == lease.paths.control and record.transport == "borrowed":
                # The borrowed socket belongs to the user's ordinary SSH master, not to
                # this record: it may have exited or been replaced by a later login. Only
                # the files this record created are verified and removed.
                observed.append(None)
                continue
            try:
                observed.append(self._inspector.inspect(path))
            except LookupError as error:
                if path == lease.paths.control and stopped:
                    observed.append(None)
                    continue
                raise ConnectionError(
                    "retained SSH runtime cleanup cannot verify files"
                ) from error
        if any(
            entry != witness
            for entry, witness in zip(observed, record.witnesses, strict=True)
            if entry is not None
        ):
            raise ConnectionError("retained SSH runtime cleanup identity changed")
        if record.transport == "borrowed":
            try:
                children = {entry.name for entry in os.scandir(lease.paths.root)}
            except OSError as error:
                raise ConnectionError(
                    "retained SSH runtime cleanup cannot inspect files"
                ) from error
            if children != {"config", "known_hosts", "identity", ".nobackup"}:
                raise ConnectionError("retained SSH runtime cleanup found unknown files")
            try:
                for path in (
                    lease.paths.config,
                    lease.paths.known_hosts,
                    lease.paths.identity,
                    lease.paths.root / ".nobackup",
                ):
                    path.unlink()
                lease.paths.root.rmdir()
            except OSError as error:
                raise ConnectionError(
                    "retained SSH runtime cleanup could not remove verified files"
                ) from error
            return
        try:
            children = {entry.name for entry in os.scandir(lease.paths.root)}
        except OSError as error:
            raise ConnectionError(
                "retained SSH runtime cleanup cannot inspect files"
            ) from error
        expected_names = {"config", "known_hosts", "identity", "control", ".nobackup"}
        if observed[4] is None:
            expected_names.remove("control")
        if children != expected_names:
            raise ConnectionError("retained SSH runtime cleanup found unknown files")
        try:
            for path, entry in zip(paths[1:], observed[1:], strict=True):
                if entry is not None:
                    path.unlink()
            lease.paths.root.rmdir()
        except OSError as error:
            raise ConnectionError(
                "retained SSH runtime cleanup could not remove verified files"
            ) from error


def _validate_connection_lifetime(lifetime_seconds: int) -> None:
    if not 0 < lifetime_seconds <= MAX_CONNECTION_LIFETIME_SECONDS:
        raise ConnectionError(
            "SSH connection lifetime must be between 1 and 86400 seconds"
        )


def _private_directory(path: Path) -> None:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata = path.stat(follow_symlinks=False)
    except OSError as error:
        raise ConnectionError(
            "retained SSH runtime directory is unavailable"
        ) from error
    if not path.is_dir() or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ConnectionError("retained SSH runtime directory is not private")
    marker = path / ".nobackup"
    try:
        marker.touch(exist_ok=True)
        marker.chmod(0o600)
    except OSError as error:
        raise ConnectionError(
            "retained SSH runtime directory cannot be marked"
        ) from error


def _private_existing_directory(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    except OSError as error:
        raise ConnectionError(
            "retained SSH runtime directory is unavailable"
        ) from error
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise ConnectionError("retained SSH runtime directory is not private")
    return True


def _write_all(descriptor: int, payload: bytes) -> None:
    position = 0
    while position < len(payload):
        written = os.write(descriptor, payload[position:])
        if written <= 0:
            raise OSError("short retained-connection record write")
        position += written


def _encode_record(record: _StoredConnection) -> bytes:
    value = {
        "version": (
            _PRIVATE_RECORD_VERSION
            if record.transport == "private"
            else _BORROWED_RECORD_VERSION
        ),
        "plan": record.plan_digest,
        "boot": record.boot_id,
        "root": record.root_relative,
        "deadline": record.deadline_monotonic,
        "pid": record.owner.pid,
        "start": record.owner.start_time,
        "uid": record.owner.uid,
        "control_device": record.control_device,
        "control_inode": record.control_inode,
        "witnesses": ";".join(
            f"{entry.kind},{entry.uid},{entry.mode},{entry.device},{entry.inode}"
            for entry in record.witnesses
        ),
    }
    if record.transport == "borrowed":
        if record.borrowed_control is None:
            raise ConnectionError("borrowed SSH connection lacks its control path")
        value["transport"] = "borrowed"
        value["borrowed_control"] = record.borrowed_control
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > _MAX_RECORD_BYTES:
        raise ConnectionError("retained SSH connection record is too large")
    return payload


def _decode_record(value: object) -> _StoredConnection:
    if not isinstance(value, _JsonObject):
        raise ConnectionError("retained SSH connection record is malformed")
    private_fields = {
        "version",
        "plan",
        "boot",
        "root",
        "deadline",
        "pid",
        "start",
        "uid",
        "control_device",
        "control_inode",
        "witnesses",
    }
    borrowed_fields = private_fields | {"transport", "borrowed_control"}
    fields = set(value.values)
    if fields != private_fields and fields != borrowed_fields:
        raise ConnectionError("retained SSH connection record is malformed")
    version = value.values["version"]
    plan = value.values["plan"]
    boot = value.values["boot"]
    root = value.values["root"]
    deadline = value.values["deadline"]
    pid = _positive_integer(value.values["pid"])
    start = _positive_integer(value.values["start"])
    uid = _positive_integer(value.values["uid"])
    device = _positive_integer(value.values["control_device"])
    inode = _positive_integer(value.values["control_inode"])
    witnesses = _decode_witnesses(value.values["witnesses"])
    transport: Literal["private", "borrowed"] = "private"
    borrowed_control: str | None = None
    if fields == borrowed_fields:
        transport_value = value.values["transport"]
        control_value = value.values["borrowed_control"]
        if (
            version != _BORROWED_RECORD_VERSION
            or transport_value != "borrowed"
            or not isinstance(control_value, str)
            or not control_value
            or "\0" in control_value
        ):
            raise ConnectionError("retained SSH connection record is malformed")
        control_path = Path(control_value)
        if not control_path.is_absolute() or ".." in control_path.parts:
            raise ConnectionError("retained SSH connection record is malformed")
        transport = "borrowed"
        borrowed_control = control_value
    if (
        (transport == "private" and version != _PRIVATE_RECORD_VERSION)
        or not isinstance(plan, str)
        or len(plan) != 64
        or not isinstance(boot, str)
        or not isinstance(root, str)
        or isinstance(deadline, bool)
        or not isinstance(deadline, (int, float))
        or not math.isfinite(float(deadline))
        or any(item is None for item in (pid, start, uid, device, inode))
    ):
        raise ConnectionError("retained SSH connection record is malformed")
    if pid is None or start is None or uid is None or device is None or inode is None:
        raise ConnectionError("retained SSH connection record is malformed")
    if witnesses is None:
        raise ConnectionError("retained SSH connection record is malformed")
    return _StoredConnection(
        transport=transport,
        plan_digest=plan,
        boot_id=boot,
        root_relative=root,
        deadline_monotonic=float(deadline),
        owner=ProcessEntry(pid, start, uid),
        control_device=device,
        control_inode=inode,
        witnesses=witnesses,
        borrowed_control=borrowed_control,
    )


def _read_private_file(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise ConnectionError("retained SSH private file is unavailable") from error
    try:
        contents = os.read(descriptor, _MAX_RECORD_BYTES + 1)
    except OSError as error:
        raise ConnectionError("retained SSH private file cannot be read") from error
    finally:
        os.close(descriptor)
    if len(contents) > _MAX_RECORD_BYTES:
        raise ConnectionError("retained SSH private file is too large")
    return contents


def _json_object(values: dict[str, object]) -> _JsonObject:
    return _JsonObject(values)


def _positive_integer(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _decode_witnesses(value: object) -> tuple[RuntimeEntry, ...] | None:
    if not isinstance(value, str):
        return None
    entries: list[RuntimeEntry] = []
    kinds = ("directory", "regular", "regular", "regular", "socket", "regular")
    modes = (0o700, 0o600, 0o600, 0o600, 0o600, 0o600)
    values = value.split(";")
    if len(values) != 6:
        return None
    for value_entry, kind, mode in zip(values, kinds, modes, strict=True):
        fields = value_entry.split(",")
        if len(fields) != 5:
            return None
        item_kind, uid_text, mode_text, device_text, inode_text = fields
        if not all(item.isascii() and item.isdecimal() for item in fields[1:]):
            return None
        checked_uid = int(uid_text)
        checked_mode = int(mode_text)
        checked_device = int(device_text)
        checked_inode = int(inode_text)
        if (
            item_kind != kind
            or checked_mode != mode
            or checked_uid <= 0
            or checked_device <= 0
            or checked_inode <= 0
        ):
            return None
        entries.append(
            RuntimeEntry(kind, checked_uid, checked_mode, checked_device, checked_inode)
        )
    return tuple(entries)


def _local_boot_id() -> str:
    try:
        value = (
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )
    except OSError as error:
        raise ConnectionError(
            "retained SSH connection boot identity is unavailable"
        ) from error
    return value

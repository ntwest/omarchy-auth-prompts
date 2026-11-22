#!/usr/bin/python3 -I
"""Fixed, root-only activation and maintenance for remote privilege approval."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, Protocol, TypeIs

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


_MAX_DOCUMENT_BYTES: Final = 1_000_000
_MAX_EVIDENCE_BYTES: Final = 4_096
_MAX_U64: Final = (1 << 64) - 1
_HEX: Final = frozenset("0123456789abcdef")
_BROKER_UNIT: Final = "omarchy-privilege-broker.service"
_SEAT_UNIT: Final = "omarchy-privilege-seat.service"
_BOOT_GUARD_UNIT: Final = "omarchy-privilege-boot-disable.service"
_POLICY_PREPARER: Final = "/usr/libexec/omarchy-privilege/policy-image-preparer"
_POLICY_TRANSITION: Final = "/usr/lib/omarchy-privilege/policy-transition"
_BROKER_CONTROL: Final = "/usr/libexec/omarchy-privilege/broker-control.py"
_SETTLER: Final = "/usr/libexec/omarchy-privilege/privilege-maintenance-settle"
_QUIESCER: Final = "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce"
_ACTIVATION_BEGIN: Final = (
    "/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin"
)
_ADMISSION_HANDOFF: Final = "/usr/libexec/omarchy-privilege/privilege-admission-handoff"
_SYSTEMCTL: Final = "/usr/bin/systemctl"
_STARTUP_READY_TIMEOUT: Final = 10.0
_STARTUP_READY_POLL_INTERVAL: Final = 0.1
_STARTUP_READY_STATUS_TIMEOUT: Final = 1.0
_CURRENT_POLICY_WITNESS: Final = Path(
    "/run/omarchy-privilege-broker/current-policy-witness-v1"
)
_ACTIVATION_TRANSACTION: Final = Path(
    "/var/lib/omarchy-privilege/activation-transaction-v1"
)
_ROOT_POLICY: Final = Path("/etc/omarchy-privilege/root-policy-v1.json")
_PUBLIC_ENROLLMENT: Final = Path("/etc/omarchy-privilege/public-enrollment-v2.json")
_POLICY_CHECKER: Final = "/usr/libexec/omarchy-privilege/privilege-policy-check"
_POLICY_CHECKER_OUTPUT: Final = b"policy=verified\n"
_REBIND_BACKUP_ROOT: Final = Path("/var/lib/omarchy-privilege-staging")
_RUNTIME_MASK_ROOTS: Final = (
    Path("/run/omarchy-privilege"),
    Path("/run/omarchy-privilege/runtime-masks"),
)
_AUTHENTICATION_LOCK: Final = Path("/run/omarchy-privilege/authentication.lock")
_INTERRUPTED_AUTHENTICATION_RECOVERY: Final = Path(
    "/var/lib/omarchy-privilege/interrupted-authentication-recovery-v1"
)
# /run is empty after a boot. Create these before every capture so the measured tree matches
# the directories polkit reads in place. The reviewed snapshot records them and is not mounted
# over them.
_RUNTIME_POLKIT_TARGETS: Final = (
    Path("/run/polkit-1"),
    Path("/run/polkit-1/actions"),
    Path("/run/polkit-1/rules.d"),
)
# Written only when the boot guard closes an enabled install at boot; the refresh socket may
# reactivate maintenance only while this names the current boot.
_BOOT_GUARD_MARKER: Final = Path("/run/omarchy-privilege/boot-guard-maintenance")
# Persists across reboots for as long as nothing but the boot guard has written the mode, so a
# second reboot before any refresh still counts as the boot guard's close.
_CLOSED_BY_BOOT_GUARD: Final = Path("/var/lib/omarchy-privilege/closed-by-boot-guard")
_AUTHORITY_INSTANCE: Final = Path("/run/omarchy-privilege/authority-instance-v1")
_WITNESS_FIELDS: Final = (
    "profile_id",
    "profile_epoch",
    "active_instance_generation",
    "root_policy_generation",
    "boot_sha256",
    "root_policy_sha256",
    "public_enrollment_sha256",
    "authority_instance_sha256",
)
_TRANSACTION_FIELDS: Final = ("version", "state", *_WITNESS_FIELDS)
_AUTHORITY_INSTANCE_FIELDS: Final = (
    "version",
    "profile",
    "pid",
    "start",
    "mount_namespace",
    "bus_owner",
    "snapshot_sha256",
    "snapshot_verity_sha256",
    "snapshot_device",
    "snapshot_inode",
    "polkit_package",
    "authority_executable",
    "snapshot_image",
    "boot_sha256",
    "generation",
)


class LifecycleError(ValueError):
    """The lifecycle cannot make the requested safety-preserving transition."""


@dataclass(frozen=True, slots=True)
class Paths:
    """Production paths; alternate paths are available only through the Python API."""

    etc: Path = Path("/etc/omarchy-privilege")
    state: Path = Path("/var/lib/omarchy-privilege")
    policy: Path = Path("/var/lib/omarchy-privilege/policy")
    runtime: Path = Path("/run/omarchy-privilege-broker")
    cgroup: Path = Path("/sys/fs/cgroup/omarchy-privilege")
    preparer: Path = Path(_POLICY_PREPARER)
    broker_control: Path = Path(_BROKER_CONTROL)
    broker: Path = Path("/usr/libexec/omarchy-privilege/privilege-broker")
    seat: Path = Path("/usr/libexec/omarchy-privilege/privilege-seat-popup-service")
    broker_unit: Path = Path("/usr/lib/systemd/system/omarchy-privilege-broker.service")
    seat_unit: Path = Path("/usr/lib/systemd/system/omarchy-privilege-seat.service")
    boot_guard_unit: Path = Path(
        "/usr/lib/systemd/system/omarchy-privilege-boot-disable.service"
    )

    @property
    def installed(self) -> Path:
        return self.etc / "installed"

    @property
    def mode(self) -> Path:
        return self.state / "mode"

    @property
    def epoch(self) -> Path:
        return self.state / "profile-epoch"

    @property
    def root_policy(self) -> Path:
        return self.etc / "root-policy-v1.json"

    @property
    def public(self) -> Path:
        return self.etc / "public-enrollment-v2.json"

    @property
    def image(self) -> Path:
        return self.policy / "profile.squashfs"

    @property
    def enrollment(self) -> Path:
        return self.policy / "policy.enrollment"

    @property
    def review(self) -> Path:
        return self.policy / "policy.review"

    @property
    def manifest(self) -> Path:
        return self.policy / "profile-manifest.json"

    @property
    def seat_inbox(self) -> Path:
        return self.etc / "seat-inbox-v1.json"

    @property
    def broker_socket(self) -> Path:
        return self.runtime / "broker.sock"

    @property
    def seat_runtime(self) -> Path:
        return Path("/run/omarchy-privilege-seat")

    @property
    def seat_admission_socket(self) -> Path:
        return self.seat_runtime / "admission.sock"

    @property
    def seat_signing_socket(self) -> Path:
        return self.seat_runtime / "signing.sock"

    @property
    def seat_context_socket(self) -> Path:
        return self.seat_runtime / "verifier-context.sock"


@dataclass(frozen=True, slots=True)
class BrokerStatus:
    """The exact PMNT acknowledgement returned by the root broker peer."""

    admission_closed: bool
    scopes_closed: bool
    active_committed_jobs: int


@dataclass(frozen=True, slots=True)
class BrokerSettlement:
    """Terminal evidence from the broker or its fixed broker-independent settler."""

    admission_closed: bool
    scopes_closed: bool
    authentication_settled: bool
    outcomes_settled: bool
    active_committed_jobs: int
    native_maintenance_complete: bool = False


@dataclass(frozen=True, slots=True)
class ReactivationQuiescence:
    """Replacement evidence that never implies a committed root job was stopped."""

    replacement_ready: bool
    active_committed_jobs: int


@dataclass(frozen=True, slots=True)
class CurrentPolicyWitness:
    """The current root-owned policy and prepared-authority evidence."""

    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str


@dataclass(frozen=True, slots=True)
class ActivationTransaction:
    """The durable pending or acknowledged admission transaction."""

    state: Literal["pending", "acknowledged"]
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str


@dataclass(frozen=True, slots=True)
class PreparedActivation:
    """The fixed native receipt for a maintenance-only authority preparation."""

    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    authority_instance_sha256: str


@dataclass(frozen=True, slots=True)
class RebindDocument:
    """One root-owned enrollment file and its generation- and boot-only replacement."""

    path: Path
    original: bytes
    proposed: bytes


class Backend(Protocol):
    """Narrow system boundary; alternative implementations are test-only Python API inputs."""

    def require_execution_context(self) -> None: ...

    def secure_regular(self, path: Path) -> None: ...

    def read(self, path: Path) -> bytes: ...

    def boot_sha256(self) -> str: ...

    def fresh_runtime_absent(self, paths: Paths) -> bool: ...

    def prepare_scope_runtime(self, path: Path) -> None: ...

    def write_maintenance(self, path: Path) -> None: ...

    def write_disabled(self, path: Path) -> None: ...

    def write_enabled(self, path: Path) -> None: ...

    def remove_installed(self, path: Path) -> None: ...

    def run(self, argv: Sequence[str]) -> str: ...

    def daemon_reload(self) -> None: ...

    def start(self, unit: str) -> None: ...

    def stop(self, unit: str) -> None: ...

    def active(self, unit: str) -> bool: ...

    def enable_boot_guard(self) -> None: ...

    def broker_status(self) -> BrokerStatus | None: ...

    def settle_broker(self) -> BrokerSettlement: ...

    def prepare_restart(self) -> ReactivationQuiescence: ...

    def quiesce_for_reactivation(self) -> ReactivationQuiescence: ...

    def current_policy_witness(self) -> CurrentPolicyWitness: ...

    def begin_activation_transaction(self) -> ActivationTransaction: ...

    def activation_transaction(self) -> ActivationTransaction: ...

    def admission_handoff(self) -> None: ...

    def check_root_policy(self, contents: bytes) -> None: ...

    def publish_rebound(self, documents: Sequence[RebindDocument]) -> Path: ...

    def ensure_runtime_mask_root(self) -> None: ...

    def write_boot_guard_marker(self, boot: str) -> None: ...

    def closed_by_boot_guard(self) -> bool: ...

    def write_closed_by_boot_guard(self) -> None: ...


def secure_ancestors(path: Path) -> bool:
    current = path.parent
    while True:
        try:
            details = os.lstat(current)
        except OSError:
            return False
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_uid != 0
            or details.st_mode & 0o022
        ):
            return False
        if current == current.parent:
            return True
        current = current.parent


def _canonical_fields(
    contents: bytes,
    *,
    fields: tuple[str, ...],
    label: str,
    maximum: int | None = None,
) -> tuple[str, ...]:
    if maximum is not None and len(contents) > maximum:
        raise LifecycleError(f"{label} is too large")
    try:
        text = contents.decode("ascii")
    except UnicodeDecodeError as error:
        raise LifecycleError(f"{label} is invalid") from error
    if any(
        character != "\n" and not (0x20 <= ord(character) <= 0x7E) for character in text
    ):
        raise LifecycleError(f"{label} is invalid")
    lines = text.split("\n")
    if not text.endswith("\n") or lines[-1] or len(lines) != len(fields) + 1:
        raise LifecycleError(f"{label} is invalid")
    values: list[str] = []
    for line, field in zip(lines[:-1], fields, strict=True):
        prefix = f"{field}="
        if not line.startswith(prefix):
            raise LifecycleError(f"{label} is invalid")
        values.append(line.removeprefix(prefix))
    return tuple(values)


def _positive_u64(value: str, *, label: str) -> int:
    if (
        not value.isascii()
        or not value.isdecimal()
        or value.startswith("0")
        or len(value) > len(str(_MAX_U64))
        or (len(value) == len(str(_MAX_U64)) and value > str(_MAX_U64))
    ):
        raise LifecycleError(f"{label} is invalid")
    return int(value)


def parse_current_policy_witness(contents: bytes) -> CurrentPolicyWitness:
    """Parse the broker's canonical, root-owned current-policy witness."""
    values = _canonical_fields(
        contents,
        fields=_WITNESS_FIELDS,
        label="current policy witness",
        maximum=_MAX_EVIDENCE_BYTES,
    )
    (
        profile_id,
        profile_epoch,
        active_instance_generation,
        root_policy_generation,
        boot_sha256,
        root_policy_sha256,
        public_enrollment_sha256,
        authority_instance_sha256,
    ) = values
    parsed_profile_epoch = _positive_u64(profile_epoch, label="current policy witness")
    parsed_instance_generation = _positive_u64(
        active_instance_generation, label="current policy witness"
    )
    if parsed_profile_epoch != parsed_instance_generation:
        raise LifecycleError("current policy witness is invalid")
    return CurrentPolicyWitness(
        profile_id=_hex(profile_id, 128, label="current policy witness"),
        profile_epoch=parsed_profile_epoch,
        active_instance_generation=parsed_instance_generation,
        root_policy_generation=_positive_u64(
            root_policy_generation, label="current policy witness"
        ),
        boot_sha256=_hex(boot_sha256, 64, label="current policy witness"),
        root_policy_sha256=_hex(root_policy_sha256, 64, label="current policy witness"),
        public_enrollment_sha256=_hex(
            public_enrollment_sha256, 64, label="current policy witness"
        ),
        authority_instance_sha256=_hex(
            authority_instance_sha256, 64, label="current policy witness"
        ),
    )


def parse_activation_transaction(contents: bytes) -> ActivationTransaction:
    """Parse a canonical durable activation transaction without trusting its state."""
    values = _canonical_fields(
        contents,
        fields=_TRANSACTION_FIELDS,
        label="activation transaction",
        maximum=_MAX_EVIDENCE_BYTES,
    )
    version, state, *witness_values = values
    if version != "1":
        raise LifecycleError("activation transaction is invalid")
    witness = parse_current_policy_witness(
        "".join(
            f"{field}={value}\n"
            for field, value in zip(_WITNESS_FIELDS, witness_values, strict=True)
        ).encode("ascii")
    )
    if state == "pending":
        return _transaction_from_witness("pending", witness)
    if state == "acknowledged":
        return _transaction_from_witness("acknowledged", witness)
    raise LifecycleError("activation transaction is invalid")


def parse_prepared_activation(output: str) -> PreparedActivation:
    """Parse the exact native preparation receipt before any service starts."""
    if len(output) > _MAX_EVIDENCE_BYTES:
        raise LifecycleError("prepared activation is too large")
    fields = output.removesuffix("\n").split(" ")
    if not output.endswith("\n") or len(fields) != 5 or fields[0] != "prepared":
        raise LifecycleError("prepared activation is invalid")
    names = (
        "profile_id",
        "profile_epoch",
        "active_instance_generation",
        "authority_instance_sha256",
    )
    values: list[str] = []
    for field, name in zip(fields[1:], names, strict=True):
        prefix = f"{name}="
        if not field.startswith(prefix):
            raise LifecycleError("prepared activation is invalid")
        values.append(field.removeprefix(prefix))
    profile_id, profile_epoch, instance_generation, authority_sha = values
    parsed_epoch = _positive_u64(profile_epoch, label="prepared activation")
    parsed_generation = _positive_u64(instance_generation, label="prepared activation")
    if parsed_epoch != parsed_generation:
        raise LifecycleError("prepared activation is invalid")
    return PreparedActivation(
        profile_id=_hex(profile_id, 128, label="prepared activation"),
        profile_epoch=parsed_epoch,
        active_instance_generation=parsed_generation,
        authority_instance_sha256=_hex(authority_sha, 64, label="prepared activation"),
    )


def _parse_authority_instance(contents: bytes) -> tuple[str, int, str]:
    """Extract the lifecycle binding fields from the native authority record format."""
    values = _canonical_fields(
        contents,
        fields=_AUTHORITY_INSTANCE_FIELDS,
        label="authority instance",
    )
    if values[0] != "1":
        raise LifecycleError("authority instance is invalid")
    return (
        _hex(values[1], 128, label="authority instance"),
        _positive_u64(values[14], label="authority instance"),
        _hex(values[13], 64, label="authority instance"),
    )


def _same_file_metadata(first: os.stat_result, second: os.stat_result) -> bool:
    return (
        first.st_dev == second.st_dev
        and first.st_ino == second.st_ino
        and first.st_mode == second.st_mode
        and first.st_uid == second.st_uid
        and first.st_gid == second.st_gid
        and first.st_size == second.st_size
        and first.st_mtime_ns == second.st_mtime_ns
        and first.st_ctime_ns == second.st_ctime_ns
    )


def _transaction_from_witness(
    state: Literal["pending", "acknowledged"], witness: CurrentPolicyWitness
) -> ActivationTransaction:
    return ActivationTransaction(
        state=state,
        profile_id=witness.profile_id,
        profile_epoch=witness.profile_epoch,
        active_instance_generation=witness.active_instance_generation,
        root_policy_generation=witness.root_policy_generation,
        boot_sha256=witness.boot_sha256,
        root_policy_sha256=witness.root_policy_sha256,
        public_enrollment_sha256=witness.public_enrollment_sha256,
        authority_instance_sha256=witness.authority_instance_sha256,
    )


def _cgroup2_root_mount() -> bool:
    try:
        lines = Path("/proc/1/mountinfo").read_text(encoding="ascii").splitlines()
    except OSError as error:
        raise LifecycleError("cgroup mount information is unavailable") from error
    for line in lines:
        before, separator, after = line.partition(" - ")
        fields = before.split()
        filesystem = after.split()
        if (
            separator
            and len(fields) > 4
            and fields[4] == "/sys/fs/cgroup"
            and filesystem
            and filesystem[0] == "cgroup2"
        ):
            return True
    return False


@dataclass(slots=True)
class SystemBackend:
    """Production implementation with fixed commands and bounded broker-start readiness polling."""

    def require_execution_context(self) -> None:
        if os.getuid() != 0 or os.geteuid() != 0:
            raise LifecycleError("real and effective UID 0 are required")
        self._require_no_interrupted_authentication_recovery()
        for name in ("mnt", "cgroup"):
            try:
                current = (Path("/proc/self/ns") / name).stat().st_ino
                initial = (Path("/proc/1/ns") / name).stat().st_ino
            except OSError as error:
                raise LifecycleError("PID 1 namespaces are unavailable") from error
            if current != initial:
                raise LifecycleError(
                    "lifecycle must run in PID 1 mount and cgroup namespaces"
                )

    def _require_no_interrupted_authentication_recovery(self) -> None:
        """Refuse any pending journal entry without following or opening it."""
        try:
            _INTERRUPTED_AUTHENTICATION_RECOVERY.lstat()
        except FileNotFoundError:
            return
        except OSError as error:
            raise LifecycleError("offline recovery journal is unavailable") from error
        raise LifecycleError("offline authentication recovery is pending")

    def secure_regular(self, path: Path) -> None:
        try:
            details = os.lstat(path)
        except OSError as error:
            raise LifecycleError("root-owned runtime file is unavailable") from error
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != 0
            or details.st_mode & 0o022
            or not secure_ancestors(path)
        ):
            raise LifecycleError("root-owned runtime file is unsafe")

    def read(self, path: Path) -> bytes:
        self.secure_regular(path)
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as error:
            raise LifecycleError("root-owned lifecycle input is unavailable") from error
        try:
            opened = os.fstat(descriptor)
            expected = os.lstat(path)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_dev != expected.st_dev
                or opened.st_ino != expected.st_ino
                or opened.st_size > _MAX_DOCUMENT_BYTES
            ):
                raise LifecycleError("root-owned lifecycle input changed")
            contents = bytearray()
            while chunk := os.read(descriptor, 65_536):
                contents.extend(chunk)
                if len(contents) > _MAX_DOCUMENT_BYTES:
                    raise LifecycleError("root-owned lifecycle input is too large")
            return bytes(contents)
        except OSError as error:
            raise LifecycleError("root-owned lifecycle input is unreadable") from error
        finally:
            os.close(descriptor)

    def read_evidence_record(self, path: Path, *, require_state_parent: bool) -> bytes:
        if not secure_ancestors(path):
            raise LifecycleError("evidence record parent is unsafe")
        try:
            initial = os.lstat(path)
            parent = os.lstat(path.parent)
        except OSError as error:
            raise LifecycleError("evidence record is unavailable") from error
        if (
            not stat.S_ISREG(initial.st_mode)
            or initial.st_uid != 0
            or stat.S_IMODE(initial.st_mode) != 0o600
        ):
            raise LifecycleError("evidence record is unsafe")
        if require_state_parent and (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != 0
            or stat.S_IMODE(parent.st_mode) != 0o755
        ):
            raise LifecycleError("activation transaction parent is unsafe")
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as error:
            raise LifecycleError("evidence record is unavailable") from error
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != 0
                or stat.S_IMODE(opened.st_mode) != 0o600
                or not _same_file_metadata(initial, opened)
                or opened.st_size > _MAX_EVIDENCE_BYTES
            ):
                raise LifecycleError("evidence record changed")
            contents = bytearray()
            while chunk := os.read(descriptor, _MAX_EVIDENCE_BYTES + 1):
                contents.extend(chunk)
                if len(contents) > _MAX_EVIDENCE_BYTES:
                    raise LifecycleError("evidence record is too large")
            final = os.fstat(descriptor)
            current = os.lstat(path)
            if not _same_file_metadata(initial, final) or not _same_file_metadata(
                initial, current
            ):
                raise LifecycleError("evidence record changed")
            return bytes(contents)
        except OSError as error:
            raise LifecycleError("evidence record is unreadable") from error
        finally:
            os.close(descriptor)

    def boot_sha256(self) -> str:
        import hashlib

        try:
            contents = Path("/proc/sys/kernel/random/boot_id").read_bytes()
        except OSError as error:
            raise LifecycleError("boot identity is unavailable") from error
        if len(contents) != 37 or not contents.endswith(b"\n"):
            raise LifecycleError("boot identity is invalid")
        return hashlib.sha256(contents).hexdigest()

    def fresh_runtime_absent(self, paths: Paths) -> bool:
        for path in (
            paths.broker_socket,
            paths.seat_admission_socket,
            paths.seat_signing_socket,
            paths.seat_context_socket,
            paths.cgroup,
        ):
            try:
                os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise LifecycleError(
                    "privilege runtime state is unavailable"
                ) from error
            return False
        return True

    def prepare_scope_runtime(self, path: Path) -> None:
        if path != Path("/sys/fs/cgroup/omarchy-privilege"):
            raise LifecycleError("scope runtime path is not fixed")
        if not _cgroup2_root_mount():
            raise LifecycleError("scope runtime requires the cgroup2 root")
        if not secure_ancestors(path):
            raise LifecycleError("scope runtime parent is unsafe")
        try:
            parent = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
        except OSError as error:
            raise LifecycleError("scope runtime parent is unavailable") from error
        created = False
        try:
            parent_details = os.fstat(parent)
            if (
                not stat.S_ISDIR(parent_details.st_mode)
                or parent_details.st_uid != 0
                or parent_details.st_gid != 0
                or parent_details.st_mode & 0o022
            ):
                raise LifecycleError("scope runtime parent is unsafe")
            try:
                expected = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                try:
                    os.mkdir(path.name, 0o700, dir_fd=parent)
                except FileExistsError:
                    pass
                else:
                    created = True
                expected = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            descriptor = os.open(
                path.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=parent,
            )
            try:
                details = os.fstat(descriptor)
                if (
                    details.st_dev != expected.st_dev
                    or details.st_ino != expected.st_ino
                    or not stat.S_ISDIR(details.st_mode)
                    or details.st_uid != 0
                    or details.st_gid != 0
                ):
                    raise LifecycleError("scope runtime changed")
                if created:
                    os.fchmod(descriptor, 0o700)
                    details = os.fstat(descriptor)
                if stat.S_IMODE(details.st_mode) != 0o700:
                    raise LifecycleError("scope runtime is unsafe")
            finally:
                os.close(descriptor)
        except OSError as error:
            raise LifecycleError("scope runtime cannot be prepared") from error
        finally:
            os.close(parent)

    def _write_mode(self, path: Path, *, mode: bytes) -> None:
        if not secure_ancestors(path):
            raise LifecycleError("mode parent is unsafe")
        try:
            previous = os.lstat(path)
        except FileNotFoundError:
            previous = None
        except OSError as error:
            raise LifecycleError("mode file is unavailable") from error
        if previous is not None and (
            not stat.S_ISREG(previous.st_mode)
            or previous.st_uid != 0
            or previous.st_mode & 0o022
        ):
            raise LifecycleError("mode file is unsafe")
        try:
            parent = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
        except OSError as error:
            raise LifecycleError("mode parent is unavailable") from error
        if mode not in {b"maintenance\n", b"disabled\n", b"enabled\n"}:
            raise LifecycleError("lifecycle mode is invalid")
        if path == Paths().mode:
            self.remove_boot_guard_marker()
            self.remove_boot_guard_marker(_CLOSED_BY_BOOT_GUARD)
        contents = mode
        temporary = f".{path.name}.{os.getpid()}.{secrets.token_hex(16)}"
        created = False
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o644,
                dir_fd=parent,
            )
            created = True
            try:
                os.fchmod(descriptor, 0o644)
                offset = 0
                while offset < len(contents):
                    offset += os.write(descriptor, contents[offset:])
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            created = False
            os.fsync(parent)
        except OSError as error:
            raise LifecycleError("maintenance mode cannot be persisted") from error
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=parent)
                except OSError as error:
                    active = sys.exception()
                    if active is None:
                        raise LifecycleError("temporary mode cleanup failed") from error
                    active.add_note("temporary mode cleanup failed")
            os.close(parent)

    @staticmethod
    def remove_boot_guard_marker(path: Path = _BOOT_GUARD_MARKER) -> None:
        """Forget that the boot guard closed this boot; any later mode write ends that claim."""
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            raise LifecycleError("boot guard marker cannot be removed") from error

    @staticmethod
    def write_boot_guard_marker(
        boot: str,
        path: Path = _BOOT_GUARD_MARKER,
        *,
        required_uid: int = 0,
        mode_path: Path | None = None,
    ) -> None:
        """Bind the boot hash to the exact mode file just written (device, inode, mtime)."""
        _hex(boot, 64, label="boot identity")
        try:
            covered = os.lstat(Paths().mode if mode_path is None else mode_path)
        except OSError as error:
            raise LifecycleError("mode file is unavailable") from error
        record = f"{boot} {covered.st_dev} {covered.st_ino} {covered.st_mtime_ns}\n"
        SystemBackend._write_private(
            path,
            record.encode("ascii"),
            required_uid=required_uid,
            parent_mode=0o700,
        )

    @staticmethod
    def closed_by_boot_guard(path: Path = _CLOSED_BY_BOOT_GUARD) -> bool:
        try:
            details = os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError as error:
            raise LifecycleError("boot guard flag is unavailable") from error
        return (
            stat.S_ISREG(details.st_mode)
            and details.st_uid == 0
            and stat.S_IMODE(details.st_mode) == 0o600
        )

    @staticmethod
    def write_closed_by_boot_guard(
        path: Path = _CLOSED_BY_BOOT_GUARD, *, required_uid: int = 0
    ) -> None:
        SystemBackend._write_private(
            path, b"closed-by-boot-guard\n", required_uid=required_uid, parent_mode=None
        )

    @staticmethod
    def _write_private(
        path: Path, contents: bytes, *, required_uid: int, parent_mode: int | None
    ) -> None:
        """Atomically publish a root-owned 0600 file; parent_mode None keeps the parent as is."""
        try:
            if parent_mode is not None:
                path.parent.mkdir(mode=parent_mode, exist_ok=True)
            parent = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
        except OSError as error:
            raise LifecycleError("boot guard record parent is unavailable") from error
        temporary = f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}"
        created = False
        try:
            details = os.fstat(parent)
            if details.st_uid != required_uid or (
                parent_mode is not None and stat.S_IMODE(details.st_mode) != parent_mode
            ):
                raise LifecycleError("boot guard record parent is unsafe")
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
                dir_fd=parent,
            )
            created = True
            try:
                os.fchmod(descriptor, 0o600)
                os.write(descriptor, contents)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            created = False
            os.fsync(parent)
        except OSError as error:
            raise LifecycleError("boot guard record cannot be persisted") from error
        finally:
            if created:
                with suppress(OSError):
                    os.unlink(temporary, dir_fd=parent)
            os.close(parent)

    def check_root_policy(self, contents: bytes) -> None:
        try:
            checked = subprocess.run(
                (_POLICY_CHECKER,),
                input=contents,
                capture_output=True,
                check=False,
                env={},
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise LifecycleError("native root-policy check is unavailable") from error
        if checked.returncode != 0 or checked.stdout != _POLICY_CHECKER_OUTPUT:
            raise LifecycleError("native root-policy check did not verify")

    def ensure_runtime_mask_root(self) -> None:
        """Recreate the empty boot-scoped mask ownership directory that a reboot removed.

        /run is cleared at boot, so no runtime mask can be owned yet; the native components
        create the same root-owned 0700 directories on demand. An existing entry is only
        verified, never changed.
        """
        for path in _RUNTIME_MASK_ROOTS:
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            except OSError as error:
                raise LifecycleError("runtime mask directory is unavailable") from error
            try:
                details = os.lstat(path)
            except OSError as error:
                raise LifecycleError("runtime mask directory is unavailable") from error
            if (
                not stat.S_ISDIR(details.st_mode)
                or details.st_uid != 0
                or stat.S_IMODE(details.st_mode) != 0o700
                or not secure_ancestors(path)
            ):
                raise LifecycleError("runtime mask directory is unsafe")
        self.ensure_authentication_lock()
        for path in _RUNTIME_POLKIT_TARGETS:
            try:
                path.mkdir(mode=0o755)
            except FileExistsError:
                pass
            except OSError as error:
                raise LifecycleError("polkit mount target is unavailable") from error
            try:
                details = os.lstat(path)
            except OSError as error:
                raise LifecycleError("polkit mount target is unavailable") from error
            if (
                not stat.S_ISDIR(details.st_mode)
                or details.st_uid != 0
                or details.st_mode & 0o022
            ):
                raise LifecycleError("polkit mount target is unsafe")

    @staticmethod
    def ensure_authentication_lock(
        path: Path = _AUTHENTICATION_LOCK, *, required_uid: int = 0
    ) -> None:
        """Recreate the empty boot-scoped lifecycle lock file that the native lock opens.

        An empty, regular, singly linked file owned by the required user with any other mode is a
        create interrupted before its chmod, and is repaired to 0600 through its descriptor.
        """
        try:
            parent = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
        except OSError as error:
            raise LifecycleError("authentication lock parent is unavailable") from error
        try:
            flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
            try:
                descriptor = os.open(
                    path.name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent
                )
                created = True
            except FileExistsError:
                descriptor = os.open(path.name, flags, dir_fd=parent)
                created = False
            try:
                details = os.fstat(descriptor)
                owned_empty_file = (
                    stat.S_ISREG(details.st_mode)
                    and details.st_uid == required_uid
                    and details.st_nlink == 1
                    and details.st_size == 0
                )
                if owned_empty_file and stat.S_IMODE(details.st_mode) != 0o600:
                    os.fchmod(descriptor, 0o600)
                    details = os.fstat(descriptor)
                if created:
                    os.fsync(descriptor)
                    os.fsync(parent)
            finally:
                os.close(descriptor)
        except OSError as error:
            raise LifecycleError("authentication lock is unavailable") from error
        finally:
            os.close(parent)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != required_uid
            or details.st_nlink != 1
            or stat.S_IMODE(details.st_mode) != 0o600
        ):
            raise LifecycleError("authentication lock is unsafe")

    def publish_rebound(self, documents: Sequence[RebindDocument]) -> Path:
        """Back up every original, then replace each file atomically with its own mode."""
        backup = self._rebind_backup_directory()
        try:
            backup_fd = os.open(
                backup, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
            )
        except OSError as error:
            raise LifecycleError("rebind backup is unavailable") from error
        try:
            self._write_new(backup_fd, ".nobackup", b"", 0o600)
            for document in documents:
                if self.read(document.path) != document.original:
                    raise LifecycleError("enrollment changed while rebinding")
                self._write_new(backup_fd, document.path.name, document.original, 0o600)
            os.fsync(backup_fd)
        except OSError as error:
            raise LifecycleError("rebind backup cannot be persisted") from error
        finally:
            os.close(backup_fd)
        try:
            for document in documents:
                self._replace(document.path, document.original, document.proposed)
        except LifecycleError as error:
            error.add_note(f"original enrollment files are retained in {backup}")
            raise
        return backup

    @staticmethod
    def _rebind_backup_directory() -> Path:
        try:
            _REBIND_BACKUP_ROOT.mkdir(mode=0o700, exist_ok=True)
        except OSError as error:
            raise LifecycleError("rebind backup root is unavailable") from error
        try:
            details = os.lstat(_REBIND_BACKUP_ROOT)
        except OSError as error:
            raise LifecycleError("rebind backup root is unavailable") from error
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_uid != 0
            or details.st_mode & 0o077
            or not secure_ancestors(_REBIND_BACKUP_ROOT)
        ):
            raise LifecycleError("rebind backup root is unsafe")
        stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
        backup = _REBIND_BACKUP_ROOT / f"rebind-{stamp}-{secrets.token_hex(4)}"
        try:
            backup.mkdir(mode=0o700)
        except OSError as error:
            raise LifecycleError("rebind backup cannot be created") from error
        return backup

    @staticmethod
    def _write_new(
        directory: int,
        name: str,
        contents: bytes,
        mode: int,
        *,
        owner: tuple[int, int] = (0, 0),
    ) -> None:
        descriptor = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            mode,
            dir_fd=directory,
        )
        try:
            os.fchown(descriptor, *owner)
            os.fchmod(descriptor, mode)
            offset = 0
            while offset < len(contents):
                offset += os.write(descriptor, contents[offset:])
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _replace(self, path: Path, original: bytes, proposed: bytes) -> None:
        if not secure_ancestors(path):
            raise LifecycleError("enrollment parent is unsafe")
        previous = os.lstat(path)
        if (
            not stat.S_ISREG(previous.st_mode)
            or previous.st_uid != 0
            or previous.st_mode & 0o022
        ):
            raise LifecycleError("enrollment file is unsafe")
        mode = stat.S_IMODE(previous.st_mode)
        owner = (previous.st_uid, previous.st_gid)
        try:
            parent = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
        except OSError as error:
            raise LifecycleError("enrollment parent is unavailable") from error
        temporary = f".{path.name}.rebind.{os.getpid()}.{secrets.token_hex(16)}"
        created = False
        try:
            self._write_new(parent, temporary, proposed, mode, owner=owner)
            created = True
            if self.read(path) != original:
                raise LifecycleError("enrollment changed while rebinding")
            os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            created = False
            os.fsync(parent)
        except OSError as error:
            raise LifecycleError("rebound enrollment cannot be persisted") from error
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=parent)
                except OSError as error:
                    active = sys.exception()
                    if active is None:
                        raise LifecycleError(
                            "temporary enrollment cleanup failed"
                        ) from error
                    active.add_note("temporary enrollment cleanup failed")
            os.close(parent)

    def write_maintenance(self, path: Path) -> None:
        self._write_mode(path, mode=b"maintenance\n")

    def write_disabled(self, path: Path) -> None:
        self._write_mode(path, mode=b"disabled\n")

    def write_enabled(self, path: Path) -> None:
        self._write_mode(path, mode=b"enabled\n")

    def remove_installed(self, path: Path) -> None:
        self.secure_regular(path)
        try:
            path.unlink()
        except OSError as error:
            raise LifecycleError("installed marker cannot be removed") from error

    def _run(self, argv: Sequence[str]) -> str:
        if not argv:
            raise LifecycleError("fixed command is invalid")
        command = tuple(argv)
        executable = argv[0]
        preparer_prepare = (
            _POLICY_PREPARER,
            "prepare",
            "/var/lib/omarchy-privilege/policy/profile.squashfs",
            "/var/lib/omarchy-privilege/policy/policy.enrollment",
            "/var/lib/omarchy-privilege/policy/policy.review",
        )
        preparer_reactivation = (
            _POLICY_PREPARER,
            "prepare-reactivation",
            "/var/lib/omarchy-privilege/policy/profile.squashfs",
            "/var/lib/omarchy-privilege/policy/policy.enrollment",
            "/var/lib/omarchy-privilege/policy/policy.review",
        )
        allowed: set[tuple[str, ...]] = {
            (_POLICY_PREPARER, "maintenance"),
            (_POLICY_TRANSITION, "teardown"),
            preparer_prepare,
            preparer_reactivation,
            (_BROKER_CONTROL,),
            (_SETTLER,),
            (_QUIESCER,),
            (_QUIESCER, "--prepare-restart"),
            (_QUIESCER, "--release-owned-masks"),
            (_ACTIVATION_BEGIN,),
            (_ADMISSION_HANDOFF,),
            (_SYSTEMCTL, "daemon-reload"),
            (_SYSTEMCTL, "start", _BROKER_UNIT),
            (_SYSTEMCTL, "start", _SEAT_UNIT),
            (_SYSTEMCTL, "stop", _SEAT_UNIT),
            (_SYSTEMCTL, "enable", _BOOT_GUARD_UNIT),
            (_SYSTEMCTL, "is-enabled", "--quiet", _BOOT_GUARD_UNIT),
        }
        if command not in allowed:
            raise LifecycleError("command is not approved")
        self.secure_regular(Path(command[0]))
        try:
            completed = subprocess.run(
                command,
                check=True,
                capture_output=True,
                env={},
                text=True,
                timeout=240,
            )
        except subprocess.CalledProcessError as error:
            raw = error.stderr if isinstance(error.stderr, str) else ""
            diagnostic = "".join(
                character if 0x20 <= ord(character) <= 0x7E else " "
                for character in raw[:1024]
            ).strip()
            operation = command[1] if len(command) > 1 else "request"
            raise LifecycleError(
                f"{Path(executable).name} {operation} exited {error.returncode}: {diagnostic}"
            ) from error
        except (OSError, subprocess.SubprocessError) as error:
            raise LifecycleError("fixed lifecycle command failed") from error
        return completed.stdout

    def run(self, argv: Sequence[str]) -> str:
        return self._run(argv)

    def daemon_reload(self) -> None:
        self._run((_SYSTEMCTL, "daemon-reload"))

    def start(self, unit: str) -> None:
        if unit not in {_BROKER_UNIT, _SEAT_UNIT}:
            raise LifecycleError("service is not approved")
        self._run((_SYSTEMCTL, "start", unit))
        if unit == _BROKER_UNIT:
            self._wait_for_closed_broker()

    def stop(self, unit: str) -> None:
        if unit != _SEAT_UNIT:
            raise LifecycleError("service is not approved")
        self._run((_SYSTEMCTL, "stop", unit))

    def active(self, unit: str) -> bool:
        if unit not in {_BROKER_UNIT, _SEAT_UNIT}:
            raise LifecycleError("service is not approved")
        self.secure_regular(Path(_SYSTEMCTL))
        try:
            completed = subprocess.run(
                (_SYSTEMCTL, "is-active", "--quiet", unit),
                check=False,
                capture_output=True,
                env={},
                text=True,
                timeout=240,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise LifecycleError("fixed service status command failed") from error
        return completed.returncode == 0

    def enable_boot_guard(self) -> None:
        self._run((_SYSTEMCTL, "enable", _BOOT_GUARD_UNIT))
        self._run((_SYSTEMCTL, "is-enabled", "--quiet", _BOOT_GUARD_UNIT))

    def broker_status(self) -> BrokerStatus | None:
        try:
            return self._broker_status(timeout=240.0)
        except subprocess.TimeoutExpired as error:
            raise LifecycleError("broker control command failed") from error

    def _broker_status(self, *, timeout: float) -> BrokerStatus | None:
        self.secure_regular(Path(_BROKER_CONTROL))
        try:
            completed = subprocess.run(
                (_BROKER_CONTROL,),
                check=False,
                capture_output=True,
                env={},
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise
        except (OSError, subprocess.SubprocessError) as error:
            raise LifecycleError("broker control command failed") from error
        if completed.returncode != 0:
            if completed.stderr in {
                "broker-control: broker socket is unavailable\n",
                "broker-control: broker socket ancestor is unavailable\n",
            }:
                return None
            raise LifecycleError("broker control command failed")
        try:
            value: object = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise LifecycleError("broker control output is invalid") from error
        if not _is_object(value) or set(value) != {
            "admission_closed",
            "scopes_closed",
            "active_committed_jobs",
        }:
            raise LifecycleError("broker control output is invalid")
        admission = value["admission_closed"]
        scopes = value["scopes_closed"]
        jobs = value["active_committed_jobs"]
        if (
            type(admission) is not bool
            or type(scopes) is not bool
            or type(jobs) is not int
        ):
            raise LifecycleError("broker control output is invalid")
        if jobs < 0 or jobs > 16:
            raise LifecycleError("broker control output is invalid")
        return BrokerStatus(admission, scopes, jobs)

    def _wait_for_closed_broker(self) -> None:
        deadline = time.monotonic() + _STARTUP_READY_TIMEOUT
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LifecycleError("started broker did not become ready")
            try:
                status = self._broker_status(
                    timeout=min(_STARTUP_READY_STATUS_TIMEOUT, remaining)
                )
            except subprocess.TimeoutExpired:
                status = None
            if status is not None:
                if not status.admission_closed:
                    raise LifecycleError("started broker admission is open")
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LifecycleError("started broker did not become ready")
            time.sleep(min(_STARTUP_READY_POLL_INTERVAL, remaining))

    def settle_broker(self) -> BrokerSettlement:
        output = self._run((_SETTLER,))
        standard_prefix = "settlement=complete active_committed_jobs="
        native_prefix = "settlement=maintenance-complete active_committed_jobs="
        if not output.endswith("\n"):
            raise LifecycleError("broker settlement output is invalid")
        if output.startswith(standard_prefix):
            prefix = standard_prefix
            native_maintenance_complete = False
        elif output.startswith(native_prefix):
            prefix = native_prefix
            native_maintenance_complete = True
        else:
            raise LifecycleError("broker settlement output is invalid")
        jobs = _decimal(output.removeprefix(prefix)[:-1], label="broker settlement")
        if native_maintenance_complete and jobs != 0:
            raise LifecycleError("broker settlement output is invalid")
        return BrokerSettlement(
            True, True, True, True, jobs, native_maintenance_complete
        )

    def prepare_restart(self) -> ReactivationQuiescence:
        return self._parse_quiescence(self._run((_QUIESCER, "--prepare-restart")))

    def quiesce_for_reactivation(self) -> ReactivationQuiescence:
        return self._parse_quiescence(self._run((_QUIESCER,)))

    @staticmethod
    def _parse_quiescence(output: str) -> ReactivationQuiescence:
        prefix = "replacement="
        suffix = " active_committed_jobs="
        if not output.startswith(prefix) or not output.endswith("\n"):
            raise LifecycleError("reactivation quiesce output is invalid")
        state, separator, count = output[len(prefix) : -1].partition(suffix)
        if not separator or state not in {"ready", "blocked"}:
            raise LifecycleError("reactivation quiesce output is invalid")
        jobs = _decimal(count, label="reactivation quiesce")
        if (state == "ready" and jobs != 0) or (state == "blocked" and jobs == 0):
            raise LifecycleError("reactivation quiesce output is invalid")
        return ReactivationQuiescence(state == "ready", jobs)

    def current_policy_witness(self) -> CurrentPolicyWitness:
        witness = parse_current_policy_witness(
            self.read_evidence_record(
                _CURRENT_POLICY_WITNESS, require_state_parent=False
            )
        )
        root_policy_contents = self.read(_ROOT_POLICY)
        root_policy = _document(root_policy_contents, label="root policy")
        root_policy_generation = root_policy.get("policy_generation")
        if (
            type(root_policy_generation) is not int
            or root_policy_generation <= 0
            or root_policy_generation > _MAX_U64
        ):
            raise LifecycleError("root policy generation is invalid")
        public_enrollment_contents = self.read(_PUBLIC_ENROLLMENT)
        authority_instance_contents = self.read(_AUTHORITY_INSTANCE)
        (
            instance_profile,
            instance_generation,
            instance_boot,
        ) = _parse_authority_instance(authority_instance_contents)
        if (
            witness.root_policy_generation != root_policy_generation
            or witness.profile_epoch != root_policy_generation
            or witness.active_instance_generation != root_policy_generation
            or witness.boot_sha256 != self.boot_sha256()
            or witness.root_policy_sha256
            != hashlib.sha256(root_policy_contents).hexdigest()
            or witness.public_enrollment_sha256
            != hashlib.sha256(public_enrollment_contents).hexdigest()
            or witness.authority_instance_sha256
            != hashlib.sha256(authority_instance_contents).hexdigest()
            or witness.profile_id != instance_profile
            or witness.active_instance_generation != instance_generation
            or instance_generation != root_policy_generation
            or witness.boot_sha256 != instance_boot
        ):
            raise LifecycleError("current policy witness does not match root metadata")
        return witness

    def begin_activation_transaction(self) -> ActivationTransaction:
        if self._run((_ACTIVATION_BEGIN,)) != "activation=pending\n":
            raise LifecycleError("activation transaction begin output is invalid")
        transaction = self.activation_transaction()
        if transaction.state != "pending":
            raise LifecycleError("activation transaction begin did not remain pending")
        return transaction

    def activation_transaction(self) -> ActivationTransaction:
        transaction = parse_activation_transaction(
            self.read_evidence_record(
                _ACTIVATION_TRANSACTION, require_state_parent=True
            )
        )
        witness = self.current_policy_witness()
        if transaction != _transaction_from_witness(transaction.state, witness):
            raise LifecycleError(
                "activation transaction does not match the current policy witness"
            )
        return transaction

    def admission_handoff(self) -> None:
        if self._run((_ADMISSION_HANDOFF,)) != "admission=opened\n":
            raise LifecycleError("admission handoff output is invalid")


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _document(contents: bytes, *, label: str) -> dict[str, object]:
    try:
        value: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise LifecycleError(f"{label} is invalid") from error
    if not _is_object(value):
        raise LifecycleError(f"{label} is invalid")
    return value


def _hex(value: object, length: int, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(character not in _HEX for character in value)
    ):
        raise LifecycleError(f"{label} is invalid")
    return value


def _epoch(contents: bytes) -> int:
    try:
        text = contents.decode("ascii")
    except UnicodeDecodeError as error:
        raise LifecycleError("profile epoch is invalid") from error
    if (
        not text.endswith("\n")
        or not text[:-1].isdecimal()
        or text[:-1].startswith("0")
    ):
        raise LifecycleError("profile epoch is invalid")
    return int(text[:-1])


def _canonical_json(value: dict[str, object], *, newline: bool) -> bytes:
    """Render exactly as enrollment did: compact ASCII JSON in the document's own key order."""
    rendered = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )
    return rendered + b"\n" if newline else rendered


def _canonical_document(
    contents: bytes, *, label: str
) -> tuple[dict[str, object], bool]:
    """Parse a document only if re-rendering it reproduces its bytes exactly."""
    document = _document(contents, label=label)
    newline = contents.endswith(b"\n")
    if _canonical_json(document, newline=newline) != contents:
        raise LifecycleError(f"{label} is not in its canonical enrollment form")
    return document, newline


def _rebound_generation(value: object, epoch: int, *, label: str) -> None:
    if type(value) is not int or not 0 < value <= epoch:
        raise LifecycleError(
            f"{label} generation cannot be rebound to the current epoch"
        )


def _decimal(value: str, *, label: str) -> int:
    if not value.isdecimal() or (len(value) > 1 and value.startswith("0")):
        raise LifecycleError(f"{label} is invalid")
    count = int(value)
    if count > 2_147_483_647:
        raise LifecycleError(f"{label} is invalid")
    return count


@dataclass(frozen=True, slots=True)
class _Activation:
    profile: str
    image: str
    verity: str
    boot: str
    starts_seat: bool


@dataclass(slots=True)
class Lifecycle:
    """State machine for the installed helper; CLI construction has no configurable paths."""

    backend: Backend
    paths: Paths = Paths()

    def initial_activate(self) -> None:
        self.backend.require_execution_context()
        activation = self._validate_initial_activation()
        activation_attempted = False
        try:
            activation_attempted = True
            prepared = self._prepare_activation(activation, reactivation=False)
            self._start_closed_runtime(activation, prepared, release_owned_masks=False)
        except BaseException as error:
            if activation_attempted:
                self._preserve_primary_after_activation(error)
            raise

    def maintenance(self) -> int:
        self.backend.require_execution_context()
        self.backend.write_maintenance(self.paths.mode)
        self.backend.secure_regular(self.paths.seat_unit)
        self.backend.stop(_SEAT_UNIT)
        before = _epoch(self.backend.read(self.paths.epoch))
        settlement = self.backend.settle_broker()
        self._require_settlement(settlement)
        if not settlement.native_maintenance_complete:
            self._enter_native_maintenance(before)
        return settlement.active_committed_jobs

    def disable(self) -> int:
        """Publish disabled only after the full maintenance settlement succeeds."""
        self.backend.require_execution_context()
        self._validate_installed_controls()
        if self.backend.read(self.paths.mode) == b"disabled\n":
            return 0
        jobs = self.maintenance()
        self.backend.write_disabled(self.paths.mode)
        return jobs

    def rollback(self) -> int:
        """Reach disabled before removing the installed marker that keeps routing fail-closed."""
        jobs = self.disable()
        self.backend.remove_installed(self.paths.installed)
        return jobs

    def recover_to_disabled(self) -> int:
        """Fixed inputless recovery target; it deliberately preserves the installed marker."""
        return self.disable()

    def boot_guard(self) -> int:
        """Keep disabled idempotent; every other boot state is closed in maintenance."""
        self.backend.require_execution_context()
        self._validate_installed_controls()
        mode = self.backend.read(self.paths.mode)
        if mode == b"disabled\n":
            return 0
        flagged = self.backend.closed_by_boot_guard()
        self.backend.write_maintenance(self.paths.mode)
        if mode != b"maintenance\n" or flagged:
            self.backend.write_closed_by_boot_guard()
            self.backend.write_boot_guard_marker(self.backend.boot_sha256())
        return 0

    def reactivate(self) -> None:
        """Reopen admission only after an F-owned durable acknowledgement is reread."""
        self.backend.require_execution_context()
        activation = self._validate_reactivation()
        self._restart_runtime(activation)

    def rebind(self) -> None:
        """Bind unchanged enrollment to the current epoch and boot, then reactivate.

        A reboot changes the boot identity and completed maintenance advances the profile epoch;
        either leaves the root policy unable to reactivate. Only the profile id (taken from the
        installed profile manifest), the policy generation, the boot identity and local-target
        inbox generations change. Every other byte is retained, and
        the native policy checker must accept the result before anything is written. A disabled
        lifecycle stays disabled until every file is published. Like the other lifecycle
        operations, callers must not run it concurrently with another lifecycle operation.
        """
        self.backend.require_execution_context()
        self._validate_installed_controls()
        mode = self.backend.read(self.paths.mode)
        if mode not in (b"maintenance\n", b"disabled\n"):
            raise LifecycleError("rebind requires maintenance or disabled mode")
        epoch = _epoch(self.backend.read(self.paths.epoch))
        if epoch <= 0:
            raise LifecycleError("profile epoch is invalid for rebinding")
        documents = self._rebound_documents(epoch, self.backend.boot_sha256())
        root_policy = next(
            (item for item in documents if item.path == self.paths.root_policy), None
        )
        if root_policy is not None:
            self.backend.check_root_policy(root_policy.proposed)
        if documents:
            self.backend.publish_rebound(documents)
        if mode == b"disabled\n":
            self.backend.write_maintenance(self.paths.mode)
        self._restart_runtime(self._validate_reactivation())

    def _rebound_documents(self, epoch: int, boot: str) -> list[RebindDocument]:
        _hex(boot, 64, label="boot identity")
        documents: list[RebindDocument] = []
        policy_bytes = self.backend.read(self.paths.root_policy)
        policy, policy_newline = _canonical_document(policy_bytes, label="root policy")
        if policy.get("version") != 1:
            raise LifecycleError("root policy is invalid")
        profile = self._reviewed_profile()
        _hex(policy.get("profile"), 128, label="root policy profile")
        _rebound_generation(policy.get("policy_generation"), epoch, label="root policy")
        _hex(policy.get("boot_identity"), 64, label="root policy boot identity")
        rebound_policy = {
            **policy,
            "profile": profile,
            "policy_generation": epoch,
            "boot_identity": boot,
        }
        if rebound_policy != policy:
            documents.append(
                RebindDocument(
                    self.paths.root_policy,
                    policy_bytes,
                    _canonical_json(rebound_policy, newline=policy_newline),
                )
            )
        public_bytes = self.backend.read(self.paths.public)
        public, public_newline = _canonical_document(
            public_bytes, label="public enrollment"
        )
        local = public.get("local_machine")
        routes = public.get("routes")
        if not isinstance(local, str) or not _is_list(routes):
            raise LifecycleError("public enrollment is invalid")
        if public.get("version") == 3:
            _rebound_generation(
                public.get("policy_generation"), epoch, label="public enrollment"
            )
            rebound_public = {**public, "policy_generation": epoch}
            if rebound_public != public:
                documents.append(
                    RebindDocument(
                        self.paths.public,
                        public_bytes,
                        _canonical_json(rebound_public, newline=public_newline),
                    )
                )
        elif public.get("version") != 2:
            raise LifecycleError("public enrollment is invalid")
        local_routes: set[str] = set()
        starts_seat = False
        for route in routes:
            if not _is_object(route):
                raise LifecycleError("public enrollment is invalid")
            starts_seat = starts_seat or route.get("seat") == local
            route_id = route.get("route_id")
            if route.get("target") == local and isinstance(route_id, str):
                local_routes.add(route_id)
        if starts_seat:
            inbox_document = self._rebound_inbox(epoch, local_routes)
            if inbox_document is not None:
                documents.append(inbox_document)
        return documents

    def _reviewed_profile(self) -> str:
        """Return the installed pending profile id, or refuse before any write.

        The manifest is root-owned and was written only after the profile image was built from
        reviewed mappings, so the root policy follows it rather than the other way around.
        """
        manifest = _document(
            self.backend.read(self.paths.manifest), label="profile manifest"
        )
        record = manifest.get("profile")
        if (
            manifest.get("state") != "pending-activation"
            or not _is_object(record)
            or record.get("profile") not in ("verified", "inspected")
        ):
            raise LifecycleError("profile manifest is not a reviewed pending profile")
        return _hex(record.get("profile_id"), 128, label="profile")

    def _rebound_inbox(
        self, epoch: int, local_routes: set[str]
    ) -> RebindDocument | None:
        inbox_bytes = self.backend.read(self.paths.seat_inbox)
        inbox, inbox_newline = _canonical_document(
            inbox_bytes, label="seat inbox configuration"
        )
        routes = inbox.get("routes")
        if not _is_list(routes):
            raise LifecycleError("seat inbox configuration is invalid")
        rebound_routes: list[object] = []
        for route in routes:
            if not _is_object(route):
                raise LifecycleError("seat inbox configuration is invalid")
            if route.get("route_id") in local_routes:
                _rebound_generation(
                    route.get("generation"), epoch, label="seat inbox route"
                )
                rebound_routes.append({**route, "generation": epoch})
            else:
                rebound_routes.append(route)
        rebound = {**inbox, "routes": rebound_routes}
        if rebound == inbox:
            return None
        return RebindDocument(
            self.paths.seat_inbox,
            inbox_bytes,
            _canonical_json(rebound, newline=inbox_newline),
        )

    def quiesce(self) -> int:
        """Close an enabled runtime for a profile refresh without advancing the epoch.

        Returns the committed jobs that block the refresh; zero means the runtime is closed in
        maintenance with stock polkit. The managed polkit view is torn down without an epoch
        advance before the caller replaces the reviewed image, because the cold proof can only
        accept a prepared authority whose image file is unchanged. Disabled installations
        already run stock polkit; rebind quiesces again before it reactivates.
        """
        self.backend.require_execution_context()
        self._validate_installed_controls()
        mode = self.backend.read(self.paths.mode)
        if mode == b"disabled\n":
            return 0
        if mode == b"maintenance\n":
            # An earlier attempt may have stopped at committed jobs after writing maintenance;
            # prove the runtime cold again before the managed view is torn down.
            self.backend.ensure_runtime_mask_root()
            quiescence = self.backend.quiesce_for_reactivation()
            if not quiescence.replacement_ready:
                if quiescence.active_committed_jobs <= 0:
                    raise LifecycleError("reactivation quiesce result is invalid")
                return quiescence.active_committed_jobs
            self._teardown_managed_polkit()
            return 0
        if mode != b"enabled\n":
            raise LifecycleError("lifecycle mode is invalid")
        prepared = self.backend.prepare_restart()
        if not prepared.replacement_ready:
            if prepared.active_committed_jobs <= 0:
                raise LifecycleError("restart preparation result is invalid")
            return prepared.active_committed_jobs
        self.backend.write_maintenance(self.paths.mode)
        self.backend.secure_regular(self.paths.seat_unit)
        self.backend.stop(_SEAT_UNIT)
        self.backend.ensure_runtime_mask_root()
        quiescence = self.backend.quiesce_for_reactivation()
        if not quiescence.replacement_ready:
            if quiescence.active_committed_jobs <= 0:
                raise LifecycleError("reactivation quiesce result is invalid")
            return quiescence.active_committed_jobs
        self._teardown_managed_polkit()
        return 0

    def _teardown_managed_polkit(self) -> None:
        if self.backend.run((_POLICY_TRANSITION, "teardown")) != "":
            raise LifecycleError("policy teardown output is invalid")

    def sync_target_generations(self, generations: Mapping[str, int]) -> int:
        """Raise seat inbox route generations to the generation of each remote target.

        Seats compare a challenge's target generation with the inbox route generation, so a
        target that moved to a newer generation leaves the seats that point at it stale. Only
        routes this machine seats for another machine change, only upward, in exact canonical
        form with a backup. Returns the number of routes raised.
        """
        self.backend.require_execution_context()
        self._validate_installed_controls()
        if self.backend.read(self.paths.mode) not in (
            b"enabled\n",
            b"maintenance\n",
            b"disabled\n",
        ):
            raise LifecycleError("lifecycle mode is invalid")
        for machine, generation in generations.items():
            if (
                not machine
                or type(generation) is not int
                or not 0 < generation <= _MAX_U64
            ):
                raise LifecycleError("target generations are invalid")
        public, _ = _canonical_document(
            self.backend.read(self.paths.public), label="public enrollment"
        )
        local = public.get("local_machine")
        routes = public.get("routes")
        if not isinstance(local, str) or not _is_list(routes):
            raise LifecycleError("public enrollment is invalid")
        targets: dict[str, str] = {}
        for route in routes:
            if not _is_object(route):
                raise LifecycleError("public enrollment is invalid")
            route_id = route.get("route_id")
            target = route.get("target")
            if (
                route.get("seat") == local
                and target != local
                and isinstance(route_id, str)
                and isinstance(target, str)
            ):
                targets[route_id] = target
        if not targets:
            return 0
        inbox_bytes = self.backend.read(self.paths.seat_inbox)
        inbox, newline = _canonical_document(
            inbox_bytes, label="seat inbox configuration"
        )
        inbox_routes = inbox.get("routes")
        if not _is_list(inbox_routes):
            raise LifecycleError("seat inbox configuration is invalid")
        raised = 0
        synced: list[object] = []
        for route in inbox_routes:
            if not _is_object(route):
                raise LifecycleError("seat inbox configuration is invalid")
            route_id = route.get("route_id")
            current = route.get("generation")
            wanted = (
                generations.get(targets.get(route_id, ""))
                if isinstance(route_id, str)
                else None
            )
            if type(current) is not int or not 0 < current <= _MAX_U64:
                raise LifecycleError("seat inbox route generation is invalid")
            if wanted is not None and wanted > current:
                synced.append({**route, "generation": wanted})
                raised += 1
            else:
                synced.append(route)
        if not raised:
            return 0
        self.backend.publish_rebound(
            [
                RebindDocument(
                    self.paths.seat_inbox,
                    inbox_bytes,
                    _canonical_json({**inbox, "routes": synced}, newline=newline),
                )
            ]
        )
        if self.backend.active(_SEAT_UNIT):
            self.backend.stop(_SEAT_UNIT)
            self.backend.start(_SEAT_UNIT)
        return raised

    def restart(self) -> int:
        """Replace an idle runtime without changing enrollment or policy epoch."""
        self.backend.require_execution_context()
        activation = self._validate_activation(initial=False, restarting=True)
        if self.backend.read(self.paths.mode) == b"enabled\n":
            prepared = self.backend.prepare_restart()
            if not prepared.replacement_ready:
                if prepared.active_committed_jobs <= 0:
                    raise LifecycleError("restart preparation result is invalid")
                return prepared.active_committed_jobs
            if prepared.active_committed_jobs != 0:
                raise LifecycleError("restart preparation result is invalid")
        return self._restart_runtime(activation)

    def _restart_runtime(self, activation: _Activation) -> int:
        self.backend.write_maintenance(self.paths.mode)
        self.backend.ensure_runtime_mask_root()
        try:
            quiescence = self.backend.quiesce_for_reactivation()
            if not quiescence.replacement_ready:
                if quiescence.active_committed_jobs <= 0:
                    raise LifecycleError("reactivation quiesce result is invalid")
                return quiescence.active_committed_jobs
            if quiescence.active_committed_jobs != 0:
                raise LifecycleError("reactivation quiesce result is invalid")
            prepared = self._prepare_activation(activation, reactivation=True)
            self._start_closed_runtime(activation, prepared, release_owned_masks=True)
        except BaseException as error:
            self.backend.write_maintenance(self.paths.mode)
            try:
                self._require_settlement(self.backend.settle_broker())
            except BaseException as settlement_error:
                error.add_note(
                    f"post-reactivation settlement failed: {settlement_error}"
                )
            raise
        return 0

    def _validate_initial_activation(self) -> _Activation:
        return self._validate_activation(initial=True)

    def _validate_activation(
        self, *, initial: bool, restarting: bool = False
    ) -> _Activation:
        for path in (
            self.paths.installed,
            self.paths.mode,
            self.paths.epoch,
            self.paths.root_policy,
            self.paths.public,
            self.paths.image,
            self.paths.enrollment,
            self.paths.review,
            self.paths.manifest,
            self.paths.preparer,
            self.paths.broker_control,
            self.paths.broker,
            self.paths.seat,
            self.paths.broker_unit,
            self.paths.seat_unit,
            self.paths.boot_guard_unit,
        ):
            self.backend.secure_regular(path)
        if self.backend.read(self.paths.installed) != b"installed\n":
            raise LifecycleError("installed marker is invalid")
        allowed_modes = (
            (b"maintenance\n", b"enabled\n") if restarting else (b"maintenance\n",)
        )
        if self.backend.read(self.paths.mode) not in allowed_modes:
            raise LifecycleError("lifecycle mode is not maintenance")
        epoch = _epoch(self.backend.read(self.paths.epoch))
        if epoch <= 0:
            raise LifecycleError("profile epoch is invalid for activation")
        if initial and not self.backend.fresh_runtime_absent(self.paths):
            raise LifecycleError(
                "initial activation requires an absent privilege runtime"
            )
        manifest = _document(
            self.backend.read(self.paths.manifest), label="profile manifest"
        )
        profile_record = manifest.get("profile")
        if (
            manifest.get("state") != "pending-activation"
            or not _is_object(profile_record)
            or profile_record.get("profile") not in ("verified", "inspected")
        ):
            raise LifecycleError("profile manifest is invalid")
        profile = _hex(profile_record.get("profile_id"), 128, label="profile")
        image = _hex(profile_record.get("image_sha256"), 64, label="profile image")
        verity = _hex(profile_record.get("verity_sha256"), 64, label="profile verity")
        root_policy = _document(
            self.backend.read(self.paths.root_policy), label="root policy"
        )
        generation = root_policy.get("policy_generation")
        current_boot = self.backend.boot_sha256()
        if (
            root_policy.get("version") != 1
            or type(generation) is not int
            or generation <= 0
            or generation > _MAX_U64
            or generation != epoch
            or root_policy.get("profile") != profile
            or root_policy.get("boot_identity") != current_boot
        ):
            raise LifecycleError(
                "root policy does not match the current profile and boot"
            )
        public = _document(
            self.backend.read(self.paths.public), label="public enrollment"
        )
        public_version = public.get("version")
        local = public.get("local_machine")
        routes = public.get("routes")
        if (
            type(public_version) is not int
            or public_version not in {2, 3}
            or not isinstance(local, str)
            or not _is_list(routes)
            or (initial and generation != 1 and public_version != 3)
        ):
            raise LifecycleError("public enrollment is invalid")
        if public_version == 3:
            public_generation = public.get("policy_generation")
            if (
                type(public_generation) is not int
                or not 0 < public_generation <= _MAX_U64
                or public_generation != generation
            ):
                raise LifecycleError("public enrollment is invalid")
        starts_seat = any(
            _is_object(route) and route.get("seat") == local for route in routes
        )
        return _Activation(profile, image, verity, current_boot, starts_seat)

    def _validate_installed_controls(self) -> None:
        for path in (self.paths.installed, self.paths.mode):
            self.backend.secure_regular(path)
        if self.backend.read(self.paths.installed) != b"installed\n":
            raise LifecycleError("installed marker is invalid")

    def _validate_reactivation(self) -> _Activation:
        return self._validate_activation(initial=False)

    def _require_settlement(self, settlement: BrokerSettlement) -> None:
        if (
            not settlement.admission_closed
            or not settlement.scopes_closed
            or not settlement.authentication_settled
            or not settlement.outcomes_settled
            or settlement.active_committed_jobs < 0
            or (
                settlement.native_maintenance_complete
                and settlement.active_committed_jobs != 0
            )
        ):
            raise LifecycleError("broker settlement is incomplete")

    def _require_witness(
        self,
        activation: _Activation,
        witness: CurrentPolicyWitness,
        *,
        profile_epoch: int,
        root_policy_generation: int,
    ) -> None:
        if (
            witness.profile_id != activation.profile
            or witness.profile_epoch != profile_epoch
            or witness.active_instance_generation != profile_epoch
            or witness.root_policy_generation != root_policy_generation
            or witness.root_policy_generation != profile_epoch
            or witness.boot_sha256 != activation.boot
            or any(
                _hex(value, length, label="current policy witness") != value
                for value, length in (
                    (witness.profile_id, 128),
                    (witness.boot_sha256, 64),
                    (witness.root_policy_sha256, 64),
                    (witness.public_enrollment_sha256, 64),
                    (witness.authority_instance_sha256, 64),
                )
            )
        ):
            raise LifecycleError("current policy witness is invalid")

    def _prepare_activation(
        self, activation: _Activation, *, reactivation: bool
    ) -> PreparedActivation:
        """Prepare inactive authority and bind it to the still-current rooted policy."""
        prepared = parse_prepared_activation(
            self.backend.run(
                (
                    str(self.paths.preparer),
                    "prepare-reactivation" if reactivation else "prepare",
                    str(self.paths.image),
                    str(self.paths.enrollment),
                    str(self.paths.review),
                )
            )
        )
        epoch = _epoch(self.backend.read(self.paths.epoch))
        root_policy = _document(
            self.backend.read(self.paths.root_policy), label="root policy"
        )
        generation = root_policy.get("policy_generation")
        if (
            prepared.profile_id != activation.profile
            or prepared.profile_epoch != epoch
            or prepared.active_instance_generation != epoch
            or type(generation) is not int
            or generation != epoch
        ):
            raise LifecycleError(
                "prepared activation does not match the current policy"
            )
        return prepared

    def _start_closed_runtime(
        self,
        activation: _Activation,
        prepared: PreparedActivation,
        *,
        release_owned_masks: bool,
    ) -> None:
        """Start closed endpoints and open admission only after durable acknowledgement."""
        self.backend.prepare_scope_runtime(self.paths.cgroup)
        if release_owned_masks:
            released = self.backend.run((_QUIESCER, "--release-owned-masks"))
            if released != "replacement=masks-released\n":
                raise LifecycleError("owned runtime masks were not released")
        self.backend.daemon_reload()
        self.backend.start(_BROKER_UNIT)
        if activation.starts_seat:
            self.backend.start(_SEAT_UNIT)
        if not self.backend.active(_BROKER_UNIT) or (
            activation.starts_seat and not self.backend.active(_SEAT_UNIT)
        ):
            raise LifecycleError("prepared privilege service is not active")
        witness = self.backend.current_policy_witness()
        root_policy = _document(
            self.backend.read(self.paths.root_policy), label="root policy"
        )
        policy_generation = root_policy.get("policy_generation")
        if type(policy_generation) is not int:
            raise LifecycleError("root policy generation is invalid")
        profile_epoch = _epoch(self.backend.read(self.paths.epoch))
        self._require_witness(
            activation,
            witness,
            profile_epoch=profile_epoch,
            root_policy_generation=policy_generation,
        )
        if (
            prepared.profile_id != witness.profile_id
            or prepared.profile_epoch != witness.profile_epoch
            or prepared.active_instance_generation != witness.active_instance_generation
            or prepared.authority_instance_sha256 != witness.authority_instance_sha256
        ):
            raise LifecycleError(
                "prepared activation does not match the current witness"
            )
        pending = self.backend.begin_activation_transaction()
        self._require_transaction(pending, witness, state="pending")
        self.backend.write_enabled(self.paths.mode)
        self.backend.admission_handoff()
        acknowledged = self.backend.activation_transaction()
        self._require_transaction(acknowledged, witness, state="acknowledged")
        self.backend.enable_boot_guard()

    def _require_transaction(
        self,
        transaction: ActivationTransaction,
        witness: CurrentPolicyWitness,
        *,
        state: Literal["pending", "acknowledged"],
    ) -> None:
        if transaction.state != state or transaction != ActivationTransaction(
            state=state,
            profile_id=witness.profile_id,
            profile_epoch=witness.profile_epoch,
            active_instance_generation=witness.active_instance_generation,
            root_policy_generation=witness.root_policy_generation,
            boot_sha256=witness.boot_sha256,
            root_policy_sha256=witness.root_policy_sha256,
            public_enrollment_sha256=witness.public_enrollment_sha256,
            authority_instance_sha256=witness.authority_instance_sha256,
        ):
            raise LifecycleError(
                "activation transaction does not match the current witness"
            )

    def _enter_native_maintenance(self, before: int) -> None:
        output = self.backend.run((str(self.paths.preparer), "maintenance"))
        if output != "maintenance=entered\n":
            raise LifecycleError("native policy maintenance did not verify")
        after = _epoch(self.backend.read(self.paths.epoch))
        if after != before + 1:
            raise LifecycleError("policy transition did not advance the profile epoch")

    def _preserve_primary_after_activation(self, primary: BaseException) -> None:
        try:
            self.maintenance()
        except BaseException as error:
            primary.add_note(f"post-activation quiesce failed: {error}")


def _read_generations() -> dict[str, int]:
    """Read the bounded {"machine": generation} object that sync-target-generations takes."""
    contents = sys.stdin.buffer.read(_MAX_EVIDENCE_BYTES + 1)
    if len(contents) > _MAX_EVIDENCE_BYTES:
        raise LifecycleError("target generations are too large")
    document = _document(contents, label="target generations")
    result: dict[str, int] = {}
    for machine, generation in document.items():
        if type(generation) is not int:
            raise LifecycleError("target generations are invalid")
        result[machine] = generation
    return result


def main(arguments: Sequence[str] | None = None) -> int:
    """Run one fixed lifecycle transition with no environment or path configuration."""
    parser = argparse.ArgumentParser(prog="omarchy-privilege-lifecycle")
    parser.add_argument(
        "operation",
        choices=(
            "initial-activate",
            "reactivate",
            "restart",
            "boot-guard",
            "maintenance",
            "disable",
            "rollback",
            "recover-to-disabled",
            "rebind",
            "quiesce",
            "sync-target-generations",
        ),
    )
    parsed = parser.parse_args(arguments)
    lifecycle = Lifecycle(SystemBackend())
    try:
        if parsed.operation == "initial-activate":
            lifecycle.initial_activate()
        elif parsed.operation == "reactivate":
            lifecycle.reactivate()
        elif parsed.operation == "rebind":
            lifecycle.rebind()
        elif parsed.operation == "quiesce":
            jobs = lifecycle.quiesce()
            print(
                json.dumps(
                    {"active_committed_jobs": jobs, "quiesced": jobs == 0},
                    separators=(",", ":"),
                )
            )
            if jobs:
                return 1
        elif parsed.operation == "sync-target-generations":
            print(
                json.dumps(
                    {
                        "routes_raised": lifecycle.sync_target_generations(
                            _read_generations()
                        )
                    },
                    separators=(",", ":"),
                )
            )
        elif parsed.operation == "restart":
            jobs = lifecycle.restart()
            print(
                json.dumps(
                    {"active_committed_jobs": jobs, "restarted": jobs == 0},
                    separators=(",", ":"),
                )
            )
            if jobs:
                return 1
        elif parsed.operation == "boot-guard":
            print(
                json.dumps(
                    {"active_committed_jobs": lifecycle.boot_guard()},
                    separators=(",", ":"),
                )
            )
        elif parsed.operation == "maintenance":
            print(
                json.dumps(
                    {"active_committed_jobs": lifecycle.maintenance()},
                    separators=(",", ":"),
                )
            )
        elif parsed.operation == "disable":
            print(
                json.dumps(
                    {"active_committed_jobs": lifecycle.disable()},
                    separators=(",", ":"),
                )
            )
        elif parsed.operation == "rollback":
            print(
                json.dumps(
                    {"active_committed_jobs": lifecycle.rollback()},
                    separators=(",", ":"),
                )
            )
        else:
            print(
                json.dumps(
                    {"active_committed_jobs": lifecycle.recover_to_disabled()},
                    separators=(",", ":"),
                )
            )
    except LifecycleError as error:
        print(f"omarchy-privilege-lifecycle: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Canonical root-upgrade records and verified native receipt loading."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_RECORD_BYTES: Final = 16 * 1024
MAX_INVENTORY_BYTES: Final = 1_000_000
MAX_EPOCH: Final = 9_223_372_036_854_775_806
MAX_ADVANCES: Final = 16
MAX_PID: Final = 2_147_483_647
MAX_U32: Final = (1 << 32) - 1
MAX_U64: Final = (1 << 64) - 1
NATIVE_RECEIPT_ROOT: Final = Path("/var/lib/omarchy-privilege/upgrades")
_HEX_RE: Final = re.compile(r"[0-9a-f]{64}\Z")
_BUS_OWNER_RE: Final = re.compile(r":[1-9][0-9]*\.(?:0|[1-9][0-9]*)\Z")
_PLAN_FIELDS: Final = (
    "version",
    "machine",
    "candidate_sha256",
    "legacy_inventory_sha256",
    "boot_sha256",
    "nonce",
    "old_policy_sha256",
    "old_public_sha256",
    "old_profile_sha256",
    "old_epoch",
    "target_generation",
    "identity_manifest_sha256",
    "backup_manifest_sha256",
    "target_manifest_sha256",
    "old_broker_pid",
    "old_broker_start",
    "old_seat_pid",
    "old_seat_start",
    "old_authority_pid",
    "old_authority_start",
    "old_authority_bus_owner",
    "old_authority_namespace_device",
    "old_authority_namespace_inode",
)
_RECEIPT_FIELDS: Final = (
    "version",
    "operation",
    "machine",
    "plan_sha256",
    "candidate_sha256",
    "nonce",
    "boot_sha256",
    "before_epoch",
    "after_epoch",
    "policy_generation",
    "proof_kind",
    "reconciliation",
    "active_committed_jobs",
    "evidence_sha256",
)
_OPERATIONS: Final = frozenset(
    {"inspect", "close", "advance", "cold", "retire", "reconcile"}
)
_PROOF_KINDS: Final = frozenset(
    {
        "inventory",
        "modern_settlement",
        "legacy_closure",
        "epoch_transition",
        "legacy_adoption",
        "historical_retirement",
        "reconciliation",
    }
)
_RECONCILIATIONS: Final = frozenset(
    {"not_applicable", "old_closed", "old_active", "prepared", "acknowledged"}
)
TARGET_ARTIFACT_ROLES: Final = (
    "administrator_enrollment",
    "policy_enrollment",
    "policy_image",
    "policy_manifest",
    "policy_review",
    "public_enrollment",
    "root_policy",
    "seat_inbox_configuration",
)
_RELEASE_RE: Final = re.compile(r"[0-9a-f]{7,40}\Z")

# This mirror intentionally contains only installed runtime artifacts.  The root catalogue owner
# supplies the same set to the isolated zipapp; staging-only preparers are not inventory entries.
RUNTIME_DESTINATIONS: Final = {
    "helper_broker_sign": "/usr/libexec/omarchy-privilege/privilege-broker-sign",
    "helper_manifest": "/usr/lib/omarchy-privilege/manifest.json",
    "helper_sign": "/usr/libexec/omarchy-privilege/privilege-sign",
    "helper_verify": "/usr/libexec/omarchy-privilege/privilege-verify",
    "native_activation_begin": "/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin",
    "native_admission_handoff": "/usr/libexec/omarchy-privilege/privilege-admission-handoff",
    "native_broker": "/usr/libexec/omarchy-privilege/privilege-broker",
    "native_invocation_inspector": "/usr/libexec/omarchy-privilege/privilege-invocation-inspect",
    "native_maintenance_settle": "/usr/libexec/omarchy-privilege/privilege-maintenance-settle",
    "native_policy_checker": "/usr/libexec/omarchy-privilege/privilege-policy-check",
    "native_protocol": "/usr/share/omarchy-privilege/protocol-v2.json",
    "native_reactivation_quiesce": "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce",
    "native_recovery_client": "/usr/bin/privilege-recover",
    "native_recovery_service": "/usr/libexec/omarchy-privilege/privilege-recovery-service",
    "native_seat_inbox_controller": "/usr/libexec/omarchy-privilege/privilege-seat-inbox-controller",
    "native_seat_inbox_relay": "/usr/libexec/omarchy-privilege/privilege-seat-inbox-relay",
    "native_upgrade_guard": "/usr/libexec/omarchy-privilege/privilege-upgrade-guard",
    "policy_image_preparer": "/usr/libexec/omarchy-privilege/policy-image-preparer",
    "policy_transition": "/usr/lib/omarchy-privilege/policy-transition",
    "privilege_popup_reply": "/usr/libexec/omarchy-privilege/privilege-popup-reply",
    "privilege_popup_verify": "/usr/libexec/omarchy-privilege/privilege-popup-verify",
    "root_boot_guard_unit": "/usr/lib/systemd/system/omarchy-privilege-boot-disable.service",
    "root_broker_control": "/usr/libexec/omarchy-privilege/broker-control.py",
    "root_broker_relay": "/usr/libexec/omarchy-privilege/privilege-broker-relay",
    "root_broker_unit": "/usr/lib/systemd/system/omarchy-privilege-broker.service",
    "root_inbox_approval_helper": "/usr/libexec/omarchy-privilege/privilege-inbox-approval",
    "root_lifecycle_executor": "/usr/libexec/omarchy-privilege/install-root.py",
    "root_recovery_policy": "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy",
    "root_recovery_socket": "/usr/lib/systemd/system/omarchy-privilege-recovery.socket",
    "root_recovery_unit": "/usr/lib/systemd/system/omarchy-privilege-recovery.service",
    "root_boot_refresh_unit": "/usr/lib/systemd/system/omarchy-privilege-boot-refresh.service",
    "root_refresh_socket": "/usr/lib/systemd/system/omarchy-privilege-refresh.socket",
    "root_refresh_unit": "/usr/lib/systemd/system/omarchy-privilege-refresh@.service",
    "root_runtime_lifecycle": "/usr/libexec/omarchy-privilege/lifecycle.py",
    "root_scoped_relay": "/usr/libexec/omarchy-privilege/privilege-scoped-relay",
    "root_scoped_relay_launch": "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch",
    "root_seat_popup_service": "/usr/libexec/omarchy-privilege/privilege-seat-popup-service",
    "root_seat_unit": "/usr/lib/systemd/system/omarchy-privilege-seat.service",
    "root_upgrade_coordinator": "/usr/libexec/omarchy-privilege/upgrade.py",
}


class UpgradeRecordError(ValueError):
    """A record is not a canonical, trusted upgrade record."""


@dataclass(frozen=True, slots=True)
class UpgradePlan:
    """The fully bound plan that native code independently remeasures."""

    machine: str
    candidate_sha256: str
    legacy_inventory_sha256: str
    boot_sha256: str
    nonce: str
    old_policy_sha256: str
    old_public_sha256: str
    old_profile_sha256: str
    old_epoch: int
    target_generation: int
    identity_manifest_sha256: str
    backup_manifest_sha256: str
    target_manifest_sha256: str
    old_broker_pid: int
    old_broker_start: int
    old_seat_pid: int
    old_seat_start: int
    old_authority_pid: int
    old_authority_start: int
    old_authority_bus_owner: str
    old_authority_namespace_device: int
    old_authority_namespace_inode: int


@dataclass(frozen=True, slots=True)
class GuardReceipt:
    """An immutable native guard result; Python never constructs production success."""

    operation: str
    machine: str
    plan_sha256: str
    candidate_sha256: str
    nonce: str
    boot_sha256: str
    before_epoch: int
    after_epoch: int
    policy_generation: int
    proof_kind: str
    reconciliation: str
    active_committed_jobs: int
    evidence_sha256: str


@dataclass(frozen=True, slots=True)
class ArtifactInventoryEntry:
    """One complete observed runtime artifact entry."""

    role: str
    path: str
    presence: str
    uid: int
    gid: int
    mode: int
    sha256: str | None


@dataclass(frozen=True, slots=True)
class TargetManifest:
    """Fixed staged v3/profile/user inputs authorized by an upgrade plan."""

    machine: str
    target_generation: int
    artifacts: tuple[tuple[str, str], ...]
    user_release: str
    user_release_manifest_sha256: str


def _is_digest(value: str) -> bool:
    return _HEX_RE.fullmatch(value) is not None


def _require_digest(value: str, name: str) -> None:
    if not _is_digest(value):
        raise UpgradeRecordError(f"{name} must be 64 lowercase hexadecimal characters")


def require_digest(value: str, name: str) -> None:
    """Validate one fixed content-addressed identifier."""
    _require_digest(value, name)


def _require_machine(machine: str) -> None:
    if machine not in {"main", "laptop"}:
        raise UpgradeRecordError("machine must be main or laptop")


def require_machine(machine: str) -> None:
    """Validate one fixed participant name."""
    _require_machine(machine)


def _require_decimal(value: int, name: str, *, minimum: int, maximum: int) -> None:
    if not minimum <= value <= maximum:
        raise UpgradeRecordError(f"{name} is out of range")


def _parse_decimal(value: str, name: str, *, minimum: int, maximum: int) -> int:
    if not value or not value.isascii() or not value.isdecimal():
        raise UpgradeRecordError(f"{name} is not a canonical decimal")
    if len(value) > 1 and value.startswith("0"):
        raise UpgradeRecordError(f"{name} is not a canonical decimal")
    parsed = int(value)
    _require_decimal(parsed, name, minimum=minimum, maximum=maximum)
    return parsed


def parse_decimal(value: str, name: str, *, minimum: int, maximum: int) -> int:
    """Parse a bounded canonical decimal for a related record codec."""
    return _parse_decimal(value, name, minimum=minimum, maximum=maximum)


def _validate_plan(plan: UpgradePlan) -> None:
    _require_machine(plan.machine)
    for name in (
        "candidate_sha256",
        "legacy_inventory_sha256",
        "boot_sha256",
        "nonce",
        "old_policy_sha256",
        "old_public_sha256",
        "old_profile_sha256",
        "identity_manifest_sha256",
        "backup_manifest_sha256",
        "target_manifest_sha256",
    ):
        _require_digest(getattr(plan, name), name)
    _require_decimal(plan.old_epoch, "old_epoch", minimum=1, maximum=MAX_EPOCH)
    _require_decimal(
        plan.target_generation, "target_generation", minimum=1, maximum=MAX_EPOCH
    )
    if plan.target_generation < plan.old_epoch:
        raise UpgradeRecordError("target_generation cannot lower the epoch")
    if plan.target_generation - plan.old_epoch > MAX_ADVANCES:
        raise UpgradeRecordError(
            "target_generation requires more than sixteen advances"
        )
    _require_decimal(plan.old_broker_pid, "old_broker_pid", minimum=1, maximum=MAX_PID)
    _require_decimal(
        plan.old_broker_start, "old_broker_start", minimum=1, maximum=MAX_U64
    )
    _require_decimal(plan.old_seat_pid, "old_seat_pid", minimum=0, maximum=MAX_PID)
    _require_decimal(plan.old_seat_start, "old_seat_start", minimum=0, maximum=MAX_U64)
    if (plan.old_seat_pid == 0) != (plan.old_seat_start == 0):
        raise UpgradeRecordError("seat PID and start must both be zero or positive")
    _require_decimal(
        plan.old_authority_pid, "old_authority_pid", minimum=0, maximum=MAX_PID
    )
    _require_decimal(
        plan.old_authority_start, "old_authority_start", minimum=0, maximum=MAX_U64
    )
    _require_decimal(
        plan.old_authority_namespace_device,
        "old_authority_namespace_device",
        minimum=0,
        maximum=MAX_U64,
    )
    _require_decimal(
        plan.old_authority_namespace_inode,
        "old_authority_namespace_inode",
        minimum=0,
        maximum=MAX_U64,
    )
    authority_values = (
        plan.old_authority_pid,
        plan.old_authority_start,
        plan.old_authority_namespace_device,
        plan.old_authority_namespace_inode,
    )
    if plan.old_authority_pid == 0:
        if authority_values != (0, 0, 0, 0) or plan.old_authority_bus_owner != "-":
            raise UpgradeRecordError(
                "absent authority fields must all be zero and owner must be -"
            )
    elif (
        any(value == 0 for value in authority_values)
        or len(plan.old_authority_bus_owner.encode("ascii", "strict")) > 128
        or _BUS_OWNER_RE.fullmatch(plan.old_authority_bus_owner) is None
    ):
        raise UpgradeRecordError("authority identity is invalid")


def encode_plan(plan: UpgradePlan) -> bytes:
    """Encode a plan with the exact cross-language field order."""
    _validate_plan(plan)
    values = (
        "1",
        plan.machine,
        plan.candidate_sha256,
        plan.legacy_inventory_sha256,
        plan.boot_sha256,
        plan.nonce,
        plan.old_policy_sha256,
        plan.old_public_sha256,
        plan.old_profile_sha256,
        str(plan.old_epoch),
        str(plan.target_generation),
        plan.identity_manifest_sha256,
        plan.backup_manifest_sha256,
        plan.target_manifest_sha256,
        str(plan.old_broker_pid),
        str(plan.old_broker_start),
        str(plan.old_seat_pid),
        str(plan.old_seat_start),
        str(plan.old_authority_pid),
        str(plan.old_authority_start),
        plan.old_authority_bus_owner,
        str(plan.old_authority_namespace_device),
        str(plan.old_authority_namespace_inode),
    )
    encoded = "".join(
        f"{name}={value}\n" for name, value in zip(_PLAN_FIELDS, values, strict=True)
    ).encode("ascii")
    if len(encoded) > MAX_RECORD_BYTES:
        raise UpgradeRecordError("plan exceeds the record bound")
    return encoded


def _decode_fields(
    data: bytes, fields: tuple[str, ...], record_name: str
) -> dict[str, str]:
    if not data or len(data) > MAX_RECORD_BYTES:
        raise UpgradeRecordError(f"{record_name} exceeds the record bound")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise UpgradeRecordError(f"{record_name} is not ASCII") from error
    if not text.endswith("\n"):
        raise UpgradeRecordError(f"{record_name} has no final newline")
    lines = text[:-1].split("\n")
    if len(lines) != len(fields):
        raise UpgradeRecordError(f"{record_name} has an invalid field count")
    values: dict[str, str] = {}
    for expected, line in zip(fields, lines, strict=True):
        name, separator, value = line.partition("=")
        if separator != "=" or name != expected or not value:
            raise UpgradeRecordError(f"{record_name} field order is invalid")
        values[name] = value
    return values


def decode_plan(data: bytes) -> UpgradePlan:
    """Decode only a complete, ordered, canonical upgrade plan."""
    values = _decode_fields(data, _PLAN_FIELDS, "plan")
    if values["version"] != "1":
        raise UpgradeRecordError("plan version is unsupported")
    plan = UpgradePlan(
        machine=values["machine"],
        candidate_sha256=values["candidate_sha256"],
        legacy_inventory_sha256=values["legacy_inventory_sha256"],
        boot_sha256=values["boot_sha256"],
        nonce=values["nonce"],
        old_policy_sha256=values["old_policy_sha256"],
        old_public_sha256=values["old_public_sha256"],
        old_profile_sha256=values["old_profile_sha256"],
        old_epoch=_parse_decimal(
            values["old_epoch"], "old_epoch", minimum=1, maximum=MAX_EPOCH
        ),
        target_generation=_parse_decimal(
            values["target_generation"],
            "target_generation",
            minimum=1,
            maximum=MAX_EPOCH,
        ),
        identity_manifest_sha256=values["identity_manifest_sha256"],
        backup_manifest_sha256=values["backup_manifest_sha256"],
        target_manifest_sha256=values["target_manifest_sha256"],
        old_broker_pid=_parse_decimal(
            values["old_broker_pid"], "old_broker_pid", minimum=1, maximum=MAX_PID
        ),
        old_broker_start=_parse_decimal(
            values["old_broker_start"], "old_broker_start", minimum=1, maximum=MAX_U64
        ),
        old_seat_pid=_parse_decimal(
            values["old_seat_pid"], "old_seat_pid", minimum=0, maximum=MAX_PID
        ),
        old_seat_start=_parse_decimal(
            values["old_seat_start"], "old_seat_start", minimum=0, maximum=MAX_U64
        ),
        old_authority_pid=_parse_decimal(
            values["old_authority_pid"], "old_authority_pid", minimum=0, maximum=MAX_PID
        ),
        old_authority_start=_parse_decimal(
            values["old_authority_start"],
            "old_authority_start",
            minimum=0,
            maximum=MAX_U64,
        ),
        old_authority_bus_owner=values["old_authority_bus_owner"],
        old_authority_namespace_device=_parse_decimal(
            values["old_authority_namespace_device"],
            "old_authority_namespace_device",
            minimum=0,
            maximum=MAX_U64,
        ),
        old_authority_namespace_inode=_parse_decimal(
            values["old_authority_namespace_inode"],
            "old_authority_namespace_inode",
            minimum=0,
            maximum=MAX_U64,
        ),
    )
    _validate_plan(plan)
    if encode_plan(plan) != data:
        raise UpgradeRecordError("plan is not canonical")
    return plan


def _validate_receipt(receipt: GuardReceipt) -> None:
    if receipt.operation not in _OPERATIONS:
        raise UpgradeRecordError("receipt operation is invalid")
    _require_machine(receipt.machine)
    for name in (
        "plan_sha256",
        "candidate_sha256",
        "nonce",
        "boot_sha256",
        "evidence_sha256",
    ):
        _require_digest(getattr(receipt, name), name)
    _require_decimal(receipt.before_epoch, "before_epoch", minimum=1, maximum=MAX_EPOCH)
    _require_decimal(receipt.after_epoch, "after_epoch", minimum=1, maximum=MAX_EPOCH)
    _require_decimal(
        receipt.policy_generation, "policy_generation", minimum=1, maximum=MAX_EPOCH
    )
    _require_decimal(
        receipt.active_committed_jobs,
        "active_committed_jobs",
        minimum=0,
        maximum=MAX_U32,
    )
    if receipt.proof_kind not in _PROOF_KINDS:
        raise UpgradeRecordError("receipt proof kind is invalid")
    if receipt.reconciliation not in _RECONCILIATIONS:
        raise UpgradeRecordError("receipt reconciliation is invalid")
    if receipt.operation != "reconcile" and receipt.reconciliation != "not_applicable":
        raise UpgradeRecordError("only reconcile may report reconciliation")
    if receipt.operation == "reconcile" and receipt.proof_kind != "reconciliation":
        raise UpgradeRecordError("reconcile requires reconciliation proof")
    if receipt.operation != "reconcile" and receipt.active_committed_jobs != 0:
        raise UpgradeRecordError("mutating receipt requires zero committed jobs")


def encode_guard_receipt(receipt: GuardReceipt) -> bytes:
    """Encode an immutable guard receipt; this is only a record codec."""
    _validate_receipt(receipt)
    values = (
        "1",
        receipt.operation,
        receipt.machine,
        receipt.plan_sha256,
        receipt.candidate_sha256,
        receipt.nonce,
        receipt.boot_sha256,
        str(receipt.before_epoch),
        str(receipt.after_epoch),
        str(receipt.policy_generation),
        receipt.proof_kind,
        receipt.reconciliation,
        str(receipt.active_committed_jobs),
        receipt.evidence_sha256,
    )
    encoded = "".join(
        f"{name}={value}\n" for name, value in zip(_RECEIPT_FIELDS, values, strict=True)
    ).encode("ascii")
    if len(encoded) > MAX_RECORD_BYTES:
        raise UpgradeRecordError("receipt exceeds the record bound")
    return encoded


def decode_guard_receipt(data: bytes) -> GuardReceipt:
    """Decode only a complete, ordered guard receipt."""
    values = _decode_fields(data, _RECEIPT_FIELDS, "receipt")
    if values["version"] != "1":
        raise UpgradeRecordError("receipt version is unsupported")
    receipt = GuardReceipt(
        operation=values["operation"],
        machine=values["machine"],
        plan_sha256=values["plan_sha256"],
        candidate_sha256=values["candidate_sha256"],
        nonce=values["nonce"],
        boot_sha256=values["boot_sha256"],
        before_epoch=_parse_decimal(
            values["before_epoch"], "before_epoch", minimum=1, maximum=MAX_EPOCH
        ),
        after_epoch=_parse_decimal(
            values["after_epoch"], "after_epoch", minimum=1, maximum=MAX_EPOCH
        ),
        policy_generation=_parse_decimal(
            values["policy_generation"],
            "policy_generation",
            minimum=1,
            maximum=MAX_EPOCH,
        ),
        proof_kind=values["proof_kind"],
        reconciliation=values["reconciliation"],
        active_committed_jobs=_parse_decimal(
            values["active_committed_jobs"],
            "active_committed_jobs",
            minimum=0,
            maximum=MAX_U32,
        ),
        evidence_sha256=values["evidence_sha256"],
    )
    _validate_receipt(receipt)
    if encode_guard_receipt(receipt) != data:
        raise UpgradeRecordError("receipt is not canonical")
    return receipt


def verify_receipt_binding(
    receipt: GuardReceipt, plan: UpgradePlan, plan_sha256: str
) -> None:
    """Require a receipt to bind every plan fact Python is allowed to compare."""
    _require_digest(plan_sha256, "plan_sha256")
    if (
        receipt.machine != plan.machine
        or receipt.plan_sha256 != plan_sha256
        or receipt.candidate_sha256 != plan.candidate_sha256
        or receipt.nonce != plan.nonce
        or receipt.boot_sha256 != plan.boot_sha256
    ):
        raise UpgradeRecordError("receipt binding does not match the plan")


def _read_regular(path: Path, *, maximum: int, required_uid: int | None) -> bytes:
    try:
        before = path.lstat()
    except OSError as error:
        raise UpgradeRecordError(f"record is unavailable: {path}") from error
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise UpgradeRecordError("record is not a regular single-link file")
    if stat.S_IMODE(before.st_mode) != 0o600:
        raise UpgradeRecordError("record does not have mode 0600")
    if required_uid is not None and before.st_uid != required_uid:
        raise UpgradeRecordError("record owner is not trusted")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise UpgradeRecordError(f"record cannot be opened safely: {path}") from error
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino, opened.st_size) != (
            before.st_dev,
            before.st_ino,
            before.st_size,
        ):
            raise UpgradeRecordError("record changed before opening")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if len(data) > maximum or after.st_size != len(data):
        raise UpgradeRecordError("record exceeds its bound or changed while reading")
    if (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size) != (
        opened.st_dev,
        opened.st_ino,
        opened.st_mtime_ns,
        opened.st_size,
    ):
        raise UpgradeRecordError("record changed while reading")
    return data


def read_regular(path: Path, *, maximum: int, required_uid: int | None) -> bytes:
    """Read a bounded no-follow private record after stable metadata checks."""
    return _read_regular(path, maximum=maximum, required_uid=required_uid)


class NativeReceiptStore:
    """Read only content-addressed, root-owned native receipt files."""

    def __init__(
        self, root: Path = NATIVE_RECEIPT_ROOT, *, required_uid: int | None = 0
    ) -> None:
        self._root: Path = root
        self._required_uid: int | None = required_uid

    def _safe_directory(self, directory: Path) -> None:
        try:
            relative = directory.relative_to(self._root)
        except ValueError as error:
            raise UpgradeRecordError(
                "native path escapes the fixed receipt root"
            ) from error
        current = self._root
        components = (None, *relative.parts)
        for component in components:
            if component is not None:
                current /= component
            try:
                metadata = current.lstat()
            except OSError as error:
                raise UpgradeRecordError(
                    "native receipt parent is unavailable"
                ) from error
            if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise UpgradeRecordError("native receipt parent is unsafe")
            if stat.S_IMODE(metadata.st_mode) != 0o700:
                raise UpgradeRecordError(
                    "native receipt parent does not have mode 0700"
                )
            if self._required_uid is not None and metadata.st_uid != self._required_uid:
                raise UpgradeRecordError("native receipt parent owner is not trusted")

    def read_receipt(
        self, plan: UpgradePlan, plan_sha256: str, receipt_sha256: str
    ) -> GuardReceipt:
        """Rehash receipt and opaque evidence before accepting its decoded facts."""
        _require_digest(plan_sha256, "plan_sha256")
        _require_digest(receipt_sha256, "receipt_sha256")
        native = self._root / plan_sha256 / "native"
        receipts = native / "receipts"
        evidence = native / "evidence"
        self._safe_directory(receipts)
        self._safe_directory(evidence)
        receipt_path = receipts / f"{receipt_sha256}.receipt"
        receipt_bytes = _read_regular(
            receipt_path, maximum=MAX_RECORD_BYTES, required_uid=self._required_uid
        )
        if hashlib.sha256(receipt_bytes).hexdigest() != receipt_sha256:
            raise UpgradeRecordError(
                "receipt digest does not match its content-addressed path"
            )
        receipt = decode_guard_receipt(receipt_bytes)
        verify_receipt_binding(receipt, plan, plan_sha256)
        evidence_path = evidence / f"{receipt.evidence_sha256}.evidence"
        evidence_bytes = _read_regular(
            evidence_path, maximum=MAX_INVENTORY_BYTES, required_uid=self._required_uid
        )
        if hashlib.sha256(evidence_bytes).hexdigest() != receipt.evidence_sha256:
            raise UpgradeRecordError(
                "evidence digest does not match its content-addressed path"
            )
        return receipt

    def read_current(
        self, plan: UpgradePlan, plan_sha256: str, operation: str
    ) -> tuple[str, GuardReceipt]:
        """Read one fixed native current pointer and the receipt it names."""
        if operation not in _OPERATIONS:
            raise UpgradeRecordError("current receipt operation is invalid")
        _require_digest(plan_sha256, "plan_sha256")
        current = self._root / plan_sha256 / "native" / "current"
        self._safe_directory(current)
        pointer = _read_regular(
            current / operation, maximum=80, required_uid=self._required_uid
        )
        if not pointer.startswith(b"receipt_sha256=") or not pointer.endswith(b"\n"):
            raise UpgradeRecordError("current receipt pointer is invalid")
        value = pointer[len(b"receipt_sha256=") : -1].decode("ascii", "strict")
        if len(pointer) != len(b"receipt_sha256=") + 64 + 1:
            raise UpgradeRecordError("current receipt pointer is invalid")
        receipt = self.read_receipt(plan, plan_sha256, value)
        if receipt.operation != operation:
            raise UpgradeRecordError("current receipt points to another operation")
        return value, receipt


def _hash_open_file(path: Path, *, required_uid: int) -> tuple[os.stat_result, str]:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise UpgradeRecordError(f"artifact cannot be opened safely: {path}") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise UpgradeRecordError("artifact is not a regular single-link file")
        if metadata.st_uid != required_uid:
            raise UpgradeRecordError("artifact is not root-owned")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 65_536)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (metadata.st_dev, metadata.st_ino, metadata.st_mtime_ns, metadata.st_size) != (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_size,
    ):
        raise UpgradeRecordError("artifact changed while reading")
    return metadata, digest.hexdigest()


def capture_inventory(
    candidate_sha256: str,
    machine: str,
    *,
    root: Path = Path("/"),
    required_uid: int = 0,
) -> bytes:
    """Capture, but never approve or activate, the complete runtime inventory."""
    _require_digest(candidate_sha256, "candidate_sha256")
    _require_machine(machine)
    entries: list[ArtifactInventoryEntry] = []
    for role, destination in sorted(RUNTIME_DESTINATIONS.items()):
        path = root / destination.removeprefix("/")
        try:
            metadata, digest = _hash_open_file(path, required_uid=required_uid)
        except FileNotFoundError:
            entries.append(
                ArtifactInventoryEntry(role, destination, "absent", 0, 0, 0, None)
            )
        else:
            entries.append(
                ArtifactInventoryEntry(
                    role,
                    destination,
                    "present",
                    metadata.st_uid,
                    metadata.st_gid,
                    stat.S_IMODE(metadata.st_mode),
                    digest,
                )
            )
    encoded = b"version=1\n" + b"".join(
        (
            f"artifact={entry.role}|{entry.path}|{entry.presence}|{entry.uid}|{entry.gid}|"
            f"{entry.mode:04o}|{entry.sha256 if entry.sha256 is not None else '-'}\n"
        ).encode("ascii")
        for entry in entries
    )
    if len(encoded) > MAX_INVENTORY_BYTES:
        raise UpgradeRecordError("inventory exceeds the record bound")
    return encoded


def decode_inventory(data: bytes) -> tuple[ArtifactInventoryEntry, ...]:
    """Decode only the complete role-sorted inventory bound to this runtime catalogue."""
    if not data or len(data) > MAX_INVENTORY_BYTES:
        raise UpgradeRecordError("inventory exceeds the record bound")
    try:
        lines = data.decode("ascii").splitlines(keepends=True)
    except UnicodeDecodeError as error:
        raise UpgradeRecordError("inventory is not ASCII") from error
    expected_roles = tuple(sorted(RUNTIME_DESTINATIONS.items()))
    if len(lines) != len(expected_roles) + 1 or lines[0] != "version=1\n":
        raise UpgradeRecordError("inventory does not contain every runtime role")
    entries: list[ArtifactInventoryEntry] = []
    for line, (role, path) in zip(lines[1:], expected_roles, strict=True):
        if not line.endswith("\n") or not line.startswith("artifact="):
            raise UpgradeRecordError("inventory artifact is malformed")
        fields = line[len("artifact=") : -1].split("|")
        if len(fields) != 7 or fields[0] != role or fields[1] != path:
            raise UpgradeRecordError("inventory artifact role or path is invalid")
        presence, uid_text, gid_text, mode_text, digest = fields[2:]
        uid = _parse_decimal(uid_text, "inventory uid", minimum=0, maximum=MAX_U32)
        gid = _parse_decimal(gid_text, "inventory gid", minimum=0, maximum=MAX_U32)
        if (
            len(mode_text) != 4
            or not mode_text.startswith("0")
            or any(character not in "01234567" for character in mode_text)
        ):
            raise UpgradeRecordError("inventory mode is invalid")
        mode = int(mode_text, 8)
        if presence == "absent":
            if (uid, gid, mode, digest) != (0, 0, 0, "-"):
                raise UpgradeRecordError("absent inventory artifact has metadata")
            entries.append(
                ArtifactInventoryEntry(role, path, presence, uid, gid, mode, None)
            )
        elif presence == "present":
            _require_digest(digest, "inventory sha256")
            entries.append(
                ArtifactInventoryEntry(role, path, presence, uid, gid, mode, digest)
            )
        else:
            raise UpgradeRecordError("inventory presence is invalid")
    if (
        b"".join(
            (
                f"artifact={entry.role}|{entry.path}|{entry.presence}|{entry.uid}|{entry.gid}|"
                f"{entry.mode:04o}|{entry.sha256 if entry.sha256 is not None else '-'}\n"
            ).encode("ascii")
            for entry in entries
        )
        != data[len(b"version=1\n") :]
    ):
        raise UpgradeRecordError("inventory is not canonical")
    return tuple(entries)


def decode_target_manifest(data: bytes) -> TargetManifest:
    """Decode the ordered target manifest without accepting extra inputs or paths."""
    if not data or len(data) > MAX_RECORD_BYTES:
        raise UpgradeRecordError("target manifest exceeds the record bound")
    try:
        lines = data.decode("ascii").splitlines(keepends=True)
    except UnicodeDecodeError as error:
        raise UpgradeRecordError("target manifest is not ASCII") from error
    expected_count = 3 + len(TARGET_ARTIFACT_ROLES) + 2
    if len(lines) != expected_count or any(not line.endswith("\n") for line in lines):
        raise UpgradeRecordError("target manifest field count is invalid")
    headers = ("version", "machine", "target_generation")
    values: dict[str, str] = {}
    for name, line in zip(headers, lines[: len(headers)], strict=True):
        key, separator, value = line[:-1].partition("=")
        if key != name or separator != "=" or not value:
            raise UpgradeRecordError("target manifest header order is invalid")
        values[key] = value
    if values["version"] != "1":
        raise UpgradeRecordError("target manifest version is unsupported")
    _require_machine(values["machine"])
    generation = _parse_decimal(
        values["target_generation"], "target_generation", minimum=1, maximum=MAX_EPOCH
    )
    artifacts: list[tuple[str, str]] = []
    start = len(headers)
    for role, line in zip(
        TARGET_ARTIFACT_ROLES,
        lines[start : start + len(TARGET_ARTIFACT_ROLES)],
        strict=True,
    ):
        key, separator, value = line[:-1].partition("=")
        parts = value.split("|")
        if key != "artifact" or separator != "=" or len(parts) != 2 or parts[0] != role:
            raise UpgradeRecordError("target manifest artifact order is invalid")
        _require_digest(parts[1], "target manifest artifact sha256")
        artifacts.append((role, parts[1]))
    release_line = lines[-2][:-1].partition("=")
    release_manifest_line = lines[-1][:-1].partition("=")
    if (
        release_line[0] != "user_release"
        or release_line[1] != "="
        or _RELEASE_RE.fullmatch(release_line[2]) is None
    ):
        raise UpgradeRecordError("target manifest user release is invalid")
    if (
        release_manifest_line[0] != "user_release_manifest_sha256"
        or release_manifest_line[1] != "="
    ):
        raise UpgradeRecordError("target manifest user release manifest is invalid")
    _require_digest(release_manifest_line[2], "user_release_manifest_sha256")
    return TargetManifest(
        machine=values["machine"],
        target_generation=generation,
        artifacts=tuple(artifacts),
        user_release=release_line[2],
        user_release_manifest_sha256=release_manifest_line[2],
    )

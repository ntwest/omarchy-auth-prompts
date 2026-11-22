#!/usr/bin/python3 -I
"""Stage pinned candidates and install the initial root privilege service."""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Literal, Protocol, override

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence
    from typing import TypeIs

_ROOT: Final = Path("/var/lib/omarchy-privilege-staging")
type RuntimeLifecycleOperation = Literal[
    "reactivate",
    "maintenance",
    "disable",
    "rollback",
    "recover-to-disabled",
    "boot-guard",
    "rebind",
    "quiesce",
    "sync-target-generations",
]
_RUNTIME_OPERATIONS: Final[Mapping[str, RuntimeLifecycleOperation]] = MappingProxyType(
    {
        "activate-profile": "reactivate",
        "reactivate": "reactivate",
        "maintenance": "maintenance",
        "disable": "disable",
        "rollback": "rollback",
        "recover-to-disabled": "recover-to-disabled",
        "boot-guard": "boot-guard",
        "rebind": "rebind",
    }
)
_LIFECYCLE: Final = tuple(_RUNTIME_OPERATIONS)
_MAX_ARTIFACT_BYTES: Final = 64 * 1024 * 1024
_MAX_MANIFEST_BYTES: Final = 1_000_000
_MAX_U64: Final = (1 << 64) - 1
_USER_PAYLOAD_PREFIX: Final = (
    "/home/ntw/.local/share/omarchy-auth-prompts/releases/<release>/"
)
_DIRECTORY_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
_REGULAR_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_MACHINE_HOSTNAMES: Final = {
    "main": "omarchy-main",
    "laptop": "omarchy-legion-laptop",
    "basement": "omarchy-basement",
    "asus": "omarchy-asus-l203m",
}
type EnrollmentMachine = Literal["main", "laptop", "basement", "asus"]
_PLAN_FILES: Final = (
    "public-enrollment-v2.json",
    "administrator-enrollment-v1",
    "root-policy-v1.json",
    "seat-inbox-v1.json",
    "owner-0406",
    "owner-0407",
    "owner-0408",
)
_RUNTIME_DESTINATIONS: Final = {
    "root_upgrade_coordinator": "/usr/libexec/omarchy-privilege/upgrade.py",
    "native_upgrade_guard": "/usr/libexec/omarchy-privilege/privilege-upgrade-guard",
    "native_maintenance_settle": "/usr/libexec/omarchy-privilege/privilege-maintenance-settle",
    "native_reactivation_quiesce": "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce",
    "helper_verify": "/usr/libexec/omarchy-privilege/privilege-verify",
    "helper_manifest": "/usr/lib/omarchy-privilege/manifest.json",
    "helper_sign": "/usr/libexec/omarchy-privilege/privilege-sign",
    "helper_broker_sign": "/usr/libexec/omarchy-privilege/privilege-broker-sign",
    "native_broker": "/usr/libexec/omarchy-privilege/privilege-broker",
    "native_seat_inbox_controller": "/usr/libexec/omarchy-privilege/privilege-seat-inbox-controller",
    "native_seat_inbox_relay": "/usr/libexec/omarchy-privilege/privilege-seat-inbox-relay",
    "native_recovery_service": "/usr/libexec/omarchy-privilege/privilege-recovery-service",
    "native_recovery_client": "/usr/bin/privilege-recover",
    "native_activation_begin": (
        "/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin"
    ),
    "native_admission_handoff": (
        "/usr/libexec/omarchy-privilege/privilege-admission-handoff"
    ),
    "native_protocol": "/usr/share/omarchy-privilege/protocol-v2.json",
    "root_scoped_relay": "/usr/libexec/omarchy-privilege/privilege-scoped-relay",
    "root_scoped_relay_launch": "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch",
    "root_broker_relay": "/usr/libexec/omarchy-privilege/privilege-broker-relay",
    "root_inbox_approval_helper": "/usr/libexec/omarchy-privilege/privilege-inbox-approval",
    "policy_image_preparer": "/usr/libexec/omarchy-privilege/policy-image-preparer",
    "native_invocation_inspector": "/usr/libexec/omarchy-privilege/privilege-invocation-inspect",
    "native_policy_checker": "/usr/libexec/omarchy-privilege/privilege-policy-check",
    "root_lifecycle_executor": "/usr/libexec/omarchy-privilege/install-root.py",
    "root_broker_control": "/usr/libexec/omarchy-privilege/broker-control.py",
    "root_runtime_lifecycle": "/usr/libexec/omarchy-privilege/lifecycle.py",
    "root_broker_unit": "/usr/lib/systemd/system/omarchy-privilege-broker.service",
    "root_seat_unit": "/usr/lib/systemd/system/omarchy-privilege-seat.service",
    "root_boot_guard_unit": "/usr/lib/systemd/system/omarchy-privilege-boot-disable.service",
    "root_recovery_socket": "/usr/lib/systemd/system/omarchy-privilege-recovery.socket",
    "root_recovery_unit": "/usr/lib/systemd/system/omarchy-privilege-recovery.service",
    "root_recovery_policy": "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy",
    "root_boot_refresh_unit": "/usr/lib/systemd/system/omarchy-privilege-boot-refresh.service",
    "root_refresh_socket": "/usr/lib/systemd/system/omarchy-privilege-refresh.socket",
    "root_refresh_unit": "/usr/lib/systemd/system/omarchy-privilege-refresh@.service",
    "privilege_popup_verify": "/usr/libexec/omarchy-privilege/privilege-popup-verify",
    "privilege_popup_reply": "/usr/libexec/omarchy-privilege/privilege-popup-reply",
    "root_seat_popup_service": "/usr/libexec/omarchy-privilege/privilege-seat-popup-service",
    "policy_transition": "/usr/lib/omarchy-privilege/policy-transition",
}
_PLAN_DESTINATIONS: Final = {
    "public-enrollment-v2.json": "/etc/omarchy-privilege/public-enrollment-v2.json",
    "administrator-enrollment-v1": "/etc/omarchy-privilege/administrator-enrollment-v1",
    "root-policy-v1.json": "/etc/omarchy-privilege/root-policy-v1.json",
    "seat-inbox-v1.json": "/etc/omarchy-privilege/seat-inbox-v1.json",
}
_IDENTITY_DESTINATIONS: Final = (
    "/var/lib/omarchy-privilege/identity/target-broker-ed25519",
    "/var/lib/omarchy-privilege/identity/seat-broker-ed25519",
)
_POLICY_CHECKER_OUTPUT: Final = b"policy=verified\n"
_MAX_CHECKER_OUTPUT_BYTES: Final = 4096
_SYSTEMCTL: Final = Path("/usr/bin/systemctl")
_INSTALLED_MARKER: Final = Path("/etc/omarchy-privilege/installed")
_RECOVERY_SOCKET_UNIT: Final = "omarchy-privilege-recovery.socket"
_RECOVERY_SOCKET_UNIT_PATH: Final = Path(
    "/usr/lib/systemd/system/omarchy-privilege-recovery.socket"
)
_RECOVERY_SERVICE_UNIT_PATH: Final = Path(
    "/usr/lib/systemd/system/omarchy-privilege-recovery.service"
)
_RECOVERY_SERVICE_PATH: Final = Path(
    "/usr/libexec/omarchy-privilege/privilege-recovery-service"
)
_RECOVERY_POLICY_PATH: Final = Path(
    "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy"
)
_BOOT_REFRESH_UNIT: Final = "omarchy-privilege-boot-refresh.service"
_BOOT_REFRESH_UNIT_PATH: Final = Path(
    "/usr/lib/systemd/system/omarchy-privilege-boot-refresh.service"
)
_REFRESH_SOCKET_UNIT: Final = "omarchy-privilege-refresh.socket"
_REFRESH_SOCKET_UNIT_PATH: Final = Path(
    "/usr/lib/systemd/system/omarchy-privilege-refresh.socket"
)
_REFRESH_SERVICE_UNIT_PATH: Final = Path(
    "/usr/lib/systemd/system/omarchy-privilege-refresh@.service"
)
_SEAT_SERVICE_CONFIGURATION: Final = (
    b"admission_open_milliseconds=2000\nmaximum_reply_milliseconds=120000\n"
)


def runtime_roles() -> tuple[str, ...]:
    """Return the fixed root artifact roles required for initial enrollment."""
    return tuple(_RUNTIME_DESTINATIONS)


@dataclass(frozen=True, slots=True)
class _EnrollmentPlan:
    candidate_sha256: str
    profile_source_sha256: str
    profile_review_sha256: str
    public_enrollment_sha256: str
    administrator_enrollment_sha256: str
    root_policy_sha256: str
    seat_inbox_configuration_sha256: str
    bootstrap_private_key_sha256: str
    owner_handles_sha256: Mapping[str, str]


class RootPreparationError(ValueError):
    """A candidate cannot be checked or staged safely."""


def _required_sha256(value: object) -> str:
    if not _is_sha256(value):
        raise RootPreparationError("enrollment plan SHA-256 is invalid")
    return value


def _read_path_regular(path: Path, maximum: int, *, label: str) -> bytes:
    try:
        descriptor = os.open(path, _REGULAR_FLAGS)
    except OSError as error:
        raise RootPreparationError(f"{label} is unavailable") from error
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_size > maximum:
            raise RootPreparationError(f"{label} is unsafe")
        return _read_limited(descriptor, maximum, label=label)
    finally:
        os.close(descriptor)


def _read_enrollment_plan(
    root: Path, expected: str, machine: EnrollmentMachine
) -> _EnrollmentPlan:
    if not _is_sha256(expected):
        raise RootPreparationError("enrollment plan SHA-256 is invalid")
    directory = root / "enrollment" / machine / expected
    contents = _read_path_regular(
        directory / "plan.json", _MAX_MANIFEST_BYTES, label="enrollment plan"
    )
    if hashlib.sha256(contents).hexdigest() != expected:
        raise RootPreparationError("enrollment plan SHA-256 differs")
    try:
        value: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RootPreparationError("enrollment plan is invalid") from error
    required = {
        "version",
        "operation",
        "candidate_sha256",
        "profile_source_sha256",
        "profile_review_sha256",
        "public_enrollment_sha256",
        "administrator_enrollment_sha256",
        "root_policy_sha256",
        "seat_inbox_configuration_sha256",
        "bootstrap_private_key_sha256",
        "owner_handles",
    }
    if (
        not _is_object(value)
        or set(value) != required
        or type(value.get("version")) is not int
        or value.get("version") != 1
        or value.get("operation") != "initial-enrollment"
    ):
        raise RootPreparationError("enrollment plan is invalid")
    owner_handles = value.get("owner_handles")
    if not _is_object(owner_handles) or set(owner_handles) not in (
        {"0406", "0407"},
        {"0406", "0407", "0408"},
    ):
        raise RootPreparationError("enrollment owner handles are invalid")
    candidate = value.get("candidate_sha256")
    profile_source = value.get("profile_source_sha256")
    profile_review = value.get("profile_review_sha256")
    public_enrollment = value.get("public_enrollment_sha256")
    administrator_enrollment = value.get("administrator_enrollment_sha256")
    root_policy = value.get("root_policy_sha256")
    seat_inbox_configuration = value.get("seat_inbox_configuration_sha256")
    bootstrap_private_key = value.get("bootstrap_private_key_sha256")
    handle_digests = {
        label: _required_sha256(owner_handles[label])
        for label in sorted(owner_handles)
    }
    plan = _EnrollmentPlan(
        candidate_sha256=_required_sha256(candidate),
        profile_source_sha256=_required_sha256(profile_source),
        profile_review_sha256=_required_sha256(profile_review),
        public_enrollment_sha256=_required_sha256(public_enrollment),
        administrator_enrollment_sha256=_required_sha256(administrator_enrollment),
        root_policy_sha256=_required_sha256(root_policy),
        seat_inbox_configuration_sha256=_required_sha256(seat_inbox_configuration),
        bootstrap_private_key_sha256=_required_sha256(bootstrap_private_key),
        owner_handles_sha256=handle_digests,
    )
    expected_files = {
        "public-enrollment-v2.json": plan.public_enrollment_sha256,
        "administrator-enrollment-v1": plan.administrator_enrollment_sha256,
        "root-policy-v1.json": plan.root_policy_sha256,
        "seat-inbox-v1.json": plan.seat_inbox_configuration_sha256,
        **{
            f"owner-{label}": digest
            for label, digest in plan.owner_handles_sha256.items()
        },
    }
    for name, digest in expected_files.items():
        if (
            hashlib.sha256(
                _read_path_regular(
                    directory / name, _MAX_ARTIFACT_BYTES, label="enrollment input"
                )
            ).hexdigest()
            != digest
        ):
            raise RootPreparationError("enrollment input SHA-256 differs")
    return plan


def preflight_enrollment(
    candidate_sha256: str,
    plan_sha256: str,
    *,
    machine: EnrollmentMachine = "main",
    root_path: Path = _ROOT,
) -> _EnrollmentPlan:
    """Validate fixed initial-enrollment inputs without changing host state."""
    plan = _read_enrollment_plan(root_path, plan_sha256, machine)
    if plan.candidate_sha256 != candidate_sha256:
        raise RootPreparationError("enrollment plan candidate differs")
    profile = (
        root_path
        / "profiles"
        / machine
        / (f"{plan.profile_source_sha256}-{plan.profile_review_sha256}")
        / "manifest.json"
    )
    _read_path_regular(profile, _MAX_MANIFEST_BYTES, label="staged profile")
    key = root_path / "bootstrap" / machine / "broker_ed25519"
    if not key.exists():
        key = root_path / "bootstrap" / machine / "key"
    if (
        hashlib.sha256(
            _read_path_regular(key, _MAX_ARTIFACT_BYTES, label="bootstrap key")
        ).hexdigest()
        != plan.bootstrap_private_key_sha256
    ):
        raise RootPreparationError("bootstrap private key SHA-256 differs")
    return plan


def _destination(root: Path, absolute: str) -> Path:
    return root / absolute.removeprefix("/")


def _open_enrollment_directory(
    path: Path, *, required_uid: int, create_mode: int | None = None
) -> int:
    if not path.is_absolute():
        raise RootPreparationError("enrollment directory must be absolute")
    descriptor = os.open("/", _DIRECTORY_FLAGS)
    try:
        for index, component in enumerate(path.parts[1:]):
            final = index == len(path.parts) - 2
            mode = create_mode if final and create_mode is not None else 0o755
            created = False
            try:
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=descriptor)
            except FileNotFoundError:
                if create_mode is None:
                    raise
                os.mkdir(component, mode=mode, dir_fd=descriptor)
                created = True
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=descriptor)
            try:
                if created:
                    os.fchmod(child, mode)
                details = os.fstat(child)
                temporary_root = (
                    required_uid != 0
                    and path.parts[: index + 2] == ("/", "tmp")
                    and details.st_uid == 0
                    and bool(details.st_mode & stat.S_ISVTX)
                )
                if (
                    not stat.S_ISDIR(details.st_mode)
                    or details.st_uid not in {0, required_uid}
                    or (details.st_mode & 0o022 and not temporary_root)
                    or (
                        final
                        and create_mode is not None
                        and (
                            details.st_uid != required_uid
                            or stat.S_IMODE(details.st_mode) != create_mode
                        )
                    )
                ):
                    raise RootPreparationError("enrollment directory is unsafe")
                if created:
                    os.fsync(child)
                    os.fsync(descriptor)
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
        result = descriptor
        descriptor = -1
        return result
    except OSError as error:
        raise RootPreparationError("enrollment directory is unavailable") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _ensure_directory(path: Path, mode: int, required_uid: int) -> None:
    descriptor = _open_enrollment_directory(
        path, required_uid=required_uid, create_mode=mode
    )
    os.close(descriptor)


def _copy_pinned(source: Path, destination: Path, digest: str, mode: int) -> None:
    contents = _read_path_regular(
        source, _MAX_ARTIFACT_BYTES, label="enrollment source"
    )
    if hashlib.sha256(contents).hexdigest() != digest:
        raise RootPreparationError("enrollment source SHA-256 differs")
    _write_initial(destination, contents, mode)


def _write_initial(destination: Path, contents: bytes, mode: int) -> None:
    parent = _open_enrollment_directory(destination.parent, required_uid=os.getuid())
    descriptor = -1
    try:
        descriptor = os.open(
            destination.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
            dir_fd=parent,
        )
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=False) as output:
            output.write(contents)
            output.flush()
            os.fsync(descriptor)
        os.fsync(parent)
    except FileExistsError as error:
        raise RootPreparationError(
            "initial enrollment destination already exists"
        ) from error
    except OSError as error:
        raise RootPreparationError(
            "initial enrollment destination cannot be written"
        ) from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(parent)


def _require_root_regular(path: Path, *, mode: int, label: str) -> None:
    """Require one fixed installed file without following any component symlink."""
    parent = _open_enrollment_directory(path.parent, required_uid=0)
    descriptor = -1
    try:
        descriptor = os.open(path.name, _REGULAR_FLAGS, dir_fd=parent)
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != 0
            or stat.S_IMODE(details.st_mode) != mode
        ):
            raise RootPreparationError(f"{label} is unsafe")
    except OSError as error:
        raise RootPreparationError(f"{label} is unavailable") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(parent)


def validate_recovery_socket_installation() -> None:
    """Validate the marker and every fixed recovery artifact before systemd sees them."""
    if os.getuid() != 0 or os.geteuid() != 0:
        raise RootPreparationError(
            "recovery socket wiring requires real and effective UID 0"
        )
    _require_root_regular(_INSTALLED_MARKER, mode=0o644, label="installed marker")
    if (
        _read_path_regular(_INSTALLED_MARKER, 128, label="installed marker")
        != b"installed\n"
    ):
        raise RootPreparationError("installed marker is unsafe")
    for path, mode, label in (
        (_SYSTEMCTL, 0o755, "systemctl"),
        (_RECOVERY_SOCKET_UNIT_PATH, 0o644, "recovery socket unit"),
        (_RECOVERY_SERVICE_UNIT_PATH, 0o644, "recovery service unit"),
        (_RECOVERY_SERVICE_PATH, 0o755, "recovery service"),
        (_RECOVERY_POLICY_PATH, 0o644, "recovery policy"),
    ):
        _require_root_regular(path, mode=mode, label=label)


def _enable_recovery_socket() -> None:
    """Persist and start the fixed recovery listener without activating recovery itself."""
    validate_recovery_socket_installation()
    commands = (
        (str(_SYSTEMCTL), "daemon-reload"),
        (str(_SYSTEMCTL), "enable", "--now", _RECOVERY_SOCKET_UNIT),
        (str(_SYSTEMCTL), "is-enabled", "--quiet", _RECOVERY_SOCKET_UNIT),
        (str(_SYSTEMCTL), "is-active", "--quiet", _RECOVERY_SOCKET_UNIT),
    )
    for command in commands:
        try:
            completed = subprocess.run(
                command,
                check=False,
                env={},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RootPreparationError(
                "recovery socket wiring is unavailable"
            ) from error
        if completed.returncode != 0:
            raise RootPreparationError("recovery socket wiring failed")


def _document_object(contents: bytes, *, label: str) -> dict[str, object]:
    try:
        value: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RootPreparationError(f"{label} is invalid") from error
    if not _is_object(value):
        raise RootPreparationError(f"{label} is invalid")
    return value


def _exact_object(value: object, keys: set[str], *, label: str) -> dict[str, object]:
    if not _is_object(value) or set(value) != keys:
        raise RootPreparationError(f"{label} is invalid")
    return value


def _required_text(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise RootPreparationError(f"{label} is invalid")
    return value


def _required_sha_text(value: object, *, label: str) -> str:
    if not _is_sha256(value):
        raise RootPreparationError(f"{label} is invalid")
    return value


def _required_hex(value: object, length: int, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise RootPreparationError(f"{label} is invalid")
    return value


def _required_array(value: object, *, label: str) -> list[object]:
    if not _is_list(value) or not value:
        raise RootPreparationError(f"{label} is invalid")
    return value


def _machine_pins(public: dict[str, object], machine: str) -> dict[str, str]:
    if (
        type(public.get("version")) is not int
        or public.get("version") not in {2, 3}
        or public.get("local_machine") != machine
    ):
        raise RootPreparationError("public enrollment machine is invalid")
    pins: dict[str, str] = {}
    for item in _required_array(
        public.get("machines"), label="public enrollment machines"
    ):
        record = _exact_object(
            item,
            {"id", "label", "broker_public_key"},
            label="public enrollment machine",
        )
        machine_id = _required_text(record.get("id"), label="public enrollment machine")
        pin = _required_text(
            record.get("broker_public_key"), label="public enrollment machine"
        )
        try:
            raw = base64.b64decode(pin, validate=True)
        except ValueError as error:
            raise RootPreparationError(
                "public enrollment machine is invalid"
            ) from error
        if (
            base64.b64encode(raw).decode("ascii") != pin
            or len(raw) != 51
            or not raw.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
            or machine_id in pins
        ):
            raise RootPreparationError("public enrollment machine is invalid")
        pins[machine_id] = pin
    if machine not in pins:
        raise RootPreparationError("public enrollment local machine is missing")
    return pins


def _public_keys(public: dict[str, object]) -> dict[str, tuple[str, str]]:
    keys: dict[str, tuple[str, str]] = {}
    for item in _required_array(public.get("keys"), label="public enrollment keys"):
        record = _exact_object(
            item,
            {"fingerprint", "label", "public_key"},
            label="public enrollment key",
        )
        label = _required_text(record.get("label"), label="public enrollment key")
        fingerprint = _required_text(
            record.get("fingerprint"), label="public enrollment key"
        )
        public_key = _required_text(
            record.get("public_key"), label="public enrollment key"
        )
        if label not in {"0406", "0407", "0408"} or label in keys:
            raise RootPreparationError("public enrollment key is invalid")
        keys[label] = (fingerprint, public_key)
    if set(keys) not in ({"0406", "0407"}, {"0406", "0407", "0408"}):
        raise RootPreparationError("public enrollment keys are incomplete")
    return keys


def _ssh_ed25519_public_blob(value: str) -> str:
    fields = value.split(" ")
    if len(fields) != 2 or fields[0] != "ssh-ed25519":
        raise RootPreparationError("software broker public key is invalid")
    try:
        raw = base64.b64decode(fields[1], validate=True)
    except ValueError as error:
        raise RootPreparationError("software broker public key is invalid") from error
    if (
        len(raw) != 51
        or not raw.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
        or base64.b64encode(raw).decode("ascii") != fields[1]
    ):
        raise RootPreparationError("software broker public key is invalid")
    return fields[1]


def _ssh_public_key(path: Path) -> str:
    try:
        completed = subprocess.run(
            ("/usr/bin/ssh-keygen", "-y", "-f", str(path)),
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RootPreparationError("root key binding cannot be verified") from error
    if (
        completed.returncode != 0
        or len(completed.stdout) > _MAX_CHECKER_OUTPUT_BYTES
        or not completed.stdout.endswith(b"\n")
        or completed.stdout.count(b"\n") != 1
    ):
        raise RootPreparationError("root key binding cannot be verified")
    try:
        public_line = completed.stdout.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as error:
        raise RootPreparationError("root key binding cannot be verified") from error
    if "\r" in public_line:
        raise RootPreparationError("root key binding cannot be verified")
    fields = public_line.split(" ", maxsplit=2)
    if (
        len(fields) not in {2, 3}
        or not fields[0]
        or not fields[1]
        or (len(fields) == 3 and not fields[2])
    ):
        raise RootPreparationError("root key binding cannot be verified")
    try:
        key_blob = base64.b64decode(fields[1], validate=True)
    except ValueError as error:
        raise RootPreparationError("root key binding cannot be verified") from error
    if not key_blob or base64.b64encode(key_blob).decode("ascii") != fields[1]:
        raise RootPreparationError("root key binding cannot be verified")
    return f"{fields[0]} {fields[1]}"


def _validate_root_policy(
    policy: dict[str, object],
    *,
    public: dict[str, object],
    profile: dict[str, object],
    plan: _EnrollmentPlan,
    machine: str,
    bootstrap: Path,
    ssh_public_key: Callable[[Path], str],
) -> tuple[str, int]:
    public_version = public.get("version")
    if type(public_version) is not int:
        raise RootPreparationError("public enrollment is invalid")
    if public_version == 2:
        public_fields = {"version", "local_machine", "machines", "keys", "routes"}
    elif public_version == 3:
        public_fields = {
            "version",
            "local_machine",
            "policy_generation",
            "machines",
            "keys",
            "routes",
        }
    else:
        raise RootPreparationError("public enrollment is invalid")
    _exact_object(public, public_fields, label="public enrollment")
    expected = {
        "version",
        "boot_identity",
        "profile",
        "policy_generation",
        "limits",
        "routes",
        "displayed_keys",
    }
    _exact_object(policy, expected, label="root policy")
    policy_generation = policy.get("policy_generation")
    if (
        policy.get("version") != 1
        or type(policy_generation) is not int
        or policy_generation <= 0
        or policy_generation > _MAX_U64
        or (policy_generation != 1 and public_version != 3)
    ):
        raise RootPreparationError("root policy initial generation is invalid")
    if public_version == 3:
        public_generation = public.get("policy_generation")
        if (
            type(public_generation) is not int
            or not 0 < public_generation <= _MAX_U64
            or public_generation != policy_generation
        ):
            raise RootPreparationError("public enrollment generation is invalid")
    boot = _required_sha_text(policy.get("boot_identity"), label="root policy boot")
    if boot != _boot_sha256():
        raise RootPreparationError("root policy boot differs")
    pending = _exact_object(
        profile,
        {
            "state",
            "inventory_sha256",
            "source_tree_sha256",
            "review_sha256",
            "profile",
        },
        label="staged profile",
    )
    profile_record = _exact_object(
        pending.get("profile"),
        {
            "profile",
            "profile_id",
            "source_tree_sha256",
            "image_sha256",
            "verity_sha256",
        },
        label="staged profile",
    )
    profile_id = _required_text(
        profile_record.get("profile_id"), label="staged profile"
    )
    image_sha256 = _required_sha_text(
        profile_record.get("image_sha256"), label="staged profile"
    )
    _required_sha_text(profile_record.get("verity_sha256"), label="staged profile")
    if (
        pending.get("state") != "pending-activation"
        or pending.get("source_tree_sha256") != plan.profile_source_sha256
        or pending.get("review_sha256") != plan.profile_review_sha256
        or profile_record.get("profile") not in ("verified", "inspected")
        or profile_record.get("source_tree_sha256") != plan.profile_source_sha256
        or len(profile_id) != 128
        or any(character not in "0123456789abcdef" for character in profile_id)
        or policy.get("profile") != profile_id
    ):
        raise RootPreparationError("root policy profile differs")
    pins = _machine_pins(public, machine)
    public_keys = _public_keys(public)
    if _ssh_ed25519_public_blob(ssh_public_key(bootstrap)) != pins[machine]:
        raise RootPreparationError("bootstrap broker key differs from enrollment")
    displayed: dict[str, tuple[str, str]] = {}
    for item in _required_array(policy.get("displayed_keys"), label="root policy keys"):
        fields = {"label", "fingerprint", "public_key"}
        if _is_object(item) and "approval" in item:
            fields.add("approval")
        record = _exact_object(item, fields, label="root policy key")
        if record.get("approval", "pin") not in ("pin", "touch"):
            raise RootPreparationError("root policy key approval is invalid")
        label = _required_text(record.get("label"), label="root policy key")
        fingerprint = _required_text(record.get("fingerprint"), label="root policy key")
        public_key = _required_text(record.get("public_key"), label="root policy key")
        if label in displayed:
            raise RootPreparationError("root policy keys are duplicated")
        displayed[label] = (fingerprint, public_key)
    if displayed != public_keys:
        raise RootPreparationError("root policy keys differ from public enrollment")
    public_routes: dict[str, tuple[str, str, str, tuple[str, ...]]] = {}
    for item in _required_array(public.get("routes"), label="public enrollment routes"):
        record = _exact_object(
            item,
            {"route_id", "requester", "target", "seat", "selected_keys", "host"},
            label="public enrollment route",
        )
        route_id = _required_hex(
            record.get("route_id"), 32, label="public enrollment route"
        )
        selected = tuple(
            _required_text(value, label="public enrollment route")
            for value in _required_array(
                record.get("selected_keys"), label="public enrollment route"
            )
        )
        if len(selected) != len(set(selected)) or route_id in public_routes:
            raise RootPreparationError("public enrollment route is invalid")
        public_routes[route_id] = (
            _required_text(record.get("requester"), label="public enrollment route"),
            _required_text(record.get("target"), label="public enrollment route"),
            _required_text(record.get("seat"), label="public enrollment route"),
            selected,
        )
    seen_routes: set[str] = set()
    for item in _required_array(policy.get("routes"), label="root policy routes"):
        record = _exact_object(
            item,
            {
                "id",
                "requester",
                "target",
                "seat",
                "requester_broker",
                "target_broker",
                "seat_broker",
                "selected_key",
                "allowed_keys",
                "caller_uids",
                "administrator_uids",
                "route_seconds",
            },
            label="root policy route",
        )
        route_id = _required_hex(record.get("id"), 32, label="root policy route")
        public_route = public_routes.get(route_id)
        if route_id in seen_routes or public_route is None:
            raise RootPreparationError(
                "root policy route differs from public enrollment"
            )
        requester, target, seat, selected = public_route
        if (
            (record.get("requester"), record.get("target"), record.get("seat"))
            != (requester, target, seat)
            or record.get("requester_broker") != "ssh-ed25519 " + pins[requester]
            or record.get("target_broker") != "ssh-ed25519 " + pins[target]
            or record.get("seat_broker") != "ssh-ed25519 " + pins[seat]
            or record.get("selected_key") != public_keys["0407"][0]
            or record.get("allowed_keys") != list(selected)
            or record.get("caller_uids") != [1000]
            or record.get("administrator_uids") != [1000]
            or record.get("route_seconds") != 600
        ):
            raise RootPreparationError(
                "root policy route differs from public enrollment"
            )
        seen_routes.add(route_id)
    if set(public_routes) != seen_routes:
        raise RootPreparationError("root policy routes differ from public enrollment")
    return image_sha256, policy_generation


def _boot_sha256() -> str:
    return hashlib.sha256(
        _read_path_regular(
            Path("/proc/sys/kernel/random/boot_id"), 128, label="boot identity"
        )
    ).hexdigest()


def _run_policy_checker(path: Path, document: bytes) -> None:
    try:
        completed = subprocess.run(
            (str(path),),
            check=False,
            input=document,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RootPreparationError("native root policy check failed") from error
    if (
        completed.returncode != 0
        or len(completed.stdout) > _MAX_CHECKER_OUTPUT_BYTES
        or completed.stdout != _POLICY_CHECKER_OUTPUT
    ):
        raise RootPreparationError("native root policy check failed")


def _hash_regular(path: Path, *, label: str) -> str:
    try:
        descriptor = os.open(path, _REGULAR_FLAGS)
    except OSError as error:
        raise RootPreparationError(f"{label} is unavailable") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise RootPreparationError(f"{label} is unsafe")
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 65_536):
            digest.update(chunk)
        return digest.hexdigest()
    except OSError as error:
        raise RootPreparationError(f"{label} is unreadable") from error
    finally:
        os.close(descriptor)


def _link_profile(
    source: Path, policy: Path, manifest: bytes, image_sha256: str
) -> None:
    image = source / "policy.squashfs"
    try:
        details = image.lstat()
    except OSError as error:
        raise RootPreparationError("staged policy image is unavailable") from error
    if image.is_symlink() or not stat.S_ISREG(details.st_mode) or details.st_size == 0:
        raise RootPreparationError("staged policy image is unsafe")
    if _hash_regular(image, label="staged policy image") != image_sha256:
        raise RootPreparationError("staged policy image differs from profile")
    target = policy / "profile.squashfs"
    if target.exists() or target.is_symlink():
        raise RootPreparationError("initial enrollment destination already exists")
    try:
        os.link(image, target, follow_symlinks=False)
        descriptor = _open_enrollment_directory(policy, required_uid=os.getuid())
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RootPreparationError(
            "staged policy image cannot retain fs-verity"
        ) from error
    _write_initial(policy / "profile-manifest.json", manifest, 0o600)


def _profile_evidence(source: Path, plan: _EnrollmentPlan) -> tuple[bytes, bytes]:
    return _verified_evidence(
        source, plan.profile_source_sha256, plan.profile_review_sha256
    )


def _verified_evidence(
    source: Path, source_sha256: str, review_sha256: str
) -> tuple[bytes, bytes]:
    enrollment = _read_path_regular(
        source / "policy.enrollment", _MAX_MANIFEST_BYTES, label="policy enrollment"
    )
    review = _read_path_regular(
        source / "policy.review", _MAX_MANIFEST_BYTES, label="policy review"
    )
    if hashlib.sha256(review).hexdigest() != review_sha256:
        raise RootPreparationError("policy review differs from profile")
    try:
        lines = enrollment.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise RootPreparationError("policy enrollment is invalid") from error
    if (
        len(lines) < 4
        or lines[0] != "version=1"
        or lines[1] != "source_tree_sha256=" + source_sha256
        or lines[2] != "review_evidence_sha256=" + review_sha256
        or any(
            not line.startswith("mapping=") or len(line) == len("mapping=")
            for line in lines[3:]
        )
        or enrollment.count(b"\n") != len(lines)
    ):
        raise RootPreparationError("policy enrollment is invalid")
    return enrollment, review


def enroll(
    candidate_sha256: str,
    plan_sha256: str,
    *,
    staging_root: Path = _ROOT,
    destination_root: Path = Path("/"),
    required_uid: int = 0,
    effective_uid: int | None = None,
    ssh_public_key: Callable[[Path], str] | None = None,
    machine: EnrollmentMachine = "main",
    hostname: str | None = None,
) -> None:
    """Perform one no-overwrite initial enrollment while remaining in maintenance."""
    if (
        os.getuid() != required_uid
        or (os.geteuid() if effective_uid is None else effective_uid) != required_uid
    ):
        raise RootPreparationError(
            "initial enrollment requires real and effective UID 0"
        )
    staging_descriptor = _open_staging_root(staging_root, required_uid)
    directory: int | None = None
    try:
        if _MACHINE_HOSTNAMES.get(machine) != (
            os.uname().nodename if hostname is None else hostname
        ):
            raise RootPreparationError(
                "initial enrollment machine does not match hostname"
            )
        plan = preflight_enrollment(
            candidate_sha256, plan_sha256, machine=machine, root_path=staging_root
        )
        candidate = staging_root / candidate_sha256
        directory = _open_candidate_directory(candidate)
        manifest = _validate_candidate(directory, candidate_sha256)
        artifacts = {artifact.role: artifact for artifact in manifest.artifacts}
        if not set(_RUNTIME_DESTINATIONS).issubset(artifacts):
            raise RootPreparationError("candidate lacks required runtime artifacts")
        plan_directory = staging_root / "enrollment" / machine / plan_sha256
        administrator_bytes = _read_path_regular(
            plan_directory / "administrator-enrollment-v1",
            _MAX_MANIFEST_BYTES,
            label="administrator enrollment",
        )
        if administrator_bytes != b"version=1\nuid=1000\n":
            raise RootPreparationError(
                "administrator enrollment differs from root policy"
            )
        public_bytes = _read_path_regular(
            plan_directory / "public-enrollment-v2.json",
            _MAX_MANIFEST_BYTES,
            label="public enrollment",
        )
        policy_bytes = _read_path_regular(
            plan_directory / "root-policy-v1.json",
            _MAX_MANIFEST_BYTES,
            label="root policy",
        )
        profile_directory = (
            staging_root
            / "profiles"
            / machine
            / f"{plan.profile_source_sha256}-{plan.profile_review_sha256}"
        )
        profile_bytes = _read_path_regular(
            profile_directory / "manifest.json",
            _MAX_MANIFEST_BYTES,
            label="staged profile",
        )
        bootstrap = staging_root / "bootstrap" / machine / "broker_ed25519"
        if not bootstrap.exists():
            bootstrap = staging_root / "bootstrap" / machine / "key"
        public = _document_object(public_bytes, label="public enrollment")
        policy = _document_object(policy_bytes, label="root policy")
        profile = _document_object(profile_bytes, label="staged profile")
        enrollment_evidence, review_evidence = _profile_evidence(
            profile_directory, plan
        )
        derive_public = _ssh_public_key if ssh_public_key is None else ssh_public_key
        image_sha256, policy_generation = _validate_root_policy(
            policy,
            public=public,
            profile=profile,
            plan=plan,
            machine=machine,
            bootstrap=bootstrap,
            ssh_public_key=derive_public,
        )
        for label, expected in _public_keys(public).items():
            handle = plan_directory / f"owner-{label}"
            if derive_public(handle) != expected[1]:
                raise RootPreparationError("owner hardware key differs from enrollment")
        checker = artifacts.get("native_policy_checker")
        if checker is None:
            raise RootPreparationError("candidate lacks native policy checker")
        _run_policy_checker(candidate / checker.path, policy_bytes)
        etc = _destination(destination_root, "/etc/omarchy-privilege")
        state = _destination(destination_root, "/var/lib/omarchy-privilege")
        identity = state / "identity"
        policy_directory = state / "policy"
        handles = etc / "handles"
        _ensure_directory(etc, 0o755, required_uid)
        _ensure_directory(state, 0o755, required_uid)
        _ensure_directory(identity, 0o700, required_uid)
        _ensure_directory(policy_directory, 0o700, required_uid)
        _ensure_directory(state / "outcomes", 0o700, required_uid)
        _ensure_directory(state / "requester-submissions", 0o700, required_uid)
        _ensure_directory(state / "scopes", 0o700, required_uid)
        _ensure_directory(handles, 0o700, required_uid)
        mode = state / "mode"
        _write_initial(mode, b"maintenance\n", 0o644)
        _write_initial(
            state / "profile-epoch", f"{policy_generation}\n".encode(), 0o600
        )
        runtime = _destination(destination_root, "/run/omarchy-privilege")
        _ensure_directory(runtime, 0o700, required_uid)
        _write_initial(runtime / "authentication.lock", b"", 0o600)
        _copy_pinned(
            plan_directory / "root-policy-v1.json",
            etc / "root-policy-v1.json",
            plan.root_policy_sha256,
            0o600,
        )
        _copy_pinned(
            plan_directory / "seat-inbox-v1.json",
            etc / "seat-inbox-v1.json",
            plan.seat_inbox_configuration_sha256,
            0o600,
        )
        _copy_pinned(
            plan_directory / "administrator-enrollment-v1",
            etc / "administrator-enrollment-v1",
            plan.administrator_enrollment_sha256,
            0o600,
        )
        _copy_pinned(
            plan_directory / "public-enrollment-v2.json",
            etc / "public-enrollment-v2.json",
            plan.public_enrollment_sha256,
            0o644,
        )
        _write_initial(etc / "seat-service-v1.conf", _SEAT_SERVICE_CONFIGURATION, 0o600)
        _copy_pinned(
            bootstrap,
            identity / "target-broker-ed25519",
            plan.bootstrap_private_key_sha256,
            0o600,
        )
        _copy_pinned(
            bootstrap,
            identity / "seat-broker-ed25519",
            plan.bootstrap_private_key_sha256,
            0o600,
        )
        for role, destination in _RUNTIME_DESTINATIONS.items():
            artifact = artifacts[role]
            target = _destination(destination_root, destination)
            _ensure_directory(target.parent, 0o755, required_uid)
            _copy_pinned(
                candidate / artifact.path, target, artifact.sha256, artifact.mode
            )
        _link_profile(profile_directory, policy_directory, profile_bytes, image_sha256)
        _write_initial(
            policy_directory / "policy.enrollment", enrollment_evidence, 0o600
        )
        _write_initial(policy_directory / "policy.review", review_evidence, 0o600)
        for label, digest in plan.owner_handles_sha256.items():
            _copy_pinned(
                plan_directory / f"owner-{label}", handles / label, digest, 0o600
            )
        _copy_pinned(
            plan_directory / "plan.json",
            state / "enrollment-plan.json",
            plan_sha256,
            0o600,
        )
        _write_initial(etc / "installed", b"installed\n", 0o644)
    finally:
        if directory is not None:
            os.close(directory)
        os.close(staging_descriptor)


@dataclass(frozen=True, slots=True)
class _Artifact:
    """One validated source file copied into the inert staging tree."""

    role: str
    path: str
    sha256: str
    mode: int


@dataclass(frozen=True, slots=True)
class _Manifest:
    """Pinned bytes and the files declared by one candidate."""

    contents: bytes
    artifacts: tuple[_Artifact, ...]


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _is_sha256(value: object) -> TypeIs[str]:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _relative(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or "\0" in value
    ):
        raise RootPreparationError("candidate artifact path is invalid")
    path = Path(value)
    if ".." in path.parts:
        raise RootPreparationError("candidate artifact path escapes candidate")
    if str(path) != value or "//" in value:
        raise RootPreparationError("candidate artifact path is not canonical")
    return value


def _role(value: object) -> str:
    if not isinstance(value, str) or not value.isascii() or not value.isidentifier():
        raise RootPreparationError("candidate artifact role is invalid")
    return value


def _payload(value: object, owner: object) -> None:
    if not isinstance(value, str) or not value.startswith("/") or "\0" in value:
        raise RootPreparationError("candidate artifact payload is invalid")
    path = Path(value)
    if ".." in path.parts or str(path) != value or "//" in value:
        raise RootPreparationError("candidate artifact payload is invalid")
    if owner == "ntw" and not value.startswith(_USER_PAYLOAD_PREFIX):
        raise RootPreparationError("candidate user artifact payload is invalid")


def _decode_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RootPreparationError("candidate manifest contains duplicate keys")
        result[key] = value
    return result


def _read_limited(descriptor: int, maximum: int, *, label: str) -> bytes:
    chunks: list[bytes] = []
    size = 0
    try:
        while chunk := os.read(descriptor, 65_536):
            size += len(chunk)
            if size > maximum:
                raise RootPreparationError(f"{label} is too large")
            chunks.append(chunk)
    except OSError as error:
        raise RootPreparationError(f"{label} is unreadable") from error
    return b"".join(chunks)


def _open_candidate_directory(candidate: Path) -> int:
    if not candidate.is_absolute():
        raise RootPreparationError("candidate path is invalid")
    try:
        descriptor = os.open(candidate, _DIRECTORY_FLAGS)
    except OSError as error:
        raise RootPreparationError("candidate directory is unsafe") from error
    try:
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise RootPreparationError("candidate directory is unsafe")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _open_candidate_regular(directory: int, relative: str, maximum: int) -> int:
    current = os.dup(directory)
    try:
        parts = Path(relative).parts
        for component in parts[:-1]:
            try:
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=current)
            except OSError as error:
                raise RootPreparationError(
                    "candidate artifact path is unsafe"
                ) from error
            os.close(current)
            current = child
            if not stat.S_ISDIR(os.fstat(current).st_mode):
                raise RootPreparationError("candidate artifact path is unsafe")
        try:
            descriptor = os.open(parts[-1], _REGULAR_FLAGS, dir_fd=current)
        except OSError as error:
            raise RootPreparationError("candidate artifact path is unsafe") from error
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            os.close(descriptor)
            raise RootPreparationError("candidate artifact is unsafe")
        if details.st_size > maximum:
            os.close(descriptor)
            raise RootPreparationError("candidate artifact is too large")
        return descriptor
    finally:
        os.close(current)


def _read_manifest(directory: int, expected: str) -> _Manifest:
    if not _is_sha256(expected):
        raise RootPreparationError("manifest SHA-256 is invalid")
    descriptor = _open_candidate_regular(
        directory, "manifest.json", _MAX_MANIFEST_BYTES
    )
    try:
        contents = _read_limited(
            descriptor, _MAX_MANIFEST_BYTES, label="candidate manifest"
        )
    finally:
        os.close(descriptor)
    if hashlib.sha256(contents).hexdigest() != expected:
        raise RootPreparationError("candidate manifest SHA-256 differs")
    try:
        value: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RootPreparationError("candidate manifest is invalid") from error
    required = {
        "version",
        "state",
        "proof_provider",
        "artifacts",
        "unavailable_roles",
        "required_local_inputs",
    }
    if (
        not _is_object(value)
        or set(value) != required
        or value.get("version") != 1
        or value.get("state") != "inactive-unavailable"
        or value.get("proof_provider") is not False
    ):
        raise RootPreparationError("candidate is not an inactive factual inventory")
    unavailable = value.get("unavailable_roles")
    required_inputs = value.get("required_local_inputs")
    if (
        not _is_list(unavailable)
        or not _is_list(required_inputs)
        or not unavailable
        or not required_inputs
    ):
        raise RootPreparationError("candidate inactive requirements are invalid")
    unavailable_roles = [_role(role) for role in unavailable]
    if len(unavailable_roles) != len(set(unavailable_roles)):
        raise RootPreparationError("candidate unavailable roles are invalid")
    if any(not isinstance(item, str) or not item for item in required_inputs) or len(
        required_inputs
    ) != len(set(required_inputs)):
        raise RootPreparationError("candidate inactive requirements are invalid")
    records = value.get("artifacts")
    if not _is_object(records) or not records:
        raise RootPreparationError("candidate artifacts are invalid")
    paths: set[str] = set()
    artifacts: list[_Artifact] = []
    for role, record in records.items():
        _role(role)
        if role in unavailable_roles:
            raise RootPreparationError("candidate makes an unavailable role available")
        if not _is_object(record) or set(record) != {
            "path",
            "sha256",
            "payload",
            "owner",
            "mode",
        }:
            raise RootPreparationError("candidate artifact metadata is invalid")
        path = _relative(record.get("path"))
        digest = record.get("sha256")
        owner = record.get("owner")
        mode = record.get("mode")
        if (
            path in paths
            or not _is_sha256(digest)
            or owner not in {"root", "ntw"}
            or type(mode) is not int
            or mode not in {0o644, 0o755}
        ):
            raise RootPreparationError("candidate artifact metadata is invalid")
        _payload(record.get("payload"), owner)
        paths.add(path)
        artifacts.append(_Artifact(role=role, path=path, sha256=digest, mode=mode))
    return _Manifest(contents=contents, artifacts=tuple(artifacts))


def _validate_candidate_tree(directory: int, manifest: _Manifest) -> None:
    expected = {"manifest.json", *(artifact.path for artifact in manifest.artifacts)}
    observed: set[str] = set()

    def walk(parent: int, prefix: str) -> None:
        try:
            entries = list(os.scandir(parent))
        except OSError as error:
            raise RootPreparationError("candidate tree is unreadable") from error
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            try:
                details = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise RootPreparationError("candidate tree is unreadable") from error
            if stat.S_ISLNK(details.st_mode):
                raise RootPreparationError("candidate tree contains a symbolic link")
            if stat.S_ISDIR(details.st_mode):
                try:
                    child = os.open(entry.name, _DIRECTORY_FLAGS, dir_fd=parent)
                except OSError as error:
                    raise RootPreparationError(
                        "candidate artifact path is unsafe"
                    ) from error
                try:
                    walk(child, relative)
                finally:
                    os.close(child)
                continue
            if not stat.S_ISREG(details.st_mode):
                raise RootPreparationError("candidate tree contains an unsafe entry")
            if relative == ".nobackup":
                if details.st_size != 0:
                    raise RootPreparationError("candidate backup marker must be empty")
                continue
            observed.add(relative)

    walk(directory, "")
    if observed != expected:
        raise RootPreparationError("candidate tree has missing or extra files")


def _hash_candidate_artifact(directory: int, artifact: _Artifact) -> str:
    descriptor = _open_candidate_regular(directory, artifact.path, _MAX_ARTIFACT_BYTES)
    try:
        contents = _read_limited(
            descriptor, _MAX_ARTIFACT_BYTES, label="candidate artifact"
        )
    finally:
        os.close(descriptor)
    return hashlib.sha256(contents).hexdigest()


def _validate_candidate(directory: int, manifest_sha256: str) -> _Manifest:
    manifest = _read_manifest(directory, manifest_sha256)
    _validate_candidate_tree(directory, manifest)
    for artifact in manifest.artifacts:
        if _hash_candidate_artifact(directory, artifact) != artifact.sha256:
            raise RootPreparationError(
                f"candidate artifact SHA-256 differs: {artifact.role}"
            )
    return manifest


def check(candidate: Path, manifest_sha256: str) -> None:
    """Validate one exact candidate without writing to it or the host."""
    directory = _open_candidate_directory(candidate)
    try:
        _validate_candidate(directory, manifest_sha256)
    finally:
        os.close(directory)


def _open_staging_root(destination_root: Path, required_uid: int) -> int:
    if not destination_root.is_absolute():
        raise RootPreparationError("root staging directory is invalid")
    try:
        for directory in (destination_root.parent, destination_root):
            details = directory.lstat()
            if (
                not stat.S_ISDIR(details.st_mode)
                or directory.is_symlink()
                or details.st_uid != required_uid
                or stat.S_IMODE(details.st_mode) & 0o022
            ):
                raise RootPreparationError("root staging ancestor is unsafe")
        descriptor = os.open(destination_root, _DIRECTORY_FLAGS)
    except OSError as error:
        raise RootPreparationError("root staging ancestor is unavailable") from error
    try:
        details = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_uid != required_uid
            or stat.S_IMODE(details.st_mode) & 0o022
        ):
            raise RootPreparationError("root staging ancestor is unsafe")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _copy_candidate_artifact(
    directory: int, temporary: Path, artifact: _Artifact
) -> None:
    descriptor = _open_candidate_regular(directory, artifact.path, _MAX_ARTIFACT_BYTES)
    try:
        target = temporary / artifact.path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        digest = hashlib.sha256()
        copied = 0
        with target.open("xb") as output:
            while chunk := os.read(descriptor, 65_536):
                copied += len(chunk)
                if copied > _MAX_ARTIFACT_BYTES:
                    raise RootPreparationError("candidate artifact is too large")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if digest.hexdigest() != artifact.sha256:
            raise RootPreparationError(
                f"candidate artifact SHA-256 differs: {artifact.role}"
            )
        target.chmod(0o700 if artifact.mode == 0o755 else 0o600)
    except OSError as error:
        raise RootPreparationError("candidate artifact cannot be staged") from error
    finally:
        os.close(descriptor)


def _write_staged_manifest(temporary: Path, contents: bytes) -> None:
    target = temporary / "manifest.json"
    try:
        with target.open("xb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        target.chmod(0o600)
        (temporary / ".nobackup").touch(mode=0o600)
        descriptor = os.open(temporary, _DIRECTORY_FLAGS)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RootPreparationError("staged manifest cannot be written") from error


def stage(
    candidate: Path,
    manifest_sha256: str,
    *,
    destination_root: Path = _ROOT,
    required_uid: int = 0,
    effective_uid: int | None = None,
) -> Path:
    """Atomically publish a verified candidate under the fixed staging root."""
    if (
        os.getuid() != required_uid
        or (os.geteuid() if effective_uid is None else effective_uid) != required_uid
    ):
        raise RootPreparationError("root preparation requires real and effective UID 0")
    staging_directory = _open_staging_root(destination_root, required_uid)
    try:
        candidate_directory = _open_candidate_directory(candidate)
    except BaseException:
        os.close(staging_directory)
        raise
    temporary: Path | None = None
    lock_descriptor = -1
    lock = destination_root / ".publish.lock"
    final = destination_root / manifest_sha256
    try:
        manifest = _validate_candidate(candidate_directory, manifest_sha256)
        try:
            lock_descriptor = os.open(
                lock, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600
            )
        except FileExistsError as error:
            raise RootPreparationError(
                "root staging publication is already running"
            ) from error
        if final.exists() or final.is_symlink():
            raise RootPreparationError(
                "root staging digest already exists; verification is required before reuse"
            )
        temporary = Path(
            tempfile.mkdtemp(prefix=f".{manifest_sha256}.", dir=destination_root)
        )
        for artifact in manifest.artifacts:
            _copy_candidate_artifact(candidate_directory, temporary, artifact)
        _write_staged_manifest(temporary, manifest.contents)
        temporary.replace(final)
        temporary = None
        os.fsync(staging_directory)
        return final
    except OSError as error:
        raise RootPreparationError(
            "root staging directory cannot publish candidate"
        ) from error
    finally:
        if temporary is not None:
            shutil.rmtree(temporary)
        if lock_descriptor >= 0:
            os.close(lock_descriptor)
            lock.unlink()
        os.close(candidate_directory)
        os.close(staging_directory)


def _require_installed(root: Path = Path("/"), required_uid: int = 0) -> None:
    marker = _destination(root, "/etc/omarchy-privilege/installed")
    try:
        metadata = marker.lstat()
    except OSError as error:
        raise RootPreparationError(
            "not installed; root lifecycle remains unavailable"
        ) from error
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != required_uid
        or metadata.st_mode & 0o022
        or _read_path_regular(marker, 128, label="installed marker") != b"installed\n"
    ):
        raise RootPreparationError("installed marker is unsafe")


def _execute_runtime_lifecycle(
    operation: RuntimeLifecycleOperation,
    *,
    stdin: bytes | None = None,
    capture: bool = False,
) -> bytes:
    """Run the installed lifecycle helper; return its stdout when captured."""
    _require_installed()
    if os.getuid() != 0 or os.geteuid() != 0:
        raise RootPreparationError("root lifecycle requires real and effective UID 0")
    helper = Path("/usr/libexec/omarchy-privilege/lifecycle.py")
    parent = _open_enrollment_directory(helper.parent, required_uid=0)
    try:
        descriptor = os.open(helper.name, _REGULAR_FLAGS, dir_fd=parent)
        try:
            details = os.fstat(descriptor)
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_uid != 0
                or stat.S_IMODE(details.st_mode) != 0o755
            ):
                raise RootPreparationError("installed lifecycle helper is unsafe")
        finally:
            os.close(descriptor)
        result = subprocess.run(
            (str(helper), operation),
            env={},
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else None,
            check=False,
            timeout=_LIFECYCLE_SECONDS,
        )
        if result.returncode != 0:
            raise RootPreparationError("installed lifecycle transition failed")
        return result.stdout or b""
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RootPreparationError(
            "installed lifecycle transition is unavailable"
        ) from error
    finally:
        os.close(parent)


def require_upgrade_authorization(
    candidate_sha256: str,
    *,
    staging_root: Path = _ROOT,
    required_uid: int = 0,
    installer_path: Path | None = None,
) -> None:
    """Require the operator-pinned candidate and this exact installer before root work."""
    if not _is_sha256(candidate_sha256):
        raise RootPreparationError("upgrade candidate digest is invalid")
    directory = _open_enrollment_directory(
        staging_root / "upgrade-bootstrap" / "authorizations", required_uid=required_uid
    )
    try:
        descriptor = os.open(
            candidate_sha256 + ".pins", _REGULAR_FLAGS, dir_fd=directory
        )
        try:
            details = os.fstat(descriptor)
            if (
                details.st_uid != required_uid
                or details.st_nlink != 1
                or stat.S_IMODE(details.st_mode) != 0o600
            ):
                raise RootPreparationError("upgrade authorization is unsafe")
            contents = _read_limited(descriptor, 256, label="upgrade authorization")
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RootPreparationError("upgrade authorization is unavailable") from error
    finally:
        os.close(directory)
    installer = _read_path_regular(
        Path(__file__) if installer_path is None else installer_path,
        1024 * 1024,
        label="executing upgrade installer",
    )
    expected = (
        "candidate_sha256="
        + candidate_sha256
        + "\ninstaller_sha256="
        + hashlib.sha256(installer).hexdigest()
        + "\n"
    ).encode("ascii")
    if contents != expected:
        raise RootPreparationError("upgrade differs from operator authorization")


def execute_upgrade(
    operation: str,
    candidate_sha256: str,
    plan_sha256: str | None,
    machine: str,
    *,
    staging_root: Path = _ROOT,
    required_uid: int = 0,
    preparation: tuple[str, str, str, str, str, str] | None = None,
) -> None:
    """Execute the pinned coordinator from an already verified root staging tree."""
    if operation not in (
        "upgrade-check",
        "upgrade-plan",
        "upgrade",
        "resume",
        "rollback",
    ):
        raise RootPreparationError("upgrade operation is invalid")
    if not _is_sha256(candidate_sha256) or machine not in ("main", "laptop"):
        raise RootPreparationError("upgrade candidate or machine is invalid")
    if operation == "upgrade-plan":
        if (
            preparation is None
            or not all(_is_sha256(preparation[index]) for index in (0, 1, 2, 4))
            or not 7 <= len(preparation[3]) <= 40
            or any(character not in "0123456789abcdef" for character in preparation[3])
            or not 1 <= len(preparation[5]) <= 19
            or preparation[5].startswith("0")
            or any(character not in "0123456789" for character in preparation[5])
            or int(preparation[5]) > 9_223_372_036_854_775_806
        ):
            raise RootPreparationError("upgrade preparation pins are invalid")
    elif preparation is not None:
        raise RootPreparationError("unexpected upgrade preparation pins")
    if operation not in ("upgrade-check", "upgrade-plan") and not _is_sha256(
        plan_sha256
    ):
        raise RootPreparationError("upgrade plan digest is required")
    if os.getuid() != required_uid or os.geteuid() != required_uid:
        raise RootPreparationError("root upgrade requires real and effective UID 0")
    require_upgrade_authorization(
        candidate_sha256, staging_root=staging_root, required_uid=required_uid
    )
    candidate = staging_root / candidate_sha256
    directory = _open_enrollment_directory(candidate, required_uid=required_uid)
    try:
        manifest = _validate_candidate(directory, candidate_sha256)
        artifact = {item.role: item for item in manifest.artifacts}.get(
            "root_upgrade_coordinator"
        )
        if artifact is None:
            raise RootPreparationError("candidate lacks root upgrade coordinator")
        descriptor = _open_candidate_regular(
            directory, artifact.path, _MAX_ARTIFACT_BYTES
        )
        try:
            metadata = os.fstat(descriptor)
            contents = _read_limited(
                descriptor, _MAX_ARTIFACT_BYTES, label="upgrade coordinator"
            )
            if (
                metadata.st_uid != required_uid
                or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode)
                != (0o700 if artifact.mode == 0o755 else 0o600)
                or hashlib.sha256(contents).hexdigest() != artifact.sha256
            ):
                raise RootPreparationError("staged upgrade coordinator differs")
            arguments = [
                "/usr/bin/python3",
                "-I",
                f"/proc/self/fd/{descriptor}",
                operation,
                candidate_sha256,
            ]
            if operation not in ("upgrade-check", "upgrade-plan"):
                if plan_sha256 is None:
                    raise RootPreparationError("upgrade plan digest is required")
                arguments.append(plan_sha256)
            arguments.append(machine)
            if preparation is not None:
                arguments.extend(preparation)
            result = subprocess.run(
                arguments,
                env={},
                stdin=subprocess.DEVNULL,
                check=False,
                timeout=900,
                pass_fds=(descriptor,),
            )
            if result.returncode != 0:
                raise RootPreparationError("root upgrade coordinator refused operation")
        finally:
            os.close(descriptor)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RootPreparationError("root upgrade coordinator is unavailable") from error
    finally:
        os.close(directory)


_REFRESH_FALLBACK: Final = (
    "run: pkexec-queued /usr/libexec/omarchy-privilege/install-root.py refresh"
)
_MAX_REFRESH_OUTPUT_BYTES: Final = 4 * 1024 * 1024
# Worst case of one refresh: authorization, preview, build, quiesce, rebind, and the rebind
# that follows a rollback. The unit's RuntimeMaxSec (3300 s) and the user command's socket and SSH timeouts
# must stay above this sum.
_COLLECT_SECONDS: Final = 300
_BUILD_SECONDS: Final = 600
_LIFECYCLE_SECONDS: Final = 480
# Worst-case key authorization: the stick child, then at most four disk probes and four
# luksOpen tests.
_KEY_CHILD_SECONDS: Final = 90
_LUKS_TEST_SECONDS: Final = 120
_LUKS_PROBE_SECONDS: Final = 5
# The fallback scan reads each disk's type with blkid and stops after this long.
_DISK_SCAN_SECONDS: Final = 60
_MAX_LUKS_DEVICES: Final = 4
AUTHORIZATION_BUDGET_SECONDS: Final = (
    _KEY_CHILD_SECONDS
    + _DISK_SCAN_SECONDS
    + _LUKS_PROBE_SECONDS
    + _MAX_LUKS_DEVICES * _LUKS_TEST_SECONDS
)
REFRESH_BUDGET_SECONDS: Final = (
    AUTHORIZATION_BUDGET_SECONDS
    + _COLLECT_SECONDS
    + _BUILD_SECONDS
    + 3 * _LIFECYCLE_SECONDS
)
_ATTEMPT_INTERVAL_SECONDS: Final = 10
_REFRESH_BACKUPS_KEPT: Final = 3
_REFRESH_BACKUP_PATTERN: Final = re.compile(r"refresh-[0-9]{8}T[0-9]{6}-[0-9a-f]{8}")
_FAILURE_WINDOW_SECONDS: Final = 60
_BOOT_GUARD_MARKER: Final = "/run/omarchy-privilege/boot-guard-maintenance"
_REFRESH_REVIEW_KEYS: Final = frozenset(
    {
        "version",
        "inventory_sha256",
        "source_tree_sha256",
        "complete_dependency_review",
        "no_retained_authorization",
        "reviewed_mappings",
    }
)
_POLICY_FILES: Final = (
    "profile.squashfs",
    "policy.enrollment",
    "policy.review",
    "profile-manifest.json",
)
_BOOLEAN_TEXT: Final = {True: "true", False: "false"}


@dataclass(frozen=True, slots=True)
class RefreshResult:
    """What one refresh left behind, as the single line the user commands parse."""

    mode: str
    profile_changed: bool
    generation: int

    def line(self) -> str:
        return (
            f"refresh={self.mode} profile_changed={_BOOLEAN_TEXT[self.profile_changed]}"
            f" generation={self.generation}"
        )


class RefreshTools(Protocol):
    """The three things a refresh runs outside this process."""

    def collect_preview(
        self, candidate_sha256: str, machine: EnrollmentMachine
    ) -> bytes: ...

    def build_profile(
        self,
        candidate_sha256: str,
        source_sha256: str,
        review_sha256: str,
        machine: EnrollmentMachine,
    ) -> None: ...

    def lifecycle(
        self, operation: RuntimeLifecycleOperation, stdin: bytes | None = None
    ) -> bytes: ...


class _SystemRefreshTools:
    """Run the staged candidate's own preparers and the installed lifecycle helper."""

    def __init__(self, staging_root: Path, required_uid: int) -> None:
        self._staging_root = staging_root
        self._required_uid = required_uid

    def _staged_python(
        self,
        candidate_sha256: str,
        role: str,
        arguments: Sequence[str],
        timeout: int,
    ) -> bytes:
        directory = _open_enrollment_directory(
            self._staging_root / candidate_sha256, required_uid=self._required_uid
        )
        try:
            manifest = _validate_candidate(directory, candidate_sha256)
            artifact = {item.role: item for item in manifest.artifacts}.get(role)
            if artifact is None:
                raise RootPreparationError("candidate lacks a required preparer")
            descriptor = _open_candidate_regular(
                directory, artifact.path, _MAX_ARTIFACT_BYTES
            )
            try:
                metadata = os.fstat(descriptor)
                contents = _read_limited(
                    descriptor, _MAX_ARTIFACT_BYTES, label="staged preparer"
                )
                if (
                    metadata.st_uid != self._required_uid
                    or metadata.st_nlink != 1
                    or stat.S_IMODE(metadata.st_mode) != 0o700
                    or hashlib.sha256(contents).hexdigest() != artifact.sha256
                ):
                    raise RootPreparationError("staged preparer differs")
                result = subprocess.run(
                    [
                        "/usr/bin/python3",
                        "-I",
                        f"/proc/self/fd/{descriptor}",
                        *arguments,
                    ],
                    env={},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    check=False,
                    timeout=timeout,
                    pass_fds=(descriptor,),
                )
            finally:
                os.close(descriptor)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RootPreparationError("staged preparer is unavailable") from error
        finally:
            os.close(directory)
        if result.returncode != 0 or len(result.stdout) > _MAX_REFRESH_OUTPUT_BYTES:
            raise RootPreparationError(f"staged preparer {role} refused")
        return result.stdout

    @override
    def collect_preview(
        self, candidate_sha256: str, machine: EnrollmentMachine
    ) -> bytes:
        return self._staged_python(
            candidate_sha256,
            "root_policy_preparer",
            (
                # Live collection: an enrolled machine already has the candidate's recovery
                # policy installed, so the live tree is the tree activation will capture. The
                # preview flow exists for enrollment and is not usable with older candidates.
                "collect",
                "--candidate-sha256",
                candidate_sha256,
                "--machine",
                machine,
            ),
            _COLLECT_SECONDS,
        )

    @override
    def build_profile(
        self,
        candidate_sha256: str,
        source_sha256: str,
        review_sha256: str,
        machine: EnrollmentMachine,
    ) -> None:
        self._staged_python(
            candidate_sha256,
            "root_policy_image_builder",
            (
                "--candidate-sha256",
                candidate_sha256,
                "--source-sha256",
                source_sha256,
                "--review-sha256",
                review_sha256,
                "--machine",
                machine,
            ),
            _BUILD_SECONDS,
        )

    @override
    def lifecycle(
        self, operation: RuntimeLifecycleOperation, stdin: bytes | None = None
    ) -> bytes:
        return _execute_runtime_lifecycle(operation, stdin=stdin, capture=True)


def _canonical_review(value: dict[str, object]) -> bytes:
    """Render review evidence exactly as the reviewer tooling does."""
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    )


def _refreshed_review(
    installed: bytes, *, inventory_sha256: str, source_sha256: str
) -> bytes:
    """Carry the reviewed mappings forward unchanged under the new inventory and source."""
    document = _document_object(installed, label="installed policy review")
    mappings = document.get("reviewed_mappings")
    if (
        set(document) != _REFRESH_REVIEW_KEYS
        or document.get("version") != 1
        or document.get("complete_dependency_review") is not True
        or document.get("no_retained_authorization") is not True
        or not _is_list(mappings)
        or not mappings
        or _canonical_review(document) != installed
    ):
        raise RootPreparationError("installed policy review is not canonical evidence")
    return _canonical_review(
        {
            **document,
            "inventory_sha256": inventory_sha256,
            "source_tree_sha256": source_sha256,
        }
    )


def _staged_profile(profile: Path, source_sha256: str, review_sha256: str) -> str:
    """Validate one staged pending profile and return its policy image SHA-256."""
    record = _document_object(
        _read_path_regular(
            profile / "manifest.json", _MAX_MANIFEST_BYTES, label="staged profile"
        ),
        label="staged profile",
    )
    detail = record.get("profile")
    if (
        record.get("state") != "pending-activation"
        or record.get("source_tree_sha256") != source_sha256
        or record.get("review_sha256") != review_sha256
        or not _is_object(detail)
        or detail.get("source_tree_sha256") != source_sha256
        or detail.get("profile") not in ("verified", "inspected")
    ):
        raise RootPreparationError("staged profile differs from the refresh")
    _required_hex(detail.get("profile_id"), 128, label="staged profile")
    _required_sha_text(detail.get("verity_sha256"), label="staged profile")
    return _required_sha_text(detail.get("image_sha256"), label="staged profile")


def _publish_review(directory: Path, name: str, contents: bytes, uid: int) -> None:
    """Write review evidence once; an existing file must already hold these bytes."""
    _ensure_directory(directory, 0o700, uid)
    target = directory / name
    if target.exists() or target.is_symlink():
        if _read_path_regular(target, _MAX_MANIFEST_BYTES, label="review evidence") != (
            contents
        ):
            raise RootPreparationError("review evidence name holds different content")
        return
    _write_initial(target, contents, 0o600)


def _replace_policy_file(
    policy: Path, name: str, contents: bytes | None, *, image: Path | None = None
) -> None:
    """Atomically replace one installed policy file by temp file and rename."""
    temporary = policy / f".{name}.refresh.{secrets.token_hex(8)}"
    try:
        if image is not None:
            os.link(image, temporary, follow_symlinks=False)
        elif contents is not None:
            _write_initial(temporary, contents, 0o600)
        else:
            raise RootPreparationError("policy file replacement is empty")
        temporary.replace(policy / name)
    except OSError as error:
        raise RootPreparationError("refreshed policy cannot be installed") from error
    finally:
        if temporary.exists() or temporary.is_symlink():
            temporary.unlink()
    descriptor = _open_enrollment_directory(policy, required_uid=os.getuid())
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _install_refreshed_profile(
    policy: Path, profile: Path, backup: Path, uid: int
) -> None:
    """Back up the four installed profile files, then replace them manifest last."""
    _ensure_directory(backup, 0o700, uid)
    for name in _POLICY_FILES:
        current = policy / name
        if name == "profile.squashfs":
            try:
                os.link(current, backup / name, follow_symlinks=False)
            except OSError as error:
                raise RootPreparationError(
                    "installed policy image cannot be backed up"
                ) from error
        else:
            _write_initial(
                backup / name,
                _read_path_regular(current, _MAX_MANIFEST_BYTES, label=name),
                0o600,
            )
    manifest = _read_path_regular(
        profile / "manifest.json", _MAX_MANIFEST_BYTES, label="staged profile"
    )
    for name in _POLICY_FILES[:-1]:
        if name == "profile.squashfs":
            _replace_policy_file(policy, name, None, image=profile / "policy.squashfs")
        else:
            _replace_policy_file(
                policy,
                name,
                _read_path_regular(
                    profile / name, _MAX_MANIFEST_BYTES, label="staged profile"
                ),
            )
    _replace_policy_file(policy, "profile-manifest.json", manifest)


def _restore_refreshed_profile(policy: Path, backup: Path) -> None:
    """Put the four backed-up files back, each by atomic rename, manifest last."""
    for name in _POLICY_FILES[:-1]:
        if name == "profile.squashfs":
            _replace_policy_file(policy, name, None, image=backup / name)
        else:
            _replace_policy_file(
                policy,
                name,
                _read_path_regular(backup / name, _MAX_MANIFEST_BYTES, label=name),
            )
    _replace_policy_file(
        policy,
        "profile-manifest.json",
        _read_path_regular(
            backup / "profile-manifest.json", _MAX_MANIFEST_BYTES, label="backup"
        ),
    )


def _prune_refresh_backups(staging_root: Path, uid: int) -> None:
    """Keep only the newest few refresh backups; names sort by their UTC timestamp."""
    backups = sorted(
        (
            entry
            for entry in staging_root.iterdir()
            if _REFRESH_BACKUP_PATTERN.fullmatch(entry.name)
            and entry.is_dir()
            and not entry.is_symlink()
            and entry.stat().st_uid == uid
        ),
        key=lambda entry: entry.name,
    )
    for entry in backups[:-_REFRESH_BACKUPS_KEPT]:
        shutil.rmtree(entry)


def _require_socket_may_refresh(
    mode: str,
    destination_root: Path,
    required_uid: int,
    boot_sha256: str,
    mode_file: Path,
) -> None:
    """The socket reactivates only an enabled machine or one the boot guard just closed.

    The marker names the exact mode file the boot guard wrote (device, inode and mtime), so any
    later writer of that file invalidates it.
    """
    if mode == "enabled":
        return
    refusal = RefreshPolicyRefusal(
        f"the socket does not reactivate a {mode} machine that was closed on purpose; "
        + _REFRESH_FALLBACK
    )
    marker = _destination(destination_root, _BOOT_GUARD_MARKER)
    try:
        details = marker.lstat()
        contents = _read_path_regular(marker, 256, label="boot guard marker")
        covered = mode_file.lstat()
    except (OSError, RootPreparationError) as error:
        raise refusal from error
    if (
        mode != "maintenance"
        or not stat.S_ISREG(details.st_mode)
        or details.st_uid != required_uid
        or details.st_nlink != 1
        or stat.S_IMODE(details.st_mode) != 0o600
        or contents
        != (
            f"{boot_sha256} {covered.st_dev} {covered.st_ino} {covered.st_mtime_ns}\n"
        ).encode("ascii")
    ):
        raise refusal


@contextmanager
def _refresh_lock(path: Path) -> Iterator[None]:
    """Serialize refresh and sync; they must not overlap another lifecycle operation."""
    try:
        descriptor = os.open(
            path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600
        )
    except OSError as error:
        raise RootPreparationError("refresh lock is unavailable") from error
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RootPreparationError("another refresh is already running") from error
        yield
    finally:
        os.close(descriptor)


@contextmanager
def _upgrade_lock(state: Path, required_uid: int) -> Iterator[None]:
    """Hold the upgrade coordinator's own lock file so no upgrade overlaps a refresh."""
    path = state / "upgrades" / "upgrade.lock"
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        # No upgrade has ever run here, so there is no lock to wait for.
        yield
        return
    except OSError as error:
        raise RootPreparationError("upgrade lock is unavailable") from error
    try:
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or stat.S_IMODE(details.st_mode) != 0o600
            or details.st_uid != required_uid
        ):
            raise RootPreparationError("upgrade lock is unsafe")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RootPreparationError("an upgrade is in progress") from error
        yield
    finally:
        os.close(descriptor)


def _require_no_interrupted_recovery(state: Path) -> None:
    """Refuse every pending journal entry without opening or interpreting it."""
    try:
        (state / "interrupted-authentication-recovery-v1").lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise RootPreparationError("offline recovery journal is unavailable") from error
    raise RootPreparationError("offline authentication recovery is pending")


@contextmanager
def _exclusive(destination_root: Path, required_uid: int) -> Iterator[None]:
    """Take the refresh lock, then the upgrade lock; both without waiting."""
    _, state, lock = _local_state(destination_root)
    _require_no_interrupted_recovery(state)
    with _refresh_lock(lock), _upgrade_lock(state, required_uid):
        _require_no_interrupted_recovery(state)
        yield


def _require_root(required_uid: int, effective_uid: int | None) -> None:
    if (
        os.getuid() != required_uid
        or (os.geteuid() if effective_uid is None else effective_uid) != required_uid
    ):
        raise RootPreparationError("refresh requires real and effective UID 0")


def _local_state(destination_root: Path) -> tuple[Path, Path, Path]:
    return (
        _destination(destination_root, "/etc/omarchy-privilege"),
        _destination(destination_root, "/var/lib/omarchy-privilege"),
        _destination(destination_root, "/run/omarchy-privilege-refresh.lock"),
    )


def _read_mode(state: Path) -> str:
    mode = _read_path_regular(state / "mode", 64, label="lifecycle mode")
    for known in ("enabled", "maintenance", "disabled"):
        if mode == known.encode() + b"\n":
            return known
    raise RootPreparationError("lifecycle mode is invalid")


def _policy_generation(etc: Path) -> int:
    generation = _document_object(
        _read_path_regular(
            etc / "root-policy-v1.json", _MAX_MANIFEST_BYTES, label="root policy"
        ),
        label="root policy",
    ).get("policy_generation")
    if type(generation) is not int or not 0 < generation <= _MAX_U64:
        raise RootPreparationError("root policy generation is invalid")
    return generation


@contextmanager
def _sigterm_deferred() -> Iterator[None]:
    """Let a restore finish even if the service is asked to stop meanwhile."""
    try:
        previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    except ValueError:
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _rolled_back(
    cause: RootPreparationError,
    runner: RefreshTools,
    policy: Path,
    backup: Path,
    *,
    reactivate: bool,
) -> RootPreparationError:
    """Restore the previous profile files, rebind to them, and describe what is left.

    reactivate is true when this refresh closed an enabled runtime, so the intact old profile
    should be started again.
    """
    with _sigterm_deferred():
        try:
            replaced = (backup / "profile-manifest.json").exists()
            if replaced:
                _restore_refreshed_profile(policy, backup)
        except RootPreparationError as restore_error:
            return RootPreparationError(
                f"{cause}; restoring the previous profile failed ({restore_error});"
                f" the originals are in {backup}"
            )
        if not replaced and not reactivate:
            return RootPreparationError(
                f"{cause}; no profile file had been replaced, but the runtime is closed."
                f" {_REFRESH_FALLBACK}"
            )
        try:
            runner.lifecycle("rebind")
        except RootPreparationError as rebind_error:
            # The old profile no longer matches the polkit files, so this may refuse.
            note = f" ({rebind_error})"
        else:
            note = ""
    what = (
        "the previous profile files were restored"
        if replaced
        else ("no profile file had been replaced and the old profile was started again")
    )
    return RootPreparationError(
        f"{cause}; {what} and the runtime stays closed (maintenance, or disabled if it"
        f" was){note}"
    )


_RUNTIME_POLKIT_TARGETS: Final = ("run/polkit-1/actions", "run/polkit-1/rules.d")


def ensure_runtime_polkit_targets(root: Path, *, required_uid: int = 0) -> None:
    """Create the empty /run polkit directories before measuring.

    /run is empty after a boot. Polkit reads these directories in place, and the reviewed
    snapshot records them without being mounted over them. Creating them first keeps the
    measured tree the same whether or not the lifecycle has activated since boot.
    """
    for relative in _RUNTIME_POLKIT_TARGETS:
        target = root / relative
        missing: list[Path] = []
        current = target
        while not current.exists() and not current.is_symlink():
            missing.append(current)
            current = current.parent
        for directory in reversed(missing):
            try:
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
            except OSError as error:
                raise RootPreparationError(
                    "polkit mount target cannot be created"
                ) from error
        for component in (target, target.parent):
            details = component.lstat()
            if (
                not stat.S_ISDIR(details.st_mode)
                or details.st_uid != required_uid
                or details.st_mode & 0o022
            ):
                raise RootPreparationError("polkit mount target is unsafe")


def set_aside_unreferenced_frozen_sources(
    frozen_root: Path, *, keep: str, staging_root: Path, required_uid: int
) -> Path | None:
    """Move frozen source trees no installed profile references out of the collector's way.

    An enrolled candidate's collector refuses to freeze a source digest twice, so a tree left
    by an earlier failed refresh would block every retry. Only 64-hex directories other than
    the installed profile's source are moved, into a new private directory beside them.
    """
    try:
        entries = sorted(frozen_root.iterdir())
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RootPreparationError("frozen policy sources are unavailable") from error
    stale = [
        entry
        for entry in entries
        if _is_sha256(entry.name)
        and entry.name != keep
        and entry.is_dir()
        and not entry.is_symlink()
    ]
    if not stale:
        return None
    for entry in stale:
        details = entry.lstat()
        if details.st_uid != required_uid or details.st_mode & 0o022:
            raise RootPreparationError("a frozen policy source is unsafe")
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    aside = staging_root / f"refresh-frozen-{stamp}-{secrets.token_hex(4)}"
    try:
        aside.mkdir(mode=0o700)
        (aside / ".nobackup").touch(mode=0o600)
        for entry in stale:
            entry.rename(aside / entry.name)
    except OSError as error:
        raise RootPreparationError(
            "frozen policy sources cannot be set aside"
        ) from error
    return aside


def refresh(
    *,
    tools: RefreshTools | None = None,
    staging_root: Path = _ROOT,
    destination_root: Path = Path("/"),
    required_uid: int = 0,
    effective_uid: int | None = None,
    hostname: str | None = None,
    via_socket: bool = False,
    locked: bool = False,
    boot_sha256: str | None = None,
) -> RefreshResult:
    """Rebuild the profile from the current polkit files, keep the reviewed mappings, rebind.

    Nothing installed changes until every input is verified and the new profile is built in
    staging. An enabled runtime is closed first without advancing the epoch. If installing or
    rebinding fails, the four profile files are restored and the runtime stays closed.

    The direct root path may reactivate a maintenance or disabled machine. With via_socket the
    machine must be enabled, or in the maintenance the boot guard wrote during this boot.
    locked means the caller already holds the refresh and upgrade locks.
    """
    _require_root(required_uid, effective_uid)
    _require_installed(destination_root, required_uid)
    etc, state, _lock = _local_state(destination_root)
    policy = state / "policy"
    runner = _SystemRefreshTools(staging_root, required_uid) if tools is None else tools
    with nullcontext() if locked else _exclusive(destination_root, required_uid):
        if locked:
            _require_no_interrupted_recovery(state)
        plan = _document_object(
            _read_path_regular(
                state / "enrollment-plan.json",
                _MAX_MANIFEST_BYTES,
                label="enrollment plan",
            ),
            label="enrollment plan",
        )
        candidate = _required_sha_text(
            plan.get("candidate_sha256"), label="enrollment plan"
        )
        public = _document_object(
            _read_path_regular(
                etc / "public-enrollment-v2.json",
                _MAX_MANIFEST_BYTES,
                label="public enrollment",
            ),
            label="public enrollment",
        )
        local = public.get("local_machine")
        machine = next((name for name in _MACHINE_HOSTNAMES if name == local), None)
        if machine is None or _MACHINE_HOSTNAMES[machine] != (
            os.uname().nodename if hostname is None else hostname
        ):
            raise RootPreparationError("enrolled machine does not match hostname")
        if not (staging_root / candidate).is_dir():
            raise RootPreparationError("the enrolled candidate is not staged")
        mode = _read_mode(state)
        if via_socket:
            _require_socket_may_refresh(
                mode,
                destination_root,
                required_uid,
                _boot_sha256() if boot_sha256 is None else boot_sha256,
                state / "mode",
            )
        installed = _document_object(
            _read_path_regular(
                policy / "profile-manifest.json",
                _MAX_MANIFEST_BYTES,
                label="installed profile",
            ),
            label="installed profile",
        )
        set_aside_unreferenced_frozen_sources(
            staging_root / "policy" / machine,
            keep="",
            staging_root=staging_root,
            required_uid=required_uid,
        )
        ensure_runtime_polkit_targets(destination_root, required_uid=required_uid)
        inventory = runner.collect_preview(candidate, machine)
        source = _required_sha_text(
            _document_object(inventory, label="policy inventory").get(
                "source_tree_sha256"
            ),
            label="policy inventory",
        )
        changed = installed.get("source_tree_sha256") != source
        if not changed:
            if mode != "enabled":
                runner.lifecycle("rebind")
            return RefreshResult(_read_mode(state), False, _policy_generation(etc))
        review = _refreshed_review(
            _read_path_regular(
                policy / "policy.review", _MAX_MANIFEST_BYTES, label="policy review"
            ),
            inventory_sha256=hashlib.sha256(inventory).hexdigest(),
            source_sha256=source,
        )
        review_sha256 = hashlib.sha256(review).hexdigest()
        _publish_review(
            staging_root / "policy-reviews" / machine,
            f"{review_sha256}.json",
            review,
            required_uid,
        )
        profile = staging_root / "profiles" / machine / f"{source}-{review_sha256}"
        if not (profile / "manifest.json").exists():
            runner.build_profile(candidate, source, review_sha256, machine)
        image_sha256 = _staged_profile(profile, source, review_sha256)
        _verified_evidence(profile, source, review_sha256)
        if _hash_regular(profile / "policy.squashfs", label="staged policy image") != (
            image_sha256
        ):
            raise RootPreparationError("staged policy image differs from profile")
        quiesced = False
        if mode == "enabled":
            try:
                runner.lifecycle("quiesce")
                quiesced = True
            except RootPreparationError as error:
                raise RootPreparationError(
                    "the runtime could not be closed; committed approval jobs may be"
                    " running, or the runtime may now be closed in maintenance. No profile"
                    " file was changed; run refresh again when approvals are idle"
                ) from error
        stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
        backup = staging_root / f"refresh-{stamp}-{secrets.token_hex(4)}"
        try:
            _install_refreshed_profile(policy, profile, backup, required_uid)
            runner.lifecycle("rebind")
        except RootPreparationError as error:
            raise _rolled_back(
                error, runner, policy, backup, reactivate=quiesced
            ) from error
        with suppress(OSError):
            _prune_refresh_backups(staging_root, required_uid)
        return RefreshResult(_read_mode(state), True, _policy_generation(etc))


def sync_target_generations(
    generations: Mapping[str, int],
    *,
    tools: RefreshTools | None = None,
    staging_root: Path = _ROOT,
    destination_root: Path = Path("/"),
    required_uid: int = 0,
    effective_uid: int | None = None,
) -> int:
    """Raise seat inbox route generations to the targets' generations; return routes raised."""
    _require_root(required_uid, effective_uid)
    _require_installed(destination_root, required_uid)
    if not generations or len(generations) > 16:
        raise RootPreparationError("target generations are invalid")
    for machine, generation in generations.items():
        if (
            machine not in _MACHINE_HOSTNAMES
            or type(generation) is not int
            or not 0 < generation <= _MAX_U64
        ):
            raise RootPreparationError("target generations are invalid")
    runner = _SystemRefreshTools(staging_root, required_uid) if tools is None else tools
    with _exclusive(destination_root, required_uid):
        output = runner.lifecycle(
            "sync-target-generations",
            json.dumps(dict(generations), sort_keys=True, separators=(",", ":")).encode(
                "ascii"
            ),
        )
    raised = _document_object(output, label="sync result").get("routes_raised")
    if type(raised) is not int or raised < 0:
        raise RootPreparationError("sync result is invalid")
    return raised


def _enable_refresh_socket(destination_root: Path = Path("/")) -> None:
    """Persist and start the refresh listener once its fixed units are installed."""
    for path, label in (
        (_REFRESH_SOCKET_UNIT_PATH, "refresh socket unit"),
        (_REFRESH_SERVICE_UNIT_PATH, "refresh service unit"),
    ):
        _require_root_regular(
            _destination(destination_root, str(path)), mode=0o644, label=label
        )
    for command in (
        (str(_SYSTEMCTL), "daemon-reload"),
        (str(_SYSTEMCTL), "enable", "--now", _REFRESH_SOCKET_UNIT),
    ):
        try:
            completed = subprocess.run(
                command,
                check=False,
                env={},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RootPreparationError(
                "refresh socket wiring is unavailable"
            ) from error
        if completed.returncode != 0:
            raise RootPreparationError("refresh socket wiring failed")


def enable_boot_refresh(destination_root: Path = Path("/")) -> None:
    """Enable, without starting, the unit that reopens approval after a reboot."""
    _require_root_regular(
        _destination(destination_root, str(_BOOT_REFRESH_UNIT_PATH)),
        mode=0o644,
        label="boot refresh unit",
    )
    for command in (
        (str(_SYSTEMCTL), "daemon-reload"),
        (str(_SYSTEMCTL), "enable", _BOOT_REFRESH_UNIT),
    ):
        try:
            completed = subprocess.run(
                command,
                check=False,
                env={},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RootPreparationError("boot refresh wiring is unavailable") from error
        if completed.returncode != 0:
            raise RootPreparationError("boot refresh wiring failed")


class RefreshAuthorizationError(RootPreparationError):
    """The disk-unlock key stick did not authorize the request."""


class RefreshPolicyRefusal(RootPreparationError):
    """The machine was closed on purpose, so only the direct root path may reopen it."""


type CommandRunner = Callable[
    [Sequence[str], bytes | bytearray | None, float], subprocess.CompletedProcess[bytes]
]


def _run_fixed(
    argv: Sequence[str], stdin: bytes | bytearray | None, timeout: float
) -> subprocess.CompletedProcess[bytes]:
    """Run one fixed argv with an empty environment, no shell and a bounded time."""
    try:
        return subprocess.run(
            list(argv),
            env={},
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RefreshAuthorizationError("a key check command is unavailable") from error


_CRYPTKEY_FILESYSTEMS: Final = frozenset(
    {"vfat", "ext2", "ext3", "ext4", "exfat", "btrfs", "xfs", "f2fs"}
)
_UUID_PATTERN: Final = re.compile(r"[0-9A-Za-z-]{4,64}")
_DISK_TAGS: Final = {
    "UUID": "by-uuid",
    "LABEL": "by-label",
    "PARTUUID": "by-partuuid",
    "PARTLABEL": "by-partlabel",
}
_TAG_VALUE_PATTERN: Final = re.compile(r"[0-9A-Za-z_.-]{1,64}")
_KEY_PATH_PATTERN: Final = re.compile(r"/[0-9A-Za-z._@+=,-]+(?:/[0-9A-Za-z._@+=,-]+)*")
_MAX_KEY_BYTES: Final = 32 * 1024


def _is_block_device(path: Path) -> bool:
    return stat.S_ISBLK(path.stat().st_mode)


@dataclass(frozen=True, slots=True)
class KeyStick:
    """Where the disk-unlock key lives and the fixed commands that verify it."""

    cmdline: Path = Path("/proc/cmdline")
    by_uuid: Path = Path("/dev/disk/by-uuid")
    mount_parent: Path = Path("/run")
    mount: str = "/usr/bin/mount"
    umount: str = "/usr/bin/umount"
    unshare: str = "/usr/bin/unshare"
    helper: str = "/usr/libexec/omarchy-privilege/install-root.py"
    cryptsetup: str = "/usr/bin/cryptsetup"
    blkid: str = "/usr/bin/blkid"
    runner: CommandRunner = _run_fixed
    is_block_device: Callable[[Path], bool] = _is_block_device

    def _cmdline_tokens(self) -> list[str]:
        raw = _read_path_regular(self.cmdline, 16_384, label="kernel command line")
        return raw.decode("utf-8", errors="replace").split()

    def _cryptkey(self, tokens: Sequence[str]) -> tuple[str, str, str]:
        for token in tokens:
            if not token.startswith("cryptkey="):
                continue
            fields = token.removeprefix("cryptkey=").split(":")
            if (
                len(fields) == 3
                and self._tagged_link(fields[0]) is not None
                and fields[1] in _CRYPTKEY_FILESYSTEMS
                and _KEY_PATH_PATTERN.fullmatch(fields[2])
                and ".." not in fields[2].split("/")
            ):
                return fields[0], fields[1], fields[2]
        raise RefreshAuthorizationError("the kernel command line names no key stick")

    def _tagged_link(self, spec: str) -> Path | None:
        """Map a TAG=value device spec (UUID, LABEL, PARTUUID, PARTLABEL) to its /dev/disk link."""
        tag, separator, value = spec.partition("=")
        directory = _DISK_TAGS.get(tag)
        if (
            not separator
            or directory is None
            or not _TAG_VALUE_PATTERN.fullmatch(value)
        ):
            return None
        return self.by_uuid.parent / directory / value

    def _device(self, spec: str) -> Path:
        link = self._tagged_link(spec)
        if link is None:
            raise RefreshAuthorizationError(
                "the key stick is not named by a supported tag"
            )
        try:
            device = link.resolve(strict=True)
            if not self.is_block_device(device):
                raise RefreshAuthorizationError("the key stick is not a block device")
        except OSError as error:
            raise RefreshAuthorizationError("the key stick is not present") from error
        return device

    def _read_key(self, mountpoint: Path, key_path: str) -> bytearray:
        """Read the key without following any symlink below the mount point."""
        components = key_path.strip("/").split("/")
        descriptor = os.open(mountpoint, _DIRECTORY_FLAGS)
        try:
            for component in components[:-1]:
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            handle = os.open(components[-1], _REGULAR_FLAGS, dir_fd=descriptor)
        except OSError as error:
            raise RefreshAuthorizationError("the key file is not readable") from error
        finally:
            os.close(descriptor)
        try:
            details = os.fstat(handle)
            if (
                not stat.S_ISREG(details.st_mode)
                or not 0 < details.st_size <= _MAX_KEY_BYTES
            ):
                raise RefreshAuthorizationError("the key file has an unsafe size")
            key = bytearray()
            while len(key) <= details.st_size:
                chunk = os.read(handle, _MAX_KEY_BYTES + 1 - len(key))
                if not chunk:
                    break
                key += chunk
            if len(key) != details.st_size:
                key[:] = bytes(len(key))
                raise RefreshAuthorizationError("the key file changed while read")
            return key
        except OSError as error:
            raise RefreshAuthorizationError("the key file is not readable") from error
        finally:
            os.close(handle)

    def _release(self, mountpoint: Path, *, mounted: bool) -> None:
        if mounted and self.runner((self.umount, str(mountpoint)), None, 30).returncode:
            raise RefreshAuthorizationError("the key stick cannot be unmounted")
        try:
            mountpoint.rmdir()
        except OSError as error:
            raise RefreshAuthorizationError(
                "the private mount point cannot be removed"
            ) from error

    def read_stick(self, device: Path, filesystem: str, key_path: str) -> bytearray:
        """Mount the stick read-only on a private point, read the key, and unmount.

        Runs only inside the child that _load_key starts in its own mount namespace.
        """
        try:
            mountpoint = Path(
                tempfile.mkdtemp(prefix="omarchy-refresh-key.", dir=self.mount_parent)
            )
        except OSError as error:
            raise RefreshAuthorizationError("no private mount point") from error
        mounted = False
        try:
            result = self.runner(
                (
                    self.mount,
                    "-t",
                    filesystem,
                    "-o",
                    "ro,nosuid,nodev,noexec",
                    str(device),
                    str(mountpoint),
                ),
                None,
                30,
            )
            if result.returncode != 0:
                raise RefreshAuthorizationError("the key stick cannot be mounted")
            mounted = True
            key = self._read_key(mountpoint, key_path)
        except BaseException as error:
            try:
                self._release(mountpoint, mounted=mounted)
            except RefreshAuthorizationError as release_error:
                error.add_note(str(release_error))
            raise
        try:
            self._release(mountpoint, mounted=mounted)
        except BaseException:
            key[:] = bytes(len(key))
            raise
        return key

    def _load_key(self, spec: str, filesystem: str, key_path: str) -> bytearray:
        """Read the key in a short-lived child with its own mount namespace.

        The service itself keeps its mounts, so policy-transition mounts are never disturbed.
        The key comes back on a pipe: never on disk and never in an argument.
        """
        device = self._device(spec)
        result = self.runner(
            (
                self.unshare,
                "--mount",
                "--propagation",
                "private",
                self.helper,
                "read-key-stick",
                "--device",
                str(device),
                "--fstype",
                filesystem,
                "--path",
                key_path,
            ),
            None,
            _KEY_CHILD_SECONDS,
        )
        if result.returncode != 0:
            # Whatever the child printed is ignored: it may have held key bytes.
            raise RefreshAuthorizationError("the key stick cannot be read")
        key = bytearray(result.stdout)
        if not 0 < len(key) <= _MAX_KEY_BYTES:
            key[:] = bytes(len(key))
            raise RefreshAuthorizationError("the key file has an unsafe size")
        return key

    def _luks_devices(self, tokens: Sequence[str]) -> list[Path]:
        """Devices the kernel command line unlocks; else every LUKS device present.

        The command line names the root device in several forms across initramfs hooks, so
        named devices that exist are used exclusively. With none named, every LUKS device is
        tried and one match authorizes: the stick unlocks this machine's disk.
        """
        named: list[Path] = []
        for token in tokens:
            name, _, value = token.partition("=")
            spec = ""
            if name == "cryptdevice":
                spec = value.split(":", 1)[0]
            elif name in {"rd.luks.name", "luks.name"}:
                spec = "UUID=" + value.split("=", 1)[0].removeprefix("UUID=")
            elif name in {"rd.luks.uuid", "luks.uuid"}:
                spec = "UUID=" + value.removeprefix("UUID=")
            if spec and "=" not in spec:
                spec = "UUID=" + spec
            link = self._tagged_link(spec) if spec else None
            if link is not None and link.exists():
                named.append(link.resolve())
        if named:
            return named[:_MAX_LUKS_DEVICES]
        found: list[Path] = []
        try:
            entries = sorted(self.by_uuid.iterdir())
        except OSError as error:
            raise RefreshAuthorizationError("no disks are listed") from error
        deadline = time.monotonic() + _DISK_SCAN_SECONDS
        for entry in entries:
            if time.monotonic() > deadline:
                break
            device = entry.resolve()
            if device in found:
                continue
            probe = self.runner(
                (self.blkid, "-o", "value", "-s", "TYPE", str(device)),
                None,
                _LUKS_PROBE_SECONDS,
            )
            if probe.returncode == 0 and probe.stdout.strip() == b"crypto_LUKS":
                found.append(device)
            if len(found) == _MAX_LUKS_DEVICES:
                break
        return found

    def authorize(self) -> None:
        """Pass only when the stick is present and its key opens an enrolled LUKS device."""
        tokens = self._cmdline_tokens()
        uuid, filesystem, key_path = self._cryptkey(tokens)
        key = self._load_key(uuid, filesystem, key_path)
        try:
            devices = self._luks_devices(tokens)
            if not devices:
                raise RefreshAuthorizationError("no LUKS device was found")
            for device in devices:
                result = self.runner(
                    (
                        self.cryptsetup,
                        "luksOpen",
                        "--test-passphrase",
                        "--key-file",
                        "-",
                        str(device),
                    ),
                    key,
                    _LUKS_TEST_SECONDS,
                )
                if result.returncode == 0:
                    return
            raise RefreshAuthorizationError("the key does not unlock the disk")
        finally:
            key[:] = bytes(len(key))


_PEER_CREDENTIALS: Final = struct.Struct("3i")
_MAX_REQUEST_BYTES: Final = 4096


def _administrator_uid(destination_root: Path) -> int:
    contents = _read_path_regular(
        _destination(
            destination_root, "/etc/omarchy-privilege/administrator-enrollment-v1"
        ),
        128,
        label="administrator enrollment",
    )
    match = re.fullmatch(rb"version=1\nuid=([0-9]{1,9})\n", contents)
    if match is None:
        raise RootPreparationError("administrator enrollment is invalid")
    return int(match.group(1))


def handle_refresh_request(
    request: bytes,
    *,
    authorize: Callable[[], None],
    run_refresh: Callable[[], RefreshResult],
) -> dict[str, object]:
    """Authorize one parsed refresh request with the key stick, run it, and describe it.

    Only refresh is served here. Raising seat inbox generations stays a root-only command
    because the socket's caller is any process of the administrator's user.
    """
    try:
        document = _document_object(request, label="request")
        if document != {"op": "refresh"}:
            raise RootPreparationError("request is invalid")
        authorize()
        return {"ok": True, "output": run_refresh().line()}
    except RefreshAuthorizationError as error:
        return {
            "ok": False,
            "skip": True,
            "message": f"{error}; {_REFRESH_FALLBACK}",
        }
    except RefreshPolicyRefusal as error:
        return {"ok": False, "skip": True, "message": str(error)}
    except RootPreparationError as error:
        return {"ok": False, "message": str(error)}


def rate_limited(
    authorize: Callable[[], None],
    failure_marker: Path,
    *,
    now: Callable[[], float] = time.time,
) -> Callable[[], None]:
    """Space key checks at least 10 s apart, and 60 s apart after a failure.

    The records are the modification times of two root-owned files under /run: the failure
    marker, and a sibling attempt marker touched before every check of any outcome.
    """
    attempt_marker = failure_marker.with_suffix(".attempt")

    def age(path: Path) -> float | None:
        try:
            return now() - path.lstat().st_mtime
        except FileNotFoundError:
            return None
        except OSError as error:
            raise RefreshAuthorizationError(
                "the attempt record is unreadable"
            ) from error

    def touch(path: Path) -> None:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        os.close(descriptor)
        os.utime(path, (now(), now()), follow_symlinks=False)

    def guarded() -> None:
        failed = age(failure_marker)
        if failed is not None and 0 <= failed < _FAILURE_WINDOW_SECONDS:
            raise RefreshAuthorizationError(
                f"a key check failed {int(failed)} s ago; try again after"
                f" {_FAILURE_WINDOW_SECONDS} s"
            )
        attempted = age(attempt_marker)
        if attempted is not None and 0 <= attempted < _ATTEMPT_INTERVAL_SECONDS:
            raise RefreshAuthorizationError(
                f"a key check ran {int(attempted)} s ago; wait"
                f" {_ATTEMPT_INTERVAL_SECONDS} s between checks"
            )
        touch(attempt_marker)
        try:
            authorize()
        except RefreshAuthorizationError:
            touch(failure_marker)
            raise
        failure_marker.unlink(missing_ok=True)

    return guarded


def serve_refresh(
    *,
    destination_root: Path = Path("/"),
    stick: KeyStick | None = None,
    boot_sha256: str | None = None,
    required_uid: int = 0,
) -> int:
    """Answer one request on the connected socket that systemd passes as descriptor 0.

    SIGTERM raises RootPreparationError wherever the work is, so a refresh in progress takes
    its rollback path instead of dying between file replacements.
    """
    with _sigterm_as_error():
        return _serve_connection(destination_root, stick, boot_sha256, required_uid)


@contextmanager
def _sigterm_as_error() -> Iterator[None]:
    def terminate(_signal: int, _frame: object) -> None:
        raise RootPreparationError("the refresh was terminated")

    try:
        previous = signal.signal(signal.SIGTERM, terminate)
    except ValueError:
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _serve_connection(
    destination_root: Path,
    stick: KeyStick | None,
    boot_sha256: str | None,
    required_uid: int,
) -> int:

    connection = socket.socket(fileno=os.dup(0))
    connection.settimeout(30)
    try:
        peer_uid = _PEER_CREDENTIALS.unpack(
            connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size
            )
        )[1]
        buffer = b""
        while b"\n" not in buffer and len(buffer) <= _MAX_REQUEST_BYTES:
            chunk = connection.recv(_MAX_REQUEST_BYTES + 1 - len(buffer))
            if not chunk:
                break
            buffer += chunk
        if peer_uid != _administrator_uid(destination_root):
            response: dict[str, object] = {"ok": False, "message": "caller is refused"}
        elif len(buffer) > _MAX_REQUEST_BYTES:
            response = {"ok": False, "message": "request is too large"}
        else:
            response = _answer_locked(
                buffer.strip(), destination_root, stick, boot_sha256, required_uid
            )
        connection.settimeout(60)
        connection.sendall(json.dumps(response, separators=(",", ":")).encode() + b"\n")
    except OSError, RootPreparationError:
        return 1
    finally:
        connection.close()
    return 0


def _answer_locked(
    request: bytes,
    destination_root: Path,
    stick: KeyStick | None,
    boot_sha256: str | None,
    required_uid: int,
) -> dict[str, object]:
    """Hold the refresh lock across the key check; take the upgrade lock only afterwards.

    The key check can take minutes and is rate limited, so it must not hold off an upgrade.
    """
    _, state, lock = _local_state(destination_root)

    def run() -> RefreshResult:
        with _upgrade_lock(state, required_uid):
            return refresh(
                destination_root=destination_root,
                required_uid=required_uid,
                via_socket=True,
                locked=True,
                boot_sha256=boot_sha256,
            )

    try:
        _require_no_interrupted_recovery(state)
        with _refresh_lock(lock):
            _require_no_interrupted_recovery(state)
            return handle_refresh_request(
                request,
                authorize=rate_limited(
                    (KeyStick() if stick is None else stick).authorize,
                    _destination(
                        destination_root, "/run/omarchy-privilege-refresh.failed"
                    ),
                ),
                run_refresh=run,
            )
    except RootPreparationError as error:
        return {"ok": False, "message": str(error)}


def boot_refresh(
    *,
    destination_root: Path = Path("/"),
    stick: KeyStick | None = None,
    boot_sha256: str | None = None,
    required_uid: int = 0,
) -> int:
    """Reopen approval after boot under exactly the socket's authorization and policy.

    Expected reasons to do nothing (no stick, wrong key, disabled, deliberate maintenance)
    print one skip line and succeed; anything else is an error.
    """
    with _sigterm_as_error():
        response = _answer_locked(
            b'{"op":"refresh"}', destination_root, stick, boot_sha256, required_uid
        )
    text = (
        response.get("output")
        if response.get("ok") is True
        else response.get("message")
    )
    line = " ".join(str(text).split())
    if response.get("ok") is True:
        print(line)
        return 0
    if response.get("skip") is True:
        print(f"boot-refresh=skipped reason={line}")
        return 0
    print(f"boot-refresh=failed reason={line}", file=sys.stderr)
    return 1


def read_key_stick(device: str, filesystem: str, key_path: str) -> int:
    """Child entry: mount, read and unmount in this namespace; key on stdout, message on error."""
    try:
        if (
            os.getuid() != 0
            or not re.fullmatch(r"/dev/[0-9A-Za-z_./-]{1,64}", device)
            or ".." in device.split("/")
            or filesystem not in _CRYPTKEY_FILESYSTEMS
            or not _KEY_PATH_PATTERN.fullmatch(key_path)
            or ".." in key_path.split("/")
        ):
            raise RefreshAuthorizationError("key stick arguments are refused")
        stick = KeyStick()
        if not stick.is_block_device(Path(device)):
            raise RefreshAuthorizationError("the key stick is not a block device")
        key = stick.read_stick(Path(device), filesystem, key_path)
    except OSError, RefreshAuthorizationError:
        return 2
    try:
        sys.stdout.buffer.write(key)
        sys.stdout.buffer.flush()
    finally:
        key[:] = bytes(len(key))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Prepare pinned input or invoke the installed fixed lifecycle helper."""
    parser = argparse.ArgumentParser(prog="omarchy-privilege-root")
    parser.add_argument("--inactive-template", action="store_true")
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in _LIFECYCLE:
        subcommands.add_parser(name)
    for name in ("check", "stage"):
        command = subcommands.add_parser(name)
        command.add_argument("--candidate", type=Path, required=True)
        command.add_argument("--manifest-sha256", required=True)
        command.add_argument("--upgrade-authorized", action="store_true")
    for name in (
        "upgrade-check",
        "upgrade-plan",
        "upgrade",
        "upgrade-resume",
        "upgrade-rollback",
    ):
        command = subcommands.add_parser(name)
        command.add_argument("--candidate-sha256", required=True)
        command.add_argument("--machine", choices=("main", "laptop"), required=True)
        command.add_argument(
            "--plan-sha256", required=name not in ("upgrade-check", "upgrade-plan")
        )
        if name == "upgrade-plan":
            for pin in (
                "policy-source-sha256",
                "policy-review-sha256",
                "policy-image-sha256",
                "target-user-release",
                "target-user-release-manifest-sha256",
                "target-generation",
            ):
                command.add_argument("--" + pin, required=True)
    for name in ("refresh", "serve-refresh", "boot-refresh", "sync-target-generations"):
        subcommands.add_parser(name)
    key_command = subcommands.add_parser("read-key-stick")
    for option in ("device", "fstype", "path"):
        key_command.add_argument("--" + option, required=True)
    enroll_command = subcommands.add_parser("enroll")
    enroll_command.add_argument("--candidate-sha256")
    enroll_command.add_argument("--plan-sha256")
    enroll_command.add_argument("--machine", choices=tuple(_MACHINE_HOSTNAMES))
    arguments = parser.parse_args(argv)
    if arguments.command in _LIFECYCLE or (
        arguments.command == "enroll" and arguments.inactive_template
    ):
        if arguments.inactive_template:
            print(
                f"omarchy-privilege-root: inactive template accepts {arguments.command}; no root lifecycle action was performed"
            )
            return 0
        try:
            _execute_runtime_lifecycle(_RUNTIME_OPERATIONS[arguments.command])
        except RootPreparationError as error:
            print(f"omarchy-privilege-root: {error}", file=sys.stderr)
            return 2
        return 0
    if arguments.inactive_template and arguments.command in {
        "refresh",
        "serve-refresh",
        "boot-refresh",
        "sync-target-generations",
    }:
        print(
            f"omarchy-privilege-root: inactive template accepts {arguments.command}; no root lifecycle action was performed"
        )
        return 0
    try:
        if arguments.command == "refresh":
            print(refresh().line())
            try:
                _enable_refresh_socket()
            except RootPreparationError as error:
                print(
                    f"omarchy-privilege-root: refresh socket not enabled: {error}",
                    file=sys.stderr,
                )
            try:
                enable_boot_refresh()
            except RootPreparationError as error:
                print(
                    f"omarchy-privilege-root: boot refresh not enabled: {error}",
                    file=sys.stderr,
                )
        elif arguments.command == "serve-refresh":
            return serve_refresh()
        elif arguments.command == "boot-refresh":
            return boot_refresh()
        elif arguments.command == "read-key-stick":
            return read_key_stick(arguments.device, arguments.fstype, arguments.path)
        elif arguments.command == "sync-target-generations":
            document = _document_object(
                sys.stdin.buffer.read(_MAX_REQUEST_BYTES + 1),
                label="target generations",
            )
            generations = {
                key: value for key, value in document.items() if isinstance(value, int)
            }
            if len(generations) != len(document):
                raise RootPreparationError("target generations are invalid")
            print(f"sync routes_raised={sync_target_generations(generations)}")
        elif arguments.command in (
            "upgrade-check",
            "upgrade-plan",
            "upgrade",
            "upgrade-resume",
            "upgrade-rollback",
        ):
            execute_upgrade(
                {"upgrade-resume": "resume", "upgrade-rollback": "rollback"}.get(
                    arguments.command, arguments.command
                ),
                arguments.candidate_sha256,
                arguments.plan_sha256,
                arguments.machine,
                preparation=(
                    arguments.policy_source_sha256,
                    arguments.policy_review_sha256,
                    arguments.policy_image_sha256,
                    arguments.target_user_release,
                    arguments.target_user_release_manifest_sha256,
                    arguments.target_generation,
                )
                if arguments.command == "upgrade-plan"
                else None,
            )
        elif arguments.command == "enroll":
            if (
                not isinstance(arguments.candidate_sha256, str)
                or not isinstance(arguments.plan_sha256, str)
                or arguments.machine not in _MACHINE_HOSTNAMES
            ):
                raise RootPreparationError("initial enrollment arguments are required")
            enroll(
                arguments.candidate_sha256,
                arguments.plan_sha256,
                machine=arguments.machine,
            )
            _enable_recovery_socket()
            print("omarchy-privilege-root: initial enrollment completed in maintenance")
        elif arguments.command == "check":
            check(arguments.candidate, arguments.manifest_sha256)
            print(
                "omarchy-privilege-root: candidate is inactive; lifecycle remains unavailable"
            )
        else:
            if arguments.upgrade_authorized:
                require_upgrade_authorization(arguments.manifest_sha256)
            stage(arguments.candidate, arguments.manifest_sha256)
            print(
                "omarchy-privilege-root: candidate staged; lifecycle remains unavailable"
            )
    except RootPreparationError as error:
        print(f"omarchy-privilege-root: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

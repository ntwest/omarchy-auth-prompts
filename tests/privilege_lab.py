"""Safe host-side interface for the disposable privilege proof guest."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

MAX_REPORT_BYTES = 65_536
MAX_EVENTS = 128
_BOOTSTRAP_CHECKS = frozenset(
    {"real_setuid_transition", "no_host_directory_or_usb", "guest_fs_verity_capable"}
)
_POLICY_CHECKS = frozenset(
    {
        "all_eight_sources_covered",
        "absent_sources_are_empty_layers",
        "escaping_symlink_refused",
        "host_edit_cannot_change_pending_decision",
        "retained_or_dynamic_profile_refused",
        "ambiguous_exec_mapping_refused",
        "policy_denials_and_admins_survive",
        "unrelated_retained_local_actions_preserved",
        "corrupt_image_refuses",
        "verified_stock_authority_identity",
        "maintenance_waits_for_auth_not_command",
        "maintenance_uses_live_policy",
        "reenable_requires_new_snapshot",
        "reboot_requires_fresh_capture",
        "stock_authentication_pending_observed",
    }
)
_CRYPTO_CHECKS = frozenset(
    {
        "only_up_and_uv_together_accepted",
        "invalid_shortened_utf8_before_pin",
        "enrolled_sk_application_verified",
        "modified_bound_invocation_refused",
        "broker_role_and_purpose_separated",
        "proof_provider_manifest_accepted",
        "production_manifest_rejects_proof_provider",
        "verifier_never_opens_authenticator",
    }
)
_OUTCOME_CHECKS = frozenset(
    {
        "committed_result_never_becomes_not_started",
        "crash_before_commit_is_not_started",
        "crash_after_commit_remains_committed",
        "exec_before_response_remains_committed",
        "cancel_commit_race_linearized",
        "missing_or_corrupt_outcome_is_unknown",
    }
)
_SCOPE_CHECKS = frozenset(
    {
        "restart_record_refuses_until_closure",
        "child_and_grandchild_remain_remote",
        "closed_descriptors_remain_remote",
        "copied_descriptor_does_not_enroll_sibling",
        "uid_and_environment_forgery_refused",
        "unauthorized_cgroup_migration_refused",
        "missing_or_wrong_mode_refuses",
        "reparented_descendant_remains_remote",
        "explicit_closure_restores_local",
        "broker_unavailable_never_falls_back",
    }
) | _OUTCOME_CHECKS
_SCOPE_ATTACKS_CHECKS = frozenset(
    {
        "ptrace_attempt_refused",
        "memory_write_attempt_refused",
        "stale_pidfd_cannot_impersonate_scope",
    }
)
_AUTHORITY_CHECKS = frozenset(
    {
        "root_sender_subject_uid_accepted",
        "real_uid_and_environment",
        "command_cwd_is_root",
        "fd9_released_at_command_start",
        "target_turn_blocks_then_releases_during_command",
        "unrelated_turn_sender_rejected",
        "two_jobs_one_scope_fresh_ids",
        "old_receipt_refused_for_new_job",
        "second_fresh_approval_required",
        "disallowed_identity_rejected",
        "relative_path_refused",
        "unsupported_form_refused",
        "writable_executable_refused",
        "writable_ancestor_refused",
        "invalid_permissions_refused",
        "executable_replacement_refused",
        "non_root_response_sender_rejected",
        "uid_zero_response_subject_rejected",
        "cross_job_cookie_rejected",
        "agent_death_has_no_fallback",
        "native_denial_preserved",
        "implicit_authorization_requires_approval",
        "ptrace_attempt_refused",
        "memory_write_attempt_refused",
        "pid_reuse_refused",
        "cancel_before_commit_is_not_started",
        "seat_lock_before_commit_refuses",
        "disconnect_before_commit_refuses",
        "expiry_before_commit_refuses",
        "simultaneous_reverse_routes_no_deadlock",
        "seat_death_before_commit_closes_resources",
        "seat_death_after_commit_closes_resources",
        "post_commit_cancel_never_promises_nonexecution",
    }
) | _OUTCOME_CHECKS
_AUTHORITY_ONE_CHECKS = frozenset(
    {
        "root_sender_subject_uid_accepted",
        "real_uid_and_environment",
        "command_cwd_is_root",
        "fd9_released_at_command_start",
        "target_turn_blocks_then_releases_during_command",
        "unrelated_turn_sender_rejected",
    }
)
_CALLBACK_CHECKS = frozenset(
    {
        "non_root_response_sender_rejected",
        "uid_zero_response_subject_rejected",
        "disallowed_identity_rejected",
        "cross_job_cookie_rejected",
    }
)
_ADMISSION_CHECKS = frozenset(
    {
        "relative_path_refused",
        "unsupported_form_refused",
        "writable_executable_refused",
        "writable_ancestor_refused",
        "invalid_permissions_refused",
        "executable_replacement_refused",
    }
)
_LIFECYCLE_CHECKS = frozenset(
    {
        "agent_death_has_no_fallback",
        "native_denial_preserved",
        "implicit_authorization_requires_approval",
    }
)
_TIMING_CHECKS = frozenset(
    {"cancel_before_commit_is_not_started", "expiry_before_commit_refuses"}
)
_SEAT_LOSS_CHECKS = frozenset(
    {"seat_lock_before_commit_refuses", "disconnect_before_commit_refuses"}
)
_MULTIPLE_CHECKS = frozenset(
    {
        "two_jobs_one_scope_fresh_ids",
        "old_receipt_refused_for_new_job",
        "second_fresh_approval_required",
    }
)
_SEAT_DEATH_CHECKS = frozenset(
    {
        "seat_death_before_commit_closes_resources",
        "seat_death_after_commit_closes_resources",
        "post_commit_cancel_never_promises_nonexecution",
    }
)
_REVERSE_CHECKS = frozenset({"simultaneous_reverse_routes_no_deadlock"})
_SUITE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
_EVENT_TEXT = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_EVIDENCE_FIELDS = frozenset(
    {
        "image_sha256",
        "guest_source_sha256",
        "qemu_sha256",
        "qemu_package_sha256",
        "polkit_package_sha256",
        "polkit_package_source_url",
        "polkit_package_signature_status",
        "polkit_package_signer",
    }
)
_EVIDENCE_HASH_FIELDS = _EVIDENCE_FIELDS - {
    "polkit_package_source_url",
    "polkit_package_signature_status",
    "polkit_package_signer",
}
_POLICY_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "policy_source_manifest_sha256",
    "policy_seed_manifest_sha256",
    "policy_seed_iso_sha256",
    "profile_image_digest",
    "profile_verity_digest",
    "authority_pid",
    "authority_start_identity",
    "authority_bus_owner",
    "authority_mount_namespace",
    "previous_boot_identity",
    "current_boot_identity",
}
_POLICY_EVIDENCE_HASH_FIELDS = {
    "policy_source_manifest_sha256",
    "policy_seed_manifest_sha256",
    "policy_seed_iso_sha256",
    "profile_image_digest",
    "profile_verity_digest",
    "authority_start_identity",
    "authority_mount_namespace",
    "previous_boot_identity",
    "current_boot_identity",
}
_AUTHORITY_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_source_manifest_sha256",
    "authority_seed_manifest_sha256",
    "authority_seed_iso_sha256",
    "authority_public_key_sha256",
}
_SCOPE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "scope_source_manifest_sha256",
    "scope_seed_manifest_sha256",
    "scope_seed_iso_sha256",
}
_SCOPE_ATTACKS_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "scope_attacks_source_manifest_sha256",
    "scope_attacks_seed_manifest_sha256",
    "scope_attacks_seed_iso_sha256",
}
_AUTHORITY_ONE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_one_source_manifest_sha256",
    "authority_one_seed_manifest_sha256",
    "authority_one_seed_iso_sha256",
    "authority_one_public_key_sha256",
}
_CALLBACK_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_callbacks_source_manifest_sha256",
    "authority_callbacks_seed_manifest_sha256",
    "authority_callbacks_seed_iso_sha256",
}
_ADMISSION_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_admission_source_manifest_sha256",
    "authority_admission_seed_manifest_sha256",
    "authority_admission_seed_iso_sha256",
    "authority_admission_public_blob_sha256",
}
_LIFECYCLE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_lifecycle_source_manifest_sha256",
    "authority_lifecycle_seed_manifest_sha256",
    "authority_lifecycle_seed_iso_sha256",
    "authority_lifecycle_public_key_sha256",
    "authority_lifecycle_death_profile_sha256",
    "authority_lifecycle_deny_profile_sha256",
    "authority_lifecycle_implicit_profile_sha256",
}
_TIMING_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_timing_source_manifest_sha256",
    "authority_timing_seed_manifest_sha256",
    "authority_timing_seed_iso_sha256",
    "authority_timing_public_key_sha256",
}
_SEAT_LOSS_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_seat_loss_source_manifest_sha256",
    "authority_seat_loss_seed_manifest_sha256",
    "authority_seat_loss_seed_iso_sha256",
    "authority_seat_loss_public_key_sha256",
}
_MULTIPLE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_multiple_source_manifest_sha256",
    "authority_multiple_seed_manifest_sha256",
    "authority_multiple_seed_iso_sha256",
    "authority_multiple_public_key_sha256",
}
_SEAT_DEATH_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_seat_death_source_manifest_sha256",
    "authority_seat_death_seed_manifest_sha256",
    "authority_seat_death_seed_iso_sha256",
    "authority_seat_death_public_key_sha256",
}
_REVERSE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_reverse_source_manifest_sha256",
    "authority_reverse_seed_manifest_sha256",
    "authority_reverse_seed_iso_sha256",
    "authority_reverse_public_key_sha256",
}
_PROOF_EVIDENCE_HASH_FIELDS = {
    "authority_source_manifest_sha256",
    "authority_seed_manifest_sha256",
    "authority_seed_iso_sha256",
    "authority_public_key_sha256",
    "scope_source_manifest_sha256",
    "scope_seed_manifest_sha256",
    "scope_seed_iso_sha256",
    "scope_attacks_source_manifest_sha256",
    "scope_attacks_seed_manifest_sha256",
    "scope_attacks_seed_iso_sha256",
    "authority_one_source_manifest_sha256",
    "authority_one_seed_manifest_sha256",
    "authority_one_seed_iso_sha256",
    "authority_one_public_key_sha256",
    "authority_callbacks_source_manifest_sha256",
    "authority_callbacks_seed_manifest_sha256",
    "authority_callbacks_seed_iso_sha256",
    "authority_admission_source_manifest_sha256",
    "authority_admission_seed_manifest_sha256",
    "authority_admission_seed_iso_sha256",
    "authority_admission_public_blob_sha256",
    "authority_lifecycle_source_manifest_sha256",
    "authority_lifecycle_seed_manifest_sha256",
    "authority_lifecycle_seed_iso_sha256",
    "authority_lifecycle_public_key_sha256",
    "authority_lifecycle_death_profile_sha256",
    "authority_lifecycle_deny_profile_sha256",
    "authority_lifecycle_implicit_profile_sha256",
    "authority_timing_source_manifest_sha256",
    "authority_timing_seed_manifest_sha256",
    "authority_timing_seed_iso_sha256",
    "authority_timing_public_key_sha256",
    "authority_seat_loss_source_manifest_sha256",
    "authority_seat_loss_seed_manifest_sha256",
    "authority_seat_loss_seed_iso_sha256",
    "authority_seat_loss_public_key_sha256",
    "authority_multiple_source_manifest_sha256",
    "authority_multiple_seed_manifest_sha256",
    "authority_multiple_seed_iso_sha256",
    "authority_multiple_public_key_sha256",
    "authority_seat_death_source_manifest_sha256",
    "authority_seat_death_seed_manifest_sha256",
    "authority_seat_death_seed_iso_sha256",
    "authority_seat_death_public_key_sha256",
    "authority_reverse_source_manifest_sha256",
    "authority_reverse_seed_manifest_sha256",
    "authority_reverse_seed_iso_sha256",
    "authority_reverse_public_key_sha256",
}
_SUITE_CHECKS = {
    "bootstrap": _BOOTSTRAP_CHECKS,
    "crypto": _CRYPTO_CHECKS,
    "policy": _POLICY_CHECKS,
    "authority": _AUTHORITY_CHECKS,
    "authority-one": _AUTHORITY_ONE_CHECKS,
    "authority-callbacks": _CALLBACK_CHECKS,
    "authority-admission": _ADMISSION_CHECKS,
    "authority-lifecycle": _LIFECYCLE_CHECKS,
    "authority-timing": _TIMING_CHECKS,
    "authority-seat-loss": _SEAT_LOSS_CHECKS,
    "authority-multiple": _MULTIPLE_CHECKS,
    "authority-seat-death": _SEAT_DEATH_CHECKS,
    "authority-reverse": _REVERSE_CHECKS,
    "scope": _SCOPE_CHECKS,
    "scope-attacks": _SCOPE_ATTACKS_CHECKS,
}
_SUITE_EVIDENCE_FIELDS = {
    "bootstrap": _EVIDENCE_FIELDS,
    "crypto": _EVIDENCE_FIELDS,
    "policy": _POLICY_EVIDENCE_FIELDS,
    "authority": _AUTHORITY_EVIDENCE_FIELDS,
    "authority-one": _AUTHORITY_ONE_EVIDENCE_FIELDS,
    "authority-callbacks": _CALLBACK_EVIDENCE_FIELDS,
    "authority-admission": _ADMISSION_EVIDENCE_FIELDS,
    "authority-lifecycle": _LIFECYCLE_EVIDENCE_FIELDS,
    "authority-timing": _TIMING_EVIDENCE_FIELDS,
    "authority-seat-loss": _SEAT_LOSS_EVIDENCE_FIELDS,
    "authority-multiple": _MULTIPLE_EVIDENCE_FIELDS,
    "authority-seat-death": _SEAT_DEATH_EVIDENCE_FIELDS,
    "authority-reverse": _REVERSE_EVIDENCE_FIELDS,
    "scope": _SCOPE_EVIDENCE_FIELDS,
    "scope-attacks": _SCOPE_ATTACKS_EVIDENCE_FIELDS,
}
_POLKIT_PACKAGE_URL = "https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst"

type JsonValue = str | int | bool | list[JsonValue] | dict[str, JsonValue] | None



class ValidationError(ValueError):
    """The untrusted lab input did not match the reviewed contract."""


class LabExecutionError(RuntimeError):
    """The opt-in guest suite ended before producing a valid report."""


@dataclass(frozen=True, slots=True)
class ImageLock:
    """The reviewed image and detached-signature inputs."""

    filename: str
    sha256: str
    signature: str
    keyring: Path
    url: str = ""
    signature_url: str = ""
    trust_anchor: str = ""
    trust_anchor_sha256: str = ""
    trust_anchor_primary: str = ""
    signing_subkey: str = ""

    @classmethod
    def from_file(cls, path: Path) -> ImageLock:
        """Read the small TOML lock without accepting extra, unchecked fields."""
        import tomllib

        try:
            content = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ValidationError("image lock cannot be read") from exc
        required = {
            "filename",
            "sha256",
            "signature",
            "keyring",
            "trust_anchor",
            "trust_anchor_sha256",
            "trust_anchor_primary",
            "signing_subkey",
            "url",
            "signature_url",
        }
        if set(content) != required:
            raise ValidationError("image lock has unexpected fields")
        values: dict[str, str] = {}
        for name in required:
            value: object = content[name]
            if not isinstance(value, str) or not value:
                raise ValidationError("image lock has an invalid value")
            values[name] = value
        return cls(
            filename=values["filename"],
            sha256=values["sha256"],
            signature=values["signature"],
            keyring=Path(values["keyring"]),
            url=values["url"],
            signature_url=values["signature_url"],
            trust_anchor=str(path.parent.resolve() / values["trust_anchor"]),
            trust_anchor_sha256=values["trust_anchor_sha256"],
            trust_anchor_primary=values["trust_anchor_primary"],
            signing_subkey=values["signing_subkey"],
        )


def _is_regular_file(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1_048_576):
            digest.update(chunk)
    return digest.hexdigest()


def _signature_command(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            arguments, capture_output=True, check=False, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError("image signature verification is unavailable") from exc
    if result.returncode != 0:
        raise ValidationError("image signature verification failed")
    return result


def verify_image(path: Path, lock: ImageLock) -> None:
    """Require the pinned image and approved private Arch Boxes signature."""
    if path.name != lock.filename or not _is_regular_file(path):
        raise ValidationError("image path does not match the lock")
    if not re.fullmatch(r"[0-9a-f]{64}", lock.sha256):
        raise ValidationError("image lock digest is invalid")
    if not hmac.compare_digest(_digest(path), lock.sha256):
        raise ValidationError("image digest verification failed")
    signature = path.with_name(lock.signature)
    if not _is_regular_file(signature):
        raise ValidationError("image signature is missing")
    anchor = Path(lock.trust_anchor)
    if (
        not _is_regular_file(anchor)
        or _SHA256.fullmatch(lock.trust_anchor_sha256) is None
        or not hmac.compare_digest(_digest(anchor), lock.trust_anchor_sha256)
    ):
        raise ValidationError("approved image trust anchor digest verification failed")
    if re.fullmatch(r"[0-9A-F]{40}", lock.trust_anchor_primary) is None:
        raise ValidationError("approved image trust anchor fingerprint is invalid")
    if re.fullmatch(r"[0-9A-F]{40}", lock.signing_subkey) is None:
        raise ValidationError("approved image signing subkey is invalid")
    # Keep image trust separate from both package trust and the caller's GPG home.
    try:
        with tempfile.TemporaryDirectory(prefix="image-verification-", dir=path.parent) as temporary:
            private_home = Path(temporary)
            (private_home / ".nobackup").touch()
            keyring = private_home / "arch-boxes.gpg"
            gpg = ["gpg", "--no-options", "--homedir", str(private_home), "--batch"]
            keys = _signature_command([*gpg, "--with-colons", "--show-keys", str(anchor)])
            fingerprints = [
                fields[9]
                for line in keys.stdout.splitlines()
                if len(fields := line.split(":")) > 9 and fields[0] == "fpr"
            ]
            if not fingerprints or fingerprints[0] != lock.trust_anchor_primary:
                raise ValidationError("approved image trust anchor primary fingerprint mismatch")
            _signature_command([*gpg, "--dearmor", "--output", str(keyring), str(anchor)])
            result = _signature_command(
                [
                    "gpgv", "--homedir", str(private_home), "--status-fd", "1",
                    "--keyring", str(keyring), str(signature), str(path),
                ]
            )
            signatures = [
                line.split()
                for line in result.stdout.splitlines()
                if line.startswith("[GNUPG:] VALIDSIG ")
            ]
            if (
                len(signatures) != 1
                or len(signatures[0]) != 12
                or signatures[0][2] != lock.signing_subkey
                or signatures[0][-1] != lock.trust_anchor_primary
            ):
                raise ValidationError("image signature did not use the approved signing subkey")
    except OSError as exc:
        raise ValidationError("image signature verification is unavailable") from exc


@dataclass(frozen=True, slots=True)
class LabEvent:
    """A bounded public event, intentionally without command arguments or secrets."""

    phase: str
    request_id: str
    outcome: str


@dataclass(frozen=True, slots=True)
class LabReport:
    """The bounded facts returned from one guest suite."""

    passed: bool
    checks: dict[str, bool]
    events: tuple[LabEvent, ...]
    evidence: dict[str, str]


class LabTransport(Protocol):
    """The one operation needed to obtain a completed guest report."""

    def run_suite(self, name: str) -> Path:
        """Run one named suite and return its report path."""
        ...


@dataclass(frozen=True, slots=True)
class ShellLabTransport:
    """The real, explicit opt-in QEMU transport."""

    repository: Path

    def run_suite(self, name: str) -> Path:
        """Start the isolated harness, never a host authentication path."""
        if os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
            raise LabExecutionError(
                "native privilege lab requires OMARCHY_PRIVILEGE_LAB=1"
            )
        runner = self.repository / "privilege/lab/run.sh"
        result = subprocess.run(
            ["/bin/bash", str(runner), name],
            capture_output=True,
            check=False,
            text=True,
            timeout=1_200,
            cwd=self.repository,
        )
        if result.returncode != 0:
            raise LabExecutionError("native privilege lab suite failed")
        return self.repository / ".privilege-build/reports" / f"{name}.json"


@dataclass(slots=True)
class _ReportDecoder:
    """A deliberately small typed JSON reader for the bounded guest protocol."""

    source: str
    position: int = 0

    def decode(self) -> JsonValue:
        value = self._value()
        self._space()
        if self.position != len(self.source):
            raise ValidationError("guest report is malformed")
        return value

    def _value(self) -> JsonValue:
        self._space()
        if self.position == len(self.source):
            raise ValidationError("guest report is malformed")
        token = self.source[self.position]
        if token == "{":
            return self._mapping()
        if token == "[":
            return self._list()
        if token == '"':
            return self._string()
        if self.source.startswith("true", self.position):
            self.position += 4
            return True
        if self.source.startswith("false", self.position):
            self.position += 5
            return False
        if self.source.startswith("null", self.position):
            self.position += 4
            return None
        return self._integer()

    def _mapping(self) -> dict[str, JsonValue]:
        self.position += 1
        self._space()
        values: dict[str, JsonValue] = {}
        if self._consume("}"):
            return values
        while True:
            self._space()
            if self.position == len(self.source) or self.source[self.position] != '"':
                raise ValidationError("guest report is malformed")
            key = self._string()
            self._space()
            if not self._consume(":") or key in values:
                raise ValidationError("guest report is malformed")
            values[key] = self._value()
            self._space()
            if self._consume("}"):
                return values
            if not self._consume(","):
                raise ValidationError("guest report is malformed")

    def _list(self) -> list[JsonValue]:
        self.position += 1
        self._space()
        values: list[JsonValue] = []
        if self._consume("]"):
            return values
        while True:
            values.append(self._value())
            self._space()
            if self._consume("]"):
                return values
            if not self._consume(","):
                raise ValidationError("guest report is malformed")

    def _string(self) -> str:
        self.position += 1
        result: list[str] = []
        escapes = {"\"": "\"", "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
        while self.position < len(self.source):
            character = self.source[self.position]
            self.position += 1
            if character == '"':
                return "".join(result)
            if ord(character) < 0x20:
                raise ValidationError("guest report is malformed")
            if character != "\\":
                result.append(character)
                continue
            if self.position == len(self.source):
                raise ValidationError("guest report is malformed")
            escaped = self.source[self.position]
            self.position += 1
            if escaped == "u":
                encoded = self.source[self.position : self.position + 4]
                if len(encoded) != 4 or re.fullmatch(r"[0-9a-fA-F]{4}", encoded) is None:
                    raise ValidationError("guest report is malformed")
                result.append(chr(int(encoded, 16)))
                self.position += 4
                continue
            replacement = escapes.get(escaped)
            if replacement is None:
                raise ValidationError("guest report is malformed")
            result.append(replacement)
        raise ValidationError("guest report is malformed")

    def _integer(self) -> int:
        start = self.position
        if self._consume("-"):
            pass
        if self.position == len(self.source) or not self.source[self.position].isdigit():
            raise ValidationError("guest report is malformed")
        if self.source[self.position] == "0":
            self.position += 1
        else:
            while self.position < len(self.source) and self.source[self.position].isdigit():
                self.position += 1
        return int(self.source[start : self.position])

    def _space(self) -> None:
        while self.position < len(self.source) and self.source[self.position] in " \t\r\n":
            self.position += 1

    def _consume(self, token: str) -> bool:
        if self.source.startswith(token, self.position):
            self.position += len(token)
            return True
        return False


def _required_mapping(value: JsonValue, fields: set[str]) -> Mapping[str, JsonValue]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValidationError("guest report has an invalid schema")
    return value


def _event(value: JsonValue) -> LabEvent:
    event = _required_mapping(value, {"phase", "request_id", "outcome"})
    phase = event["phase"]
    request_id = event["request_id"]
    outcome = event["outcome"]
    if (
        not isinstance(phase, str)
        or not isinstance(request_id, str)
        or not isinstance(outcome, str)
        or _EVENT_TEXT.fullmatch(phase) is None
        or _EVENT_TEXT.fullmatch(request_id) is None
        or _EVENT_TEXT.fullmatch(outcome) is None
    ):
        raise ValidationError("guest report has an invalid event")
    return LabEvent(phase=phase, request_id=request_id, outcome=outcome)


def _read_report(path: Path, suite: str) -> LabReport:
    if not _is_regular_file(path):
        raise ValidationError("guest report is missing")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValidationError("guest report cannot be read") from exc
    if len(raw) > MAX_REPORT_BYTES:
        raise ValidationError("guest report is oversized")
    try:
        decoded = _ReportDecoder(raw.decode("utf-8")).decode()
    except UnicodeDecodeError as exc:
        raise ValidationError("guest report is malformed") from exc
    report = _required_mapping(
        decoded, {"version", "passed", "checks", "events", "evidence"}
    )
    version = report["version"]
    report_passed = report["passed"]
    if type(version) is not int or version != 1 or type(report_passed) is not bool:
        raise ValidationError("guest report has an unsupported version")
    checks_value = report["checks"]
    required_checks = _SUITE_CHECKS[suite]
    if not isinstance(checks_value, dict) or frozenset(checks_value) != required_checks:
        raise ValidationError("guest report has invalid checks")
    checks: dict[str, bool] = {}
    for name, check_passed in checks_value.items():
        if not _EVENT_TEXT.fullmatch(name) or type(check_passed) is not bool:
            raise ValidationError("guest report has invalid checks")
        checks[name] = check_passed
    if report_passed is not all(checks.values()):
        raise ValidationError("guest report has inconsistent status")
    events_value = report["events"]
    if not isinstance(events_value, list) or len(events_value) > MAX_EVENTS:
        raise ValidationError("guest report has invalid events")
    evidence_value = report["evidence"]
    required_evidence = _SUITE_EVIDENCE_FIELDS[suite]
    if not isinstance(evidence_value, dict) or frozenset(evidence_value) != required_evidence:
        raise ValidationError("guest report has invalid evidence")
    evidence: dict[str, str] = {}
    for name, value in evidence_value.items():
        if (
            _EVENT_TEXT.fullmatch(name) is None
            or not isinstance(value, str)
            or (
                name in _EVIDENCE_HASH_FIELDS | _POLICY_EVIDENCE_HASH_FIELDS | _PROOF_EVIDENCE_HASH_FIELDS
                and _SHA256.fullmatch(value) is None
            )
            or (name == "polkit_package_source_url" and value != _POLKIT_PACKAGE_URL)
            or (name == "polkit_package_signature_status" and value != "verified")
            or (name == "polkit_package_signer" and re.fullmatch(r"[0-9A-F]{40}", value) is None)
            or (name == "authority_pid" and (not value.isdecimal() or int(value) <= 0))
            or (name == "authority_bus_owner" and re.fullmatch(r":[0-9]+\.[0-9]+", value) is None)
        ):
            raise ValidationError("guest report has invalid evidence")
        evidence[name] = value
    if (
        suite == "policy"
        and report_passed
        and evidence["previous_boot_identity"] == evidence["current_boot_identity"]
    ):
        raise ValidationError("guest reboot evidence has identical boot identities")
    events = tuple(_event(value) for value in events_value)
    if suite != "bootstrap" and (
        len(events) != 1
        or events[0].phase != suite
        or events[0].request_id != f"{suite}-v1"
        or events[0].outcome != ("passed" if report_passed else "failed")
    ):
        raise ValidationError("guest report has invalid suite event")
    return LabReport(
        passed=report_passed,
        checks=checks,
        events=events,
        evidence=evidence,
    )


class PrivilegeVM:
    """Host-side runner for a disposable, opt-in native proof guest."""

    def __init__(self, transport: LabTransport | None = None) -> None:
        repository = Path(__file__).resolve().parent.parent
        self._transport: LabTransport = transport or ShellLabTransport(repository)

    def run_suite(self, name: str) -> LabReport:
        """Run a reviewed suite and parse only its bounded public report."""
        if _SUITE.fullmatch(name) is None or name not in _SUITE_CHECKS:
            raise ValidationError("guest suite name is invalid")
        return _read_report(self._transport.run_suite(name), name)

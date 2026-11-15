"""Strict, inactive staging for the incomplete remote-privilege release bundle.

This module accepts only a self-consistent production bundle.  It deliberately
records the broker as unavailable: the staged files cannot enable privilege
routing, start a service, alter SSH, or change polkit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from base64 import b64decode, b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, cast

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import TypeIs


_SHA256: Final = re.compile(r"[0-9a-f]{64}\Z")
_PUBLIC_KEY: Final = re.compile(
    r"(?:sk-)?ssh-ed25519(?:@openssh\.com)? [A-Za-z0-9+/]+={0,2}\Z"
)
_UNAVAILABLE_ROLES: Final = frozenset(
    {
        "helper_broker_popup_admission_sign",
        "helper_broker_sign",
        "helper_sign",
        "native_broker",
        "native_seat_observation_signer",
        "protocol",
        "privilege_popup_reply",
        "privilege_popup_verify",
        "root_seat_popup_service",
        "root_seat_inbox_configuration",
        "ui_manifest",
        "ui_shell",
        "ui_transport",
    }
)
_REVIEWED_LOCK: Final = "privilege/lab/reviewed-artifacts.lock.json"
_REVIEWED_LOCK_SHA256: Final = (
    "c63c98d33b291eb91e6affa2ecb6b44926db94e8c46d7c26c2a50f5b356267fc"
)
_TRUSTED_ROSTER: Final = "ssh/authorized_keys"
_TRUSTED_ROSTER_SHA256: Final = (
    "20ebe222dcebb89e38f6ee71463ba01f1d117b90fc4549f592f7da25f2fa0bf7"
)
_TRUSTED_KEY_FINGERPRINTS: Final = {
    "0406": "SHA256:v+/v9gjS6ojgZdvD/fMO6HsSeo0zeiCJMvLKPseVetA",
    "0407": "SHA256:Zu4xqFPW8D4nZh+bDX30Jvh7zZHDeGxiX3E9EQwRScw",
    "0408": "SHA256:CLsTKz+nfV2BmZNa1IYs6yfDTSBio6GIlMkC0H4YpsQ",
}
_REVIEWED_LOCK_NAMES: Final = {
    "helper_verify": ".privilege-build/crypto/review24-production/privilege-verify",
    "helper_manifest": ".privilege-build/crypto/review24-production/manifest.json",
}
_REVIEWED_PATHS: Final = {
    "helper_verify": "helpers/privilege-verify",
    "helper_manifest": "helpers/manifest.json",
}
# A production activation needs all of these separately reviewed roles. The
# repository currently has pins only for the two inactive helper artifacts
# above. Keeping this list here makes the absence explicit and prevents a
# future installer from treating the inactive manifest as activation evidence.
PRODUCTION_ARTIFACT_PATHS: Final = {
    "root_upgrade_coordinator": "root/upgrade.py",
    "native_upgrade_guard": "native/privilege-upgrade-guard",
    "native_maintenance_settle": "native/privilege-maintenance-settle",
    "native_reactivation_quiesce": "native/privilege-reactivation-quiesce",
    "helper_verify": "crypto/privilege-verify",
    "shared_busy": "user/lib/busy.py",
    "shared_diagnostics": "user/lib/diagnostics.py",
    "shared_fido_locks": "user/polkit-dialog/fido_locks.py",
    "shared_events": "user/lib/events.py",
    "shared_keys": "user/lib/keys.py",
    "shared_keyuse": "user/lib/keyuse.py",
    "shared_keywatch": "user/lib/keywatch.py",
    "shared_names": "user/lib/names.py",
    "shared_notices": "user/lib/notices.py",
    "shared_pam_waiter": "user/lib/pam_waiter.py",
    "shared_plugged_key": "user/lib/plugged_key.py",
    "shared_procs": "user/lib/procs.py",
    "shared_seat_agent_wire": "user/lib/seat_agent_wire.py",
    "shared_seat_context": "user/lib/seat_context.py",
    "shared_seat_job_runtime": "user/lib/seat_job_runtime.py",
    "shared_seat_pin": "user/lib/seat_pin.py",
    "shared_seat_policy": "user/lib/seat_policy.py",
    "shared_seat_profiles": "user/lib/seat_profiles.py",
    "shared_seat_request_details": "user/lib/seat_request_details.py",
    "shared_seat_remote": "user/lib/seat_remote.py",
    "shared_seat_session": "user/lib/seat_session.py",
    "shared_seat_session_protocol": "user/lib/seat_session_protocol.py",
    "shared_seat_session_runtime": "user/lib/seat_session_runtime.py",
    "shared_seat_supervisor": "user/lib/seat_supervisor.py",
    "shared_settings": "user/lib/settings.py",
    "shared_ssh_args": "user/lib/ssh_args.py",
    "shared_sshkey": "user/lib/sshkey.py",
    "shared_agent_context": "user/lib/agent_context.py",
    "shared_textutil": "user/lib/textutil.py",
    "shared_turns": "user/lib/turns.py",
    "shared_waiting": "user/lib/waiting.py",
    "shared_yk_has_cred": "user/lib/yk_has_cred.py",
    "shared_yk_serial": "user/lib/yk_serial.py",
    "helper_manifest": "crypto/manifest.json",
    "helper_sign": "crypto/privilege-sign",
    "helper_broker_sign": "crypto/privilege-broker-sign",
    "native_broker": "native/privilege-broker",
    "native_seat_inbox_controller": "native/privilege-seat-inbox-controller",
    "native_seat_inbox_relay": "native/privilege-seat-inbox-relay",
    "native_recovery_service": "native/privilege-recovery-service",
    "native_recovery_client": "native/privilege-recover",
    "native_activation_begin": "native/privilege-activation-transaction-begin",
    "native_admission_handoff": "native/privilege-admission-handoff",
    "native_protocol": "native/protocol-v2.json",
    "root_scoped_relay": "root/privilege-scoped-relay",
    "root_scoped_relay_launch": "root/privilege-scoped-relay-launch",
    "root_broker_relay": "root/privilege-broker-relay",
    "root_inbox_approval_helper": "root/privilege-inbox-approval",
    "policy_image_preparer": "native/policy-image-preparer",
    "native_invocation_inspector": "native/privilege-invocation-inspect",
    "native_policy_checker": "native/privilege-policy-check",
    "policy_image_manifest": "policy/profile-manifest.json",
    "policy_image_snapshot": "policy/profile.squashfs",
    "root_policy": "root/root-policy-v1.json",
    "root_seat_inbox_configuration": "root/seat-inbox-v1.json",
    "root_lifecycle_executor": "root/install-root.py",
    "root_identity_preparer": "root/prepare-identity.py",
    "root_policy_preparer": "root/prepare-policy.py",
    "root_policy_image_builder": "root/build-policy-image.py",
    "root_broker_control": "root/broker-control.py",
    "root_runtime_lifecycle": "root/lifecycle.py",
    "root_broker_unit": "packaging/omarchy-privilege-broker.service",
    "root_seat_unit": "packaging/omarchy-privilege-seat.service",
    "root_boot_guard_unit": "packaging/omarchy-privilege-boot-disable.service",
    "root_boot_refresh_unit": "packaging/omarchy-privilege-boot-refresh.service",
    "root_recovery_socket": "packaging/omarchy-privilege-recovery.socket",
    "root_recovery_unit": "packaging/omarchy-privilege-recovery.service",
    "root_recovery_policy": "packaging/org.omarchy.privilege.recovery.policy",
    "root_refresh_socket": "packaging/omarchy-privilege-refresh.socket",
    "root_refresh_unit": "packaging/omarchy-privilege-refresh@.service",
    "privilege_popup_verify": "root/privilege-popup-verify",
    "privilege_popup_reply": "root/privilege-popup-reply",
    "root_seat_popup_service": "root/privilege-seat-popup-service",
    "policy_transition": "packaging/policy-transition",
    "privilege_seat_entrypoint": "user/bin/privilege-seat",
    "privilege_test_remote_entrypoint": "user/bin/privilege-test-remote",
    "privilege_connection_entrypoint": "user/bin/privilege-connection",
    "privilege_refresh_entrypoint": "user/bin/privilege-refresh",
    "privilege_ssh_entrypoint": "user/bin/privilege-ssh",
    "privilege_ssh_target_entrypoint": "user/bin/privilege-ssh-entry",
    "privilege_connection": "user/lib/privilege_connection.py",
    "privilege_borrowed_ssh": "user/lib/privilege_borrowed_ssh.py",
    "privilege_refresh": "user/lib/privilege_refresh.py",
    "privilege_entry_contracts": "user/lib/privilege_entry_contracts.py",
    "privilege_entry_runtime": "user/lib/privilege_entry_runtime.py",
    "privilege_prepared_output": "user/lib/privilege_prepared_output.py",
    "privilege_inbox_wire": "user/lib/privilege_inbox_wire.py",
    "privilege_scope_launch": "user/lib/privilege_scope_launch.py",
    "privilege_scope_client": "user/lib/privilege_scope_client.py",
    "privilege_terminal_proxy": "user/lib/privilege_terminal_proxy.py",
    "privilege_status_native": "user/lib/privilege_status_native.py",
    "privilege_status_transport": "user/lib/privilege_status_transport.py",
    "privilege_requester_status_proof_wire": "user/lib/privilege_requester_status_proof_wire.py",
    "privilege_connection_cli": "user/lib/privilege_connection_cli.py",
    "privilege_broker_relay": "user/lib/privilege_broker_relay.py",
    "privilege_approval_turns": "user/lib/privilege_approval_turns.py",
    "privilege_challenge": "user/lib/privilege_challenge.py",
    "privilege_challenge_v2": "user/lib/privilege_challenge_v2.py",
    "privilege_client": "user/lib/privilege_client.py",
    "privilege_candidate_builder": "user/lib/privilege_candidate_builder.py",
    "privilege_cli": "user/lib/privilege_cli.py",
    "privilege_enrollment": "user/lib/privilege_enrollment.py",
    "privilege_enrollment_builder": "user/lib/privilege_enrollment_builder.py",
    "privilege_install": "user/lib/privilege_install.py",
    "privilege_invocation": "user/lib/privilege_invocation.py",
    "privilege_local_channel": "user/lib/privilege_local_channel.py",
    "privilege_master_provider": "user/lib/privilege_master_provider.py",
    "privilege_origin_relay_client": "user/lib/privilege_origin_relay_client.py",
    "privilege_origin_v2": "user/lib/privilege_origin_v2.py",
    "privilege_origin_wire": "user/lib/privilege_origin_wire.py",
    "privilege_requester_proof_client": "user/lib/privilege_requester_proof_client.py",
    "privilege_requester_proof_wire": "user/lib/privilege_requester_proof_wire.py",
    "privilege_pin": "user/lib/privilege_pin.py",
    "privilege_popup": "user/lib/privilege_popup.py",
    "privilege_popup_admission_wire": "user/lib/privilege_popup_admission_wire.py",
    "privilege_popup_adapter": "user/lib/privilege_popup_adapter.py",
    "privilege_popup_card_wire": "user/lib/privilege_popup_card_wire.py",
    "privilege_popup_context_socket": "user/lib/privilege_popup_context_socket.py",
    "privilege_popup_verifier": "user/lib/privilege_popup_verifier.py",
    "privilege_popup_verifier_entry": "user/lib/privilege_popup_verifier_entry.py",
    "privilege_popup_reply_entry": "user/lib/privilege_popup_reply_entry.py",
    "privilege_protocol": "user/lib/privilege_protocol.py",
    "privilege_protocol_v2": "user/lib/privilege_protocol_v2.py",
    "privilege_root_lifecycle": "user/lib/privilege_root_lifecycle.py",
    "privilege_root_seat_controller": "user/lib/privilege_root_seat_controller.py",
    "privilege_safe_logging": "user/lib/privilege_safe_logging.py",
    "privilege_root_seat_session": "user/lib/privilege_root_seat_session.py",
    "privilege_router": "user/lib/privilege_router.py",
    "privilege_route_client": "user/lib/privilege_route_client.py",
    "privilege_run_session": "user/lib/privilege_run_session.py",
    "privilege_run_driver": "user/lib/privilege_run_driver.py",
    "privilege_scoped_relay": "user/lib/privilege_scoped_relay.py",
    "privilege_scoped_relay_client": "user/lib/privilege_scoped_relay_client.py",
    "privilege_seat": "user/lib/privilege_seat.py",
    "privilege_seat_admission_channel": "user/lib/privilege_seat_admission_channel.py",
    "privilege_seat_admission_client": "user/lib/privilege_seat_admission_client.py",
    "privilege_seat_admission_wire": "user/lib/privilege_seat_admission_wire.py",
    "privilege_seat_approval_session": "user/lib/privilege_seat_approval_session.py",
    "privilege_seat_signing_client": "user/lib/privilege_seat_signing_client.py",
    "privilege_seat_signing_wire": "user/lib/privilege_seat_signing_wire.py",
    "privilege_seat_wire": "user/lib/privilege_seat_wire.py",
    "privilege_seat_v2": "user/lib/privilege_seat_v2.py",
    "privilege_ssh": "user/lib/privilege_ssh.py",
    "privilege_status": "user/lib/privilege_status.py",
    "privilege_status_client": "user/lib/privilege_status_client.py",
    "privilege_status_wire": "user/lib/privilege_status_wire.py",
    "privilege_stream_relay": "user/lib/privilege_stream_relay.py",
    "privilege_direct_queued_controller": "user/lib/privilege_direct_queued_controller.py",
    "privilege_direct_queued_wire": "user/lib/privilege_direct_queued_wire.py",
    "privilege_entry_transport": "user/lib/privilege_entry_transport.py",
    "privilege_queued_requester_client": "user/lib/privilege_queued_requester_client.py",
    "privilege_queued_requester_wire": "user/lib/privilege_queued_requester_wire.py",
    "privilege_inbox_dispatch": "user/lib/privilege_inbox_dispatch.py",
    "privilege_inbox_approval_entry": "user/lib/privilege_inbox_approval_entry.py",
    "privilege_inbox_freshness": "user/lib/privilege_inbox_freshness.py",
    "privilege_inbox_freshness_wire": "user/lib/privilege_inbox_freshness_wire.py",
    "privilege_inbox_frontend": "user/lib/privilege_inbox_frontend.py",
    "privilege_inbox_helper": "user/lib/privilege_inbox_helper.py",
    "privilege_inbox_helper_entry": "user/lib/privilege_inbox_helper_entry.py",
    "privilege_inbox_helper_wire": "user/lib/privilege_inbox_helper_wire.py",
    "privilege_inbox_management": "user/lib/privilege_inbox_management.py",
    "privilege_local_invocation": "user/lib/privilege_local_invocation.py",
    "privilege_queued_entry": "user/lib/privilege_queued_entry.py",
    "privilege_queued_runtime": "user/lib/privilege_queued_runtime.py",
    "privilege_interactive_runtime": "user/lib/privilege_interactive_runtime.py",
    "privilege_safe_diagnostic": "user/lib/privilege_safe_diagnostic.py",
    "privilege_ssh_session": "user/lib/privilege_ssh_session.py",
    "privilege_ssh_client": "user/lib/privilege_ssh_client.py",
    "privilege_ssh_entry": "user/lib/privilege_ssh_entry.py",
    "privilege_status_runtime": "user/lib/privilege_status_runtime.py",
    "privilege_cli_runtime": "user/lib/privilege_cli_runtime.py",
    "privilege_target_exchange": "user/lib/privilege_target_exchange.py",
    "privilege_target_client": "user/lib/privilege_target_client.py",
    "privilege_target_admission_probe": "user/lib/privilege_target_admission_probe.py",
    "privilege_target_ssh": "user/lib/privilege_target_ssh.py",
    "privilege_remote_broker": "user/lib/privilege_remote_broker.py",
    "privilege_target_verifier": "user/lib/privilege_target_verifier.py",
    "privilege_transport": "user/lib/privilege_transport.py",
    "privilege_test_remote": "user/lib/privilege_test_remote.py",
    "auth_card_source": "user/auth-ui/AuthCard.qml",
    "polkit_auth_card": "user/polkit-dialog/AuthUi/AuthCard.qml",
    "askpass_auth_card": "user/ssh-askpass/plugin/AuthUi/AuthCard.qml",
    "privilege_auth_card": "user/ssh-askpass/privilege-plugin/AuthUi/AuthCard.qml",
    "privilege_card_source": "user/ssh-askpass/plugin/PrivilegeCard.qml",
    "privilege_card_model_source": "user/ssh-askpass/plugin/PrivilegeModel.js",
    "privilege_card": "user/ssh-askpass/privilege-plugin/PrivilegeCard.qml",
    "privilege_card_model": "user/ssh-askpass/privilege-plugin/PrivilegeModel.js",
    "privilege_card_manifest": "user/ssh-askpass/privilege-plugin/manifest.json",
    "privilege_card_shell": "user/ssh-askpass/privilege-plugin/shell.qml",
    "privilege_transport_model": "user/ssh-askpass/privilege-plugin/TransportModel.js",
}
_ROOT_PAYLOADS: Final = {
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
    "policy_image_manifest": "/var/lib/omarchy-privilege/policy/profile-manifest.json",
    "policy_image_snapshot": "/var/lib/omarchy-privilege/policy/profile.squashfs",
    "root_policy": "/etc/omarchy-privilege/root-policy-v1.json",
    "root_seat_inbox_configuration": "/etc/omarchy-privilege/seat-inbox-v1.json",
    "root_lifecycle_executor": "/usr/libexec/omarchy-privilege/install-root.py",
    "root_identity_preparer": "/usr/libexec/omarchy-privilege/prepare-identity.py",
    "root_policy_preparer": "/usr/libexec/omarchy-privilege/prepare-policy.py",
    "root_policy_image_builder": "/usr/libexec/omarchy-privilege/build-policy-image.py",
    "root_broker_control": "/usr/libexec/omarchy-privilege/broker-control.py",
    "root_runtime_lifecycle": "/usr/libexec/omarchy-privilege/lifecycle.py",
    "root_broker_unit": "/usr/lib/systemd/system/omarchy-privilege-broker.service",
    "root_seat_unit": "/usr/lib/systemd/system/omarchy-privilege-seat.service",
    "root_boot_guard_unit": "/usr/lib/systemd/system/omarchy-privilege-boot-disable.service",
    "root_boot_refresh_unit": "/usr/lib/systemd/system/omarchy-privilege-boot-refresh.service",
    "root_recovery_socket": "/usr/lib/systemd/system/omarchy-privilege-recovery.socket",
    "root_recovery_unit": "/usr/lib/systemd/system/omarchy-privilege-recovery.service",
    "root_recovery_policy": "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy",
    "root_refresh_socket": "/usr/lib/systemd/system/omarchy-privilege-refresh.socket",
    "root_refresh_unit": "/usr/lib/systemd/system/omarchy-privilege-refresh@.service",
    "privilege_popup_verify": "/usr/libexec/omarchy-privilege/privilege-popup-verify",
    "privilege_popup_reply": "/usr/libexec/omarchy-privilege/privilege-popup-reply",
    "root_seat_popup_service": (
        "/usr/libexec/omarchy-privilege/privilege-seat-popup-service"
    ),
    "policy_transition": "/usr/lib/omarchy-privilege/policy-transition",
}
_USER_RELEASE_PAYLOAD_PREFIX: Final = (
    "/home/ntw/.local/share/omarchy-auth-prompts/releases/<release>/"
)
_EXECUTABLE_ROLES: Final = frozenset(
    {
        "root_upgrade_coordinator",
        "native_upgrade_guard",
        "native_maintenance_settle",
        "native_reactivation_quiesce",
        "helper_verify",
        "helper_sign",
        "helper_broker_sign",
        "native_broker",
        "native_seat_inbox_controller",
        "native_seat_inbox_relay",
        "native_recovery_service",
        "native_recovery_client",
        "native_activation_begin",
        "native_admission_handoff",
        "root_scoped_relay",
        "root_scoped_relay_launch",
        "root_broker_relay",
        "root_inbox_approval_helper",
        "policy_image_preparer",
        "native_invocation_inspector",
        "native_policy_checker",
        "root_lifecycle_executor",
        "root_identity_preparer",
        "root_policy_preparer",
        "root_policy_image_builder",
        "root_broker_control",
        "root_runtime_lifecycle",
        "policy_transition",
        "privilege_popup_verify",
        "privilege_popup_reply",
        "root_seat_popup_service",
        "privilege_seat_entrypoint",
        "privilege_test_remote_entrypoint",
        "privilege_connection_entrypoint",
        "privilege_refresh_entrypoint",
    }
)
PRODUCTION_ARTIFACT_PAYLOADS: Final = {
    role: (
        _USER_RELEASE_PAYLOAD_PREFIX + path.removeprefix("user/")
        if path.startswith("user/")
        else _ROOT_PAYLOADS[role]
    )
    for role, path in PRODUCTION_ARTIFACT_PATHS.items()
}
PRODUCTION_ARTIFACT_OWNERS: Final = {
    role: "ntw" if path.startswith("user/") else "root"
    for role, path in PRODUCTION_ARTIFACT_PATHS.items()
}
PRODUCTION_ARTIFACT_MODES: Final = {
    role: 0o755 if role in _EXECUTABLE_ROLES else 0o644
    for role in PRODUCTION_ARTIFACT_PATHS
}
PRODUCTION_ARTIFACT_ROLES: Final = frozenset(PRODUCTION_ARTIFACT_PATHS)


class PrivilegeBundleError(ValueError):
    """A privilege bundle is incomplete, unsafe, or cannot remain inactive."""


class PrivilegeLifecycleUnavailable(PrivilegeBundleError):
    """Activation lacks the independent review material it requires."""


@dataclass(frozen=True, slots=True)
class Artifact:
    """One closed-role file copied into an inactive release."""

    role: str
    path: str
    sha256: str
    payload: str | None = None
    owner: str | None = None
    mode: int | None = None


@dataclass(frozen=True, slots=True)
class ArtifactPin:
    """A bundle path and digest that are fixed by the reviewed artifact lock."""

    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class StagedPrivilegeBundle:
    """The copied bundle and its explicit unavailable state."""

    destination: Path
    selected_keys: Mapping[str, str]
    protocol_version: int


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise PrivilegeBundleError(f"duplicate JSON field: {key}")
        value[key] = item
    return value


def _json_bytes(data: bytes, label: str) -> dict[str, object]:
    try:
        decoded: object = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_object
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PrivilegeBundleError(f"invalid bundle JSON: {label}") from error
    return _mapping(decoded, f"bundle JSON is not an object: {label}")


def _json(path: Path) -> dict[str, object]:
    try:
        return _json_bytes(path.read_bytes(), path.name)
    except OSError as error:
        raise PrivilegeBundleError(f"invalid bundle JSON: {path.name}") from error


def _mapping(value: object, message: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise PrivilegeBundleError(message)
    untyped = cast("dict[object, object]", value)
    if any(not isinstance(key, str) for key in untyped):
        raise PrivilegeBundleError(message)
    return {key: item for key, item in untyped.items() if isinstance(key, str)}


def _is_object_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _objects(value: object, message: str) -> list[object]:
    if not _is_object_list(value):
        raise PrivilegeBundleError(message)
    return value


def _safe_relative(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or "\0" in value
    ):
        raise PrivilegeBundleError("bundle artifact path is invalid")
    path = Path(value)
    if path == Path() or ".." in path.parts:
        raise PrivilegeBundleError("bundle artifact path escapes its bundle")
    return value


def _safe_regular(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise PrivilegeBundleError(f"missing bundle artifact: {path}") from error
    if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) & 0o022:
        raise PrivilegeBundleError(f"unsafe bundle artifact: {path}")


def _read_regular(path: Path) -> bytes:
    _safe_regular(path)
    try:
        return path.read_bytes()
    except OSError as error:
        raise PrivilegeBundleError(f"cannot read bundle artifact: {path}") from error


def _safe_directory(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise PrivilegeBundleError(f"missing bundle directory: {path}") from error
    if not stat.S_ISDIR(details.st_mode) or stat.S_IMODE(details.st_mode) & 0o022:
        raise PrivilegeBundleError(f"unsafe bundle directory: {path}")


def reviewed_inactive_artifact_pins() -> dict[str, ArtifactPin]:
    """Load the immutable review pins for the only artifacts ready to stage."""
    root = Path(__file__).resolve().parent.parent
    lock_path = root / _REVIEWED_LOCK
    lock_bytes = _read_regular(lock_path)
    if hashlib.sha256(lock_bytes).hexdigest() != _REVIEWED_LOCK_SHA256:
        raise PrivilegeBundleError(
            "reviewed artifact lock differs from its trusted pin"
        )
    lock = _json_bytes(lock_bytes, lock_path.name)
    if lock.get("version") != 1:
        raise PrivilegeBundleError("reviewed artifact lock version differs")
    entries = _mapping(lock.get("artifacts"), "reviewed artifact lock is invalid")
    result: dict[str, ArtifactPin] = {}
    for role, name in _REVIEWED_LOCK_NAMES.items():
        digest = entries.get(name)
        path = _REVIEWED_PATHS[role]
        if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
            raise PrivilegeBundleError("reviewed artifact lock is invalid")
        result[role] = ArtifactPin(path=path, sha256=digest)
    return result


def _artifacts(value: object) -> tuple[Artifact, ...]:
    mapping = _mapping(value, "bundle does not have the exact required artifacts")
    trusted = reviewed_inactive_artifact_pins()
    if frozenset(mapping) != frozenset(trusted):
        raise PrivilegeBundleError("bundle does not have the exact required artifacts")
    result: list[Artifact] = []
    seen_paths: set[str] = set()
    for role in sorted(trusted):
        entry = _mapping(mapping[role], f"invalid bundle artifact: {role}")
        if frozenset(entry) != frozenset({"path", "sha256"}):
            raise PrivilegeBundleError(f"invalid bundle artifact: {role}")
        path = _safe_relative(entry["path"])
        digest = entry["sha256"]
        pin = trusted[role]
        if (
            not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
            or path in seen_paths
        ):
            raise PrivilegeBundleError(f"invalid bundle artifact: {role}")
        if path != pin.path:
            raise PrivilegeBundleError(
                f"bundle artifact must use a dedicated path: {role}"
            )
        if digest != pin.sha256:
            raise PrivilegeBundleError(
                f"bundle artifact is not independently reviewed: {role}"
            )
        seen_paths.add(path)
        result.append(Artifact(role=role, path=path, sha256=digest))
    return tuple(result)


def _fingerprint(public_key: str) -> str:
    parts = public_key.split(" ")
    if len(parts) != 2:
        raise PrivilegeBundleError("trusted SSH key is invalid")
    try:
        wire = b64decode(parts[1], validate=True)
    except ValueError as error:
        raise PrivilegeBundleError("trusted SSH key is invalid") from error
    digest = hashlib.sha256(wire).digest()
    return "SHA256:" + b64encode(digest).decode("ascii").rstrip("=")


def _trusted_selected_keys() -> dict[str, str]:
    """Read the reviewed roster only after pinning it and its raw key fingerprints."""
    root = Path(__file__).resolve().parent.parent
    roster_path = root / _TRUSTED_ROSTER
    roster = _read_regular(roster_path)
    if hashlib.sha256(roster).hexdigest() != _TRUSTED_ROSTER_SHA256:
        raise PrivilegeBundleError("trusted SSH roster differs from its reviewed pin")
    records: dict[str, str] = {}
    try:
        lines = roster.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise PrivilegeBundleError("trusted SSH roster is invalid") from error
    for line in lines:
        fields = line.split()
        if len(fields) != 4 or fields[0] != "verify-required":
            continue
        public_key = " ".join(fields[1:3])
        comment = fields[3]
        if not comment.startswith("ntw@yk-"):
            continue
        label = comment.removeprefix("ntw@yk-")
        if (
            label in records
            or label not in _TRUSTED_KEY_FINGERPRINTS
            or _PUBLIC_KEY.fullmatch(public_key) is None
        ):
            raise PrivilegeBundleError("trusted SSH roster is invalid")
        if _fingerprint(public_key) != _TRUSTED_KEY_FINGERPRINTS[label]:
            raise PrivilegeBundleError("trusted SSH roster key fingerprint differs")
        records[label] = public_key
    if frozenset(records) != frozenset(_TRUSTED_KEY_FINGERPRINTS):
        raise PrivilegeBundleError("trusted SSH roster is incomplete")
    return records


def _keys(value: object) -> dict[str, str]:
    mapping = _mapping(value, "bundle must bind exactly the trusted security keys")
    if frozenset(mapping) != frozenset(_TRUSTED_KEY_FINGERPRINTS):
        raise PrivilegeBundleError("bundle must bind exactly the trusted security keys")
    trusted = _trusted_selected_keys()
    keys: dict[str, str] = {}
    for label in sorted(_TRUSTED_KEY_FINGERPRINTS):
        entry = _mapping(mapping[label], f"invalid selected key record: {label}")
        if frozenset(entry) != frozenset({"public_key", "sha256"}):
            raise PrivilegeBundleError(f"invalid selected key record: {label}")
        public_key, digest = entry["public_key"], entry["sha256"]
        if (
            not isinstance(public_key, str)
            or _PUBLIC_KEY.fullmatch(public_key) is None
            or not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
            or hashlib.sha256(public_key.encode()).hexdigest() != digest
            or public_key != trusted[label]
        ):
            raise PrivilegeBundleError(f"selected key binding differs: {label}")
        keys[label] = public_key
    if len(set(keys.values())) != len(keys):
        raise PrivilegeBundleError("selected privilege keys must be distinct")
    return keys


def _check_semantic_artifacts(bundle: Path, artifacts: Mapping[str, Artifact]) -> None:
    helper = _json(bundle / artifacts["helper_manifest"].path)
    required_helper = {
        "schema": 1,
        "mode": "production",
        "proof_provider": False,
    }
    if any(helper.get(key) != expected for key, expected in required_helper.items()):
        raise PrivilegeBundleError("bundle contains a proof or non-production helper")


def _unavailable_roles(value: object) -> None:
    values = _objects(value, "bundle unavailable roles are invalid")
    roles: list[str] = []
    for role in values:
        if not isinstance(role, str):
            raise PrivilegeBundleError("bundle unavailable roles are invalid")
        roles.append(role)
    if len(roles) != len(set(roles)) or frozenset(roles) != _UNAVAILABLE_ROLES:
        raise PrivilegeBundleError("bundle unavailable roles differ")


def _exact_inactive_bundle_files(bundle: Path, artifacts: Sequence[Artifact]) -> None:
    expected = {"manifest.json", *(artifact.path for artifact in artifacts)}
    observed: set[str] = set()
    for path in bundle.rglob("*"):
        relative = str(path.relative_to(bundle))
        if path.is_symlink():
            raise PrivilegeBundleError(f"unsafe bundle link: {relative}")
        if path.is_dir():
            _safe_directory(path)
            continue
        if not path.is_file():
            raise PrivilegeBundleError(f"unsafe bundle entry: {relative}")
        observed.add(relative)
    if observed != expected:
        raise PrivilegeBundleError("bundle has missing or extra files")


def _safe_directory_details(details: os.stat_result, required_uid: int) -> bool:
    return (
        stat.S_ISDIR(details.st_mode)
        and details.st_uid == required_uid
        and not stat.S_IMODE(details.st_mode) & 0o022
    )


def _safe_regular_details(details: os.stat_result, required_uid: int) -> bool:
    return (
        stat.S_ISREG(details.st_mode)
        and details.st_uid == required_uid
        and not stat.S_IMODE(details.st_mode) & 0o022
    )


_DIRECTORY_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
_REGULAR_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW


def _activation_owner_uid() -> int:
    """Return the only owner accepted by production activation validation."""
    return 0


def _open_activation_directory(bundle: Path, required_uid: int) -> int:
    """Retain one no-follow handle for every candidate-tree operation."""
    try:
        descriptor = os.open(bundle, _DIRECTORY_FLAGS)
    except OSError as error:
        raise PrivilegeBundleError("activation bundle directory is unsafe") from error
    try:
        if not _safe_directory_details(os.fstat(descriptor), required_uid):
            raise PrivilegeBundleError("activation bundle directory is unsafe")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _open_activation_regular(directory: int, relative: str, required_uid: int) -> int:
    """Open one canonical candidate file without following a replaced parent."""
    current = os.dup(directory)
    try:
        parts = Path(relative).parts
        for component in parts[:-1]:
            try:
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=current)
            except OSError as error:
                raise PrivilegeBundleError("unsafe bundle path") from error
            os.close(current)
            current = child
            if not _safe_directory_details(os.fstat(current), required_uid):
                raise PrivilegeBundleError("unsafe bundle path")
        try:
            descriptor = os.open(parts[-1], _REGULAR_FLAGS, dir_fd=current)
        except OSError as error:
            raise PrivilegeBundleError("unsafe bundle path") from error
        if not _safe_regular_details(os.fstat(descriptor), required_uid):
            os.close(descriptor)
            raise PrivilegeBundleError("unsafe bundle path")
        return descriptor
    finally:
        os.close(current)


def _read_activation_regular(directory: int, relative: str, required_uid: int) -> bytes:
    descriptor = _open_activation_regular(directory, relative, required_uid)
    try:
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 65_536):
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as error:
        raise PrivilegeBundleError("cannot read activation bundle artifact") from error
    finally:
        os.close(descriptor)


def _sha256_descriptor(descriptor: int) -> str:
    digest = hashlib.sha256()
    try:
        while chunk := os.read(descriptor, 65_536):
            digest.update(chunk)
    except OSError as error:
        raise PrivilegeBundleError("cannot hash activation bundle artifact") from error
    return digest.hexdigest()


def validate_activation_bundle_tree(
    directory: int, artifacts: Sequence[Artifact], required_uid: int
) -> None:
    """Check the exact tree through retained descriptors before candidate hashing."""
    expected = {"manifest.json", *(artifact.path for artifact in artifacts)}
    observed: set[str] = set()

    def walk(parent: int, prefix: str) -> None:
        try:
            entries = list(os.scandir(parent))
        except OSError as error:
            raise PrivilegeBundleError(
                "activation bundle tree is unreadable"
            ) from error
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            try:
                details = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise PrivilegeBundleError(
                    "activation bundle tree is unreadable"
                ) from error
            if stat.S_ISLNK(details.st_mode):
                raise PrivilegeBundleError(f"unsafe bundle link: {relative}")
            if stat.S_ISDIR(details.st_mode):
                if not _safe_directory_details(details, required_uid):
                    raise PrivilegeBundleError(f"unsafe bundle directory: {relative}")
                try:
                    child = os.open(entry.name, _DIRECTORY_FLAGS, dir_fd=parent)
                except OSError as error:
                    raise PrivilegeBundleError("unsafe bundle path") from error
                try:
                    if not _safe_directory_details(os.fstat(child), required_uid):
                        raise PrivilegeBundleError(
                            f"unsafe bundle directory: {relative}"
                        )
                    walk(child, relative)
                finally:
                    os.close(child)
                continue
            if not _safe_regular_details(details, required_uid):
                raise PrivilegeBundleError(f"unsafe bundle artifact: {relative}")
            observed.add(relative)

    walk(directory, "")
    if observed != expected:
        raise PrivilegeBundleError("bundle has missing or extra files")


def _activation_artifacts(value: object) -> tuple[Artifact, ...]:
    """Check a future activation candidate structurally before refusing it.

    This deliberately does not accept candidate-supplied digests as trust.
    The separately reviewed full-role lock has not been created yet, so no
    activation candidate can pass this function.
    """
    artifacts = _mapping(value, "activation bundle production roles are invalid")
    if frozenset(artifacts) != PRODUCTION_ARTIFACT_ROLES:
        raise PrivilegeBundleError("activation bundle production roles differ")
    result: list[Artifact] = []
    seen_paths: set[str] = set()
    for role in PRODUCTION_ARTIFACT_ROLES:
        entry = _mapping(artifacts[role], f"activation artifact is invalid: {role}")
        if frozenset(entry) != frozenset(
            {"path", "sha256", "payload", "owner", "mode"}
        ):
            raise PrivilegeBundleError(f"activation artifact is invalid: {role}")
        path = _safe_relative(entry["path"])
        digest = entry["sha256"]
        payload = entry["payload"]
        owner = entry["owner"]
        mode = entry["mode"]
        if (
            not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
            or path in seen_paths
        ):
            raise PrivilegeBundleError(f"activation artifact is invalid: {role}")
        if path != PRODUCTION_ARTIFACT_PATHS[role]:
            raise PrivilegeBundleError(
                f"activation artifact must use its canonical path: {role}"
            )
        if (
            not isinstance(payload, str)
            or payload != PRODUCTION_ARTIFACT_PAYLOADS[role]
        ):
            raise PrivilegeBundleError(
                f"activation artifact must use its canonical payload: {role}"
            )
        if not isinstance(owner, str) or owner != PRODUCTION_ARTIFACT_OWNERS[role]:
            raise PrivilegeBundleError(
                f"activation artifact must use its canonical owner: {role}"
            )
        if type(mode) is not int or mode != PRODUCTION_ARTIFACT_MODES[role]:
            raise PrivilegeBundleError(
                f"activation artifact must use its canonical mode: {role}"
            )
        seen_paths.add(path)
        result.append(
            Artifact(
                role=role,
                path=path,
                sha256=digest,
                payload=payload,
                owner=owner,
                mode=mode,
            )
        )
    return tuple(result)


def _verify_activation_artifacts(
    directory: int, artifacts: Sequence[Artifact], required_uid: int
) -> None:
    """Hash only a complete tree that has already rejected every symlink."""
    for artifact in artifacts:
        descriptor = _open_activation_regular(directory, artifact.path, required_uid)
        try:
            actual = _sha256_descriptor(descriptor)
        finally:
            os.close(descriptor)
        if actual != artifact.sha256:
            raise PrivilegeBundleError(f"activation artifact differs: {artifact.role}")


def require_reviewed_activation_bundle(bundle: Path) -> None:
    """Refuse activation until every production role has an independent pin.

    Staging is intentionally narrower than activation. This check lets a
    future root lifecycle prove that a bundle has the complete production
    shape, but fails before any candidate key or digest becomes trusted.
    """
    if not bundle.is_absolute():
        raise PrivilegeBundleError("activation bundle path is invalid")
    required_uid = _activation_owner_uid()
    directory = _open_activation_directory(bundle, required_uid)
    try:
        manifest = _json_bytes(
            _read_activation_regular(directory, "manifest.json", required_uid),
            "manifest.json",
        )
        required_fields = frozenset(
            {
                "version",
                "state",
                "protocol_version",
                "proof_provider",
                "artifacts",
                "selected_keys",
            }
        )
        if (
            frozenset(manifest) != required_fields
            or manifest.get("version") != 1
            or manifest.get("state") != "ready"
            or manifest.get("protocol_version") != 2
            or manifest.get("proof_provider") is not False
        ):
            raise PrivilegeBundleError(
                "activation bundle is not a production version-two candidate"
            )
        artifacts = _activation_artifacts(manifest["artifacts"])
        _keys(manifest["selected_keys"])
        validate_activation_bundle_tree(directory, artifacts, required_uid)
        _verify_activation_artifacts(directory, artifacts, required_uid)
    finally:
        os.close(directory)
    raise PrivilegeLifecycleUnavailable(
        "reviewed production lock is absent; activation remains unavailable"
    )


def stage_privilege_bundle(destination: Path, bundle: Path) -> StagedPrivilegeBundle:
    """Copy an exact, production-only bundle to a new inactive release directory.

    The source must explicitly declare the broker unavailable.  A future root
    installer may consume this staged record only after it supplies a reviewed
    root broker and its separate authority checks.
    """
    _safe_directory(bundle)
    manifest_path = bundle / "manifest.json"
    manifest_bytes = _read_regular(manifest_path)
    manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = _json_bytes(manifest_bytes, manifest_path.name)
    expected_fields = frozenset(
        {
            "version",
            "state",
            "protocol_version",
            "proof_provider",
            "unavailable_roles",
            "artifacts",
            "selected_keys",
        }
    )
    if (
        frozenset(manifest) != expected_fields
        or manifest.get("version") != 1
        or manifest.get("state") != "inactive-unavailable"
        or manifest.get("protocol_version") != 1
        or manifest.get("proof_provider") is not False
    ):
        raise PrivilegeBundleError(
            "bundle is not an inactive unavailable version-one bundle"
        )
    _unavailable_roles(manifest["unavailable_roles"])
    artifact_list = _artifacts(manifest["artifacts"])
    artifacts = {artifact.role: artifact for artifact in artifact_list}
    keys = _keys(manifest["selected_keys"])
    _exact_inactive_bundle_files(bundle, artifact_list)
    for artifact in artifact_list:
        source = bundle / artifact.path
        _safe_regular(source)
        if _sha256(source) != artifact.sha256:
            raise PrivilegeBundleError(f"bundle artifact differs: {artifact.role}")
    _check_semantic_artifacts(bundle, artifacts)
    if destination.exists() or destination.is_symlink():
        raise PrivilegeBundleError(
            "inactive privilege bundle destination already exists"
        )
    destination.mkdir(mode=0o700, parents=True)
    try:
        for artifact in artifact_list:
            source = bundle / artifact.path
            target = destination / artifact.path
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(0o600)
            if _sha256(target) != artifact.sha256:
                raise PrivilegeBundleError(
                    f"staged privilege artifact changed: {artifact.role}"
                )
        copied_manifest = destination / "manifest.json"
        copied_manifest.write_bytes(manifest_bytes)
        copied_manifest.chmod(0o600)
        if _sha256(copied_manifest) != manifest_digest:
            raise PrivilegeBundleError("staged privilege manifest changed")
    except BaseException:
        # Destination is created by this call and sits under an inactive release stage.
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return StagedPrivilegeBundle(
        destination=destination, selected_keys=keys, protocol_version=1
    )

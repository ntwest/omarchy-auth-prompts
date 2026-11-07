"""Strict inactive staging contracts for remote privilege artifacts."""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
import runpy
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast

import privilege_install
import pytest
from privilege_install import (
    PrivilegeBundleError,
    PrivilegeLifecycleUnavailable,
    require_reviewed_activation_bundle,
    stage_privilege_bundle,
)

import install

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence


_REQUIRED_ROOT_ARTIFACTS = {
    "root_scoped_relay": "root/privilege-scoped-relay",
    "root_scoped_relay_launch": "root/privilege-scoped-relay-launch",
    "root_broker_relay": "root/privilege-broker-relay",
    "root_inbox_approval_helper": "root/privilege-inbox-approval",
    "root_seat_popup_service": "root/privilege-seat-popup-service",
}
_ROOT_PAYLOADS = {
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
    "root_recovery_socket": "/usr/lib/systemd/system/omarchy-privilege-recovery.socket",
    "root_recovery_unit": "/usr/lib/systemd/system/omarchy-privilege-recovery.service",
    "root_recovery_policy": "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy",
    "native_recovery_service": "/usr/libexec/omarchy-privilege/privilege-recovery-service",
    "native_recovery_client": "/usr/bin/privilege-recover",
    "native_activation_begin": (
        "/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin"
    ),
    "native_admission_handoff": (
        "/usr/libexec/omarchy-privilege/privilege-admission-handoff"
    ),
    "privilege_popup_verify": "/usr/libexec/omarchy-privilege/privilege-popup-verify",
    "privilege_popup_reply": "/usr/libexec/omarchy-privilege/privilege-popup-reply",
    "root_seat_popup_service": (
        "/usr/libexec/omarchy-privilege/privilege-seat-popup-service"
    ),
    "policy_maintenance_hook": (
        "/usr/share/libalpm/hooks/privilege-policy-maintenance.hook"
    ),
    "policy_transition": "/usr/lib/omarchy-privilege/policy-transition",
}
_EXECUTABLE_ROLES = frozenset(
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
    }
)


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _payload_path(role: str, source_path: str) -> str:
    if source_path.startswith("user/"):
        return (
            "/home/ntw/.local/share/omarchy-auth-prompts/releases/<release>/"
            + source_path.removeprefix("user/")
        )
    return _ROOT_PAYLOADS[role]


def test_inactive_staging_pins_review24_production_helpers() -> None:
    """Inactive staging uses the current reviewed production helper pair."""
    assert privilege_install.reviewed_inactive_artifact_pins() == {
        "helper_verify": privilege_install.ArtifactPin(
            path="helpers/privilege-verify",
            sha256="34e79b6cc498e51eb28bd888ae5e9711b96ddc6cf98d901eb9617935f40a3b77",
        ),
        "helper_manifest": privilege_install.ArtifactPin(
            path="helpers/manifest.json",
            sha256="53836090e85e0d60e8b3ba14501c0fe4273dd37d1dc18ca12c82627051e6e416",
        ),
    }


def _require_activation_bundle(bundle: Path) -> None:
    require_reviewed_activation_bundle(bundle)


@pytest.fixture(autouse=True)
def _test_activation_owner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(privilege_install, "_activation_owner_uid", os.getuid)


def _write(path: Path, value: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(value)
    path.chmod(0o600)


def _bundle(tmp_path: Path) -> Path:
    bundle = tmp_path / "bundle"
    bundle.mkdir(mode=0o700)
    files = {
        "helpers/privilege-verify": b"verifier\n",
        "helpers/manifest.json": json.dumps(
            {
                "schema": 1,
                "mode": "production",
                "proof_provider": False,
            }
        ).encode(),
    }
    roles = {
        "helper_verify": "helpers/privilege-verify",
        "helper_manifest": "helpers/manifest.json",
    }
    for relative, contents in files.items():
        _write(bundle / relative, contents)
    keys = {
        "0406": "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLXAAAAB3NzaDpudHc=",
        "0407": "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICOLfb8sDuYqE/H0ERmDpaRCLkGql1pgt1OEtSS/LEV9AAAAB3NzaDpudHc=",
    }
    manifest = {
        "version": 1,
        "state": "inactive-unavailable",
        "protocol_version": 1,
        "proof_provider": False,
        "unavailable_roles": [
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
        ],
        "artifacts": {
            role: {"path": relative, "sha256": _digest(files[relative])}
            for role, relative in roles.items()
        },
        "selected_keys": {
            label: {"public_key": public_key, "sha256": _digest(public_key.encode())}
            for label, public_key in keys.items()
        },
    }
    _write(bundle / "manifest.json", json.dumps(manifest, sort_keys=True).encode())
    return bundle


def _trust_fixture(monkeypatch: pytest.MonkeyPatch, bundle: Path) -> None:
    manifest = _manifest(bundle)
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, dict)
    artifact_values = cast("dict[str, object]", artifacts)
    pins: dict[str, privilege_install.ArtifactPin] = {}
    for role in ("helper_verify", "helper_manifest"):
        entry = artifact_values[role]
        assert isinstance(entry, dict)
        values = cast("dict[str, object]", entry)
        path, digest = values["path"], values["sha256"]
        assert isinstance(path, str)
        assert isinstance(digest, str)
        pins[role] = privilege_install.ArtifactPin(path=path, sha256=digest)
    monkeypatch.setattr(
        privilege_install, "reviewed_inactive_artifact_pins", lambda: pins
    )


def _manifest(bundle: Path) -> dict[str, object]:
    decoded: object = json.loads((bundle / "manifest.json").read_text())
    assert isinstance(decoded, dict)
    value = cast("dict[object, object]", decoded)
    assert all(isinstance(key, str) for key in value)
    return {key: item for key, item in value.items() if isinstance(key, str)}


def _save_manifest(bundle: Path, value: dict[str, object]) -> None:
    _write(bundle / "manifest.json", json.dumps(value, sort_keys=True).encode())


def _set_proof_provider(bundle: Path) -> None:
    _save_manifest(bundle, {**_manifest(bundle), "proof_provider": True})


def _set_ready(bundle: Path) -> None:
    _save_manifest(bundle, {**_manifest(bundle), "state": "ready"})


def _make_verifier_writable(bundle: Path) -> None:
    (bundle / "helpers/privilege-verify").chmod(0o660)


def _add_extra_file(bundle: Path) -> None:
    _write(bundle / "extra", b"unreviewed")


def _remove_helper_verifier(bundle: Path) -> None:
    (bundle / "helpers/privilege-verify").unlink()


def _production_activation_bundle(tmp_path: Path) -> Path:
    bundle = tmp_path / "candidate"
    bundle.mkdir()
    keys = {
        "0406": "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLXAAAAB3NzaDpudHc=",
        "0407": "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICOLfb8sDuYqE/H0ERmDpaRCLkGql1pgt1OEtSS/LEV9AAAAB3NzaDpudHc=",
    }
    paths = {
        **privilege_install.PRODUCTION_ARTIFACT_PATHS,
        **_REQUIRED_ROOT_ARTIFACTS,
    }
    roles = {
        role: {
            "path": path,
            "sha256": _digest(b"candidate"),
            "payload": _payload_path(role, path),
            "owner": "ntw" if path.startswith("user/") else "root",
            "mode": 0o755 if role in _EXECUTABLE_ROLES else 0o644,
        }
        for role, path in paths.items()
    }
    for entry in roles.values():
        path = entry["path"]
        assert isinstance(path, str)
        _write(bundle / path, b"candidate")
    _write(
        bundle / "manifest.json",
        json.dumps(
            {
                "version": 1,
                "state": "ready",
                "protocol_version": 2,
                "proof_provider": False,
                "artifacts": roles,
                "selected_keys": {
                    label: {
                        "public_key": public_key,
                        "sha256": _digest(public_key.encode()),
                    }
                    for label, public_key in keys.items()
                },
            }
        ).encode(),
    )
    return bundle


def _installed_privilege_payload_paths(root: Path) -> set[str]:
    release_files = set(install.RELEASE_FILES)
    assert "lib/*.py" in release_files
    assert "bin/privilege-seat" in release_files
    assert "bin/privilege-test-remote" in release_files
    assert "bin/privilege-connection" in release_files
    assert "bin/privilege-ssh" in release_files
    assert "bin/privilege-ssh-entry" in release_files
    payload = {
        "bin/privilege-seat",
        "bin/privilege-test-remote",
        "bin/privilege-connection",
        "bin/privilege-ssh",
        "bin/privilege-ssh-entry",
    }
    pending = list((root / "lib").glob("privilege_*.py"))
    visited: set[Path] = set()
    while pending:
        module = pending.pop()
        if module in visited:
            continue
        visited.add(module)
        for node in ast.walk(ast.parse(module.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            else:
                continue
            for name in names:
                dependency = root / "lib" / f"{name}.py"
                if dependency.is_file() and dependency not in visited:
                    pending.append(dependency)
    payload.update(str(path.relative_to(root)) for path in visited)
    payload.update(
        path
        for path in release_files
        if path
        in {
            "auth-ui/AuthCard.qml",
            "ssh-askpass/plugin/PrivilegeCard.qml",
            "ssh-askpass/plugin/PrivilegeModel.js",
        }
    )
    plugin_directory, plugin_files = install.PLUGINS["ntw.privilege-seat"]
    payload.update(f"{plugin_directory}/{name}" for name in plugin_files)
    payload.update(install.PRIVILEGE_PLUGIN_SHARED)
    payload.add("polkit-dialog/fido_locks.py")
    return {f"user/{path}" for path in payload}


def test_activation_bundle_role_catalogue_covers_every_install_boundary() -> None:
    expected_non_user = {
        "helper_verify": "crypto/privilege-verify",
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
        "root_recovery_socket": "packaging/omarchy-privilege-recovery.socket",
        "root_recovery_unit": "packaging/omarchy-privilege-recovery.service",
        "root_recovery_policy": "packaging/org.omarchy.privilege.recovery.policy",
        "native_protocol": "native/protocol-v2.json",
        "policy_image_preparer": "native/policy-image-preparer",
        "policy_image_manifest": "policy/profile-manifest.json",
        "policy_image_snapshot": "policy/profile.squashfs",
        "root_policy": "root/root-policy-v1.json",
        "root_seat_inbox_configuration": "root/seat-inbox-v1.json",
        "root_lifecycle_executor": "root/install-root.py",
        "root_identity_preparer": "root/prepare-identity.py",
        "root_policy_preparer": "root/prepare-policy.py",
        "root_policy_image_builder": "root/build-policy-image.py",
        "privilege_popup_verify": "root/privilege-popup-verify",
        "privilege_popup_reply": "root/privilege-popup-reply",
        "root_inbox_approval_helper": "root/privilege-inbox-approval",
        **_REQUIRED_ROOT_ARTIFACTS,
        "policy_maintenance_hook": "packaging/privilege-policy-maintenance.hook",
    }

    assert (
        expected_non_user.items() <= privilege_install.PRODUCTION_ARTIFACT_PATHS.items()
    )
    assert (
        _ROOT_PAYLOADS.items() <= privilege_install.PRODUCTION_ARTIFACT_PAYLOADS.items()
    )
    assert "broker_service" not in privilege_install.PRODUCTION_ARTIFACT_PATHS
    user_paths = {
        path
        for path in privilege_install.PRODUCTION_ARTIFACT_PATHS.values()
        if path.startswith("user/")
    }
    assert user_paths == _installed_privilege_payload_paths(
        Path(__file__).resolve().parent.parent
    )
    assert (
        frozenset(privilege_install.PRODUCTION_ARTIFACT_PATHS)
        == privilege_install.PRODUCTION_ARTIFACT_ROLES
    )
    assert (
        frozenset(privilege_install.PRODUCTION_ARTIFACT_PAYLOADS)
        == privilege_install.PRODUCTION_ARTIFACT_ROLES
    )
    assert (
        frozenset(privilege_install.PRODUCTION_ARTIFACT_OWNERS)
        == privilege_install.PRODUCTION_ARTIFACT_ROLES
    )
    assert (
        frozenset(privilege_install.PRODUCTION_ARTIFACT_MODES)
        == privilege_install.PRODUCTION_ARTIFACT_ROLES
    )
    assert privilege_install.PRODUCTION_ARTIFACT_MODES["root_broker_relay"] == 0o755
    assert (
        privilege_install.PRODUCTION_ARTIFACT_OWNERS["native_activation_begin"]
        == "root"
    )
    assert (
        privilege_install.PRODUCTION_ARTIFACT_MODES["native_activation_begin"] == 0o755
    )
    assert privilege_install.PRODUCTION_ARTIFACT_PAYLOADS[
        "native_activation_begin"
    ] == ("/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin")
    assert (
        privilege_install.PRODUCTION_ARTIFACT_OWNERS["native_admission_handoff"]
        == "root"
    )
    assert (
        privilege_install.PRODUCTION_ARTIFACT_MODES["native_admission_handoff"] == 0o755
    )
    assert privilege_install.PRODUCTION_ARTIFACT_PAYLOADS[
        "native_admission_handoff"
    ] == ("/usr/libexec/omarchy-privilege/privilege-admission-handoff")
    installer = runpy.run_path(
        str(
            Path(__file__).resolve().parent.parent
            / "privilege/packaging/install-root.py"
        )
    )
    destinations = cast("Mapping[str, str]", installer["_RUNTIME_DESTINATIONS"])
    assert destinations["native_activation_begin"] == (
        "/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin"
    )
    assert destinations["native_admission_handoff"] == (
        "/usr/libexec/omarchy-privilege/privilege-admission-handoff"
    )


def test_activation_bundle_rejects_a_symlinked_parent_before_hashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _production_activation_bundle(tmp_path)
    crypto = bundle / "crypto"
    safe_crypto = bundle / "safe-crypto"
    crypto.rename(safe_crypto)
    crypto.symlink_to(safe_crypto, target_is_directory=True)

    def must_not_hash(_descriptor: int) -> str:
        raise AssertionError("candidate artifact was hashed before tree validation")

    monkeypatch.setattr(privilege_install, "_sha256_descriptor", must_not_hash)

    with pytest.raises(PrivilegeBundleError, match="unsafe bundle link"):
        _require_activation_bundle(bundle)


def test_activation_bundle_rejects_parent_replacement_between_tree_check_and_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _production_activation_bundle(tmp_path)
    crypto = bundle / "crypto"
    replacement = bundle / "replacement-crypto"
    original_exact = privilege_install.validate_activation_bundle_tree
    replacement_inode: int | None = None

    def replace_after_tree_check(
        descriptor: int,
        artifacts: Sequence[privilege_install.Artifact],
        required_uid: int,
    ) -> None:
        nonlocal replacement_inode
        original_exact(descriptor, artifacts, required_uid)
        crypto.rename(replacement)
        replacement_inode = replacement.stat().st_ino
        crypto.symlink_to(replacement, target_is_directory=True)

    def hash_unchanged_descriptor(descriptor: int) -> str:
        assert (
            replacement_inode is None
            or os.fstat(descriptor).st_ino != replacement_inode
        )
        return _digest(b"candidate")

    monkeypatch.setattr(
        privilege_install, "validate_activation_bundle_tree", replace_after_tree_check
    )
    monkeypatch.setattr(
        privilege_install, "_sha256_descriptor", hash_unchanged_descriptor
    )

    with pytest.raises(PrivilegeBundleError, match="unsafe bundle path"):
        _require_activation_bundle(bundle)


@pytest.mark.parametrize(
    "missing_role", sorted(privilege_install.PRODUCTION_ARTIFACT_ROLES)
)
def test_activation_bundle_rejects_every_required_role_omission(
    tmp_path: Path,
    missing_role: str,
) -> None:
    bundle = _production_activation_bundle(tmp_path)
    manifest = _manifest(bundle)
    artifact_records = manifest["artifacts"]
    assert isinstance(artifact_records, dict)
    records = cast("dict[str, object]", artifact_records)
    del records[missing_role]
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match="production roles"):
        _require_activation_bundle(bundle)


def test_stage_copies_exact_inactive_bundle_and_never_activates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    _trust_fixture(monkeypatch, bundle)
    destination = tmp_path / "release/privilege/inactive"

    staged = stage_privilege_bundle(destination, bundle)

    assert staged.destination == destination
    assert staged.protocol_version == 1
    assert staged.selected_keys["0406"] != staged.selected_keys["0407"]
    assert (destination / "helpers/privilege-verify").read_bytes() == b"verifier\n"
    assert (
        stat.S_IMODE((destination / "helpers/privilege-verify").stat().st_mode) == 0o600
    )
    assert _manifest(destination)["state"] == "inactive-unavailable"
    assert not (destination / "native/privilege-broker").exists()


def test_stage_refuses_artifact_hashes_declared_only_by_candidate(
    tmp_path: Path,
) -> None:
    bundle = _bundle(tmp_path)

    with pytest.raises(PrivilegeBundleError, match="independently reviewed"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


@pytest.mark.parametrize(
    "mutate",
    [
        _set_proof_provider,
        _set_ready,
        _make_verifier_writable,
        _add_extra_file,
        _remove_helper_verifier,
    ],
)
def test_stage_refuses_nonproduction_unsafe_or_extra_bundle_files(
    tmp_path: Path,
    mutate: Callable[[Path], None],
) -> None:
    bundle = _bundle(tmp_path)
    mutate(bundle)

    with pytest.raises(PrivilegeBundleError):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_refuses_proof_helper_even_if_top_level_manifest_lies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    helper = bundle / "helpers/manifest.json"
    _write(helper, b'{"schema":1,"mode":"proof","proof_provider":true}')
    manifest = _manifest(bundle)
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, dict)
    artifact_values = cast("dict[str, object]", artifacts)
    entry = artifact_values["helper_manifest"]
    assert isinstance(entry, dict)
    entry_values = cast("dict[str, object]", entry)
    entry_values["sha256"] = _digest(helper.read_bytes())
    _save_manifest(bundle, manifest)
    _trust_fixture(monkeypatch, bundle)

    with pytest.raises(PrivilegeBundleError, match="proof"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_refuses_substituted_selected_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    _trust_fixture(monkeypatch, bundle)
    manifest = _manifest(bundle)
    keys = manifest["selected_keys"]
    assert isinstance(keys, dict)
    key_values = cast("dict[str, object]", keys)
    selected = key_values["0406"]
    assert isinstance(selected, dict)
    selected_values = cast("dict[str, object]", selected)
    selected_values["public_key"] = (
        "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
    )
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match="selected key"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_refuses_duplicate_manifest_fields(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    (bundle / "manifest.json").write_text('{"version":1,"version":1}')

    with pytest.raises(PrivilegeBundleError, match="duplicate"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_artifacts_refuse_top_level_manifest_path_alias(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    _trust_fixture(monkeypatch, bundle)
    manifest = _manifest(bundle)
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, dict)
    artifact_values = cast("dict[str, object]", artifacts)
    verifier = artifact_values["helper_verify"]
    assert isinstance(verifier, dict)
    verifier_values = cast("dict[str, object]", verifier)
    verifier_values["path"] = "helpers/./manifest.json"
    verifier_values["sha256"] = _digest((bundle / "helpers/manifest.json").read_bytes())
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match="dedicated"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_copies_validated_manifest_bytes_after_source_swaps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    _trust_fixture(monkeypatch, bundle)
    validated_manifest = (bundle / "manifest.json").read_bytes()

    def mutate_source_manifest(
        source: Path, _artifacts: Mapping[str, privilege_install.Artifact]
    ) -> None:
        assert source == bundle
        (source / "manifest.json").write_bytes(validated_manifest + b" ")

    monkeypatch.setattr(
        privilege_install, "_check_semantic_artifacts", mutate_source_manifest
    )

    staged = stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)

    assert (bundle / "manifest.json").read_bytes() != validated_manifest
    assert (staged.destination / "manifest.json").read_bytes() == validated_manifest


def test_build_stages_privilege_bundle_without_current_ssh_or_plugin_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    _trust_fixture(monkeypatch, bundle)
    home = tmp_path / "home"
    source = Path(install.__file__).resolve().parent
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_TEST", "1")
    monkeypatch.setenv("HOME", str(home))

    release = install.build(
        "inactive-v1",
        home=home,
        source=source,
        privilege_bundle=bundle,
        out=lambda _line: None,
    )

    layout = install.Layout(home)
    assert release == layout.releases / "inactive-v1"
    assert not layout.current.exists()
    assert not layout.bin.exists()
    assert not layout.plugins.exists()
    assert not (home / ".ssh").exists()
    assert (release / "privilege/inactive/manifest.json").is_file()
    assert (release / "bin/privilege-seat").is_file()
    assert install.LAUNCHERS["privilege-seat"] == "bin/privilege-seat"


def test_activation_bundle_requires_each_production_role_before_any_root_lifecycle(
    tmp_path: Path,
) -> None:
    bundle = tmp_path / "candidate"
    bundle.mkdir()
    _write(
        bundle / "manifest.json",
        json.dumps(
            {
                "version": 1,
                "state": "ready",
                "protocol_version": 2,
                "proof_provider": False,
                "artifacts": {},
                "selected_keys": {},
            }
        ).encode(),
    )

    with pytest.raises(PrivilegeBundleError, match="production roles"):
        _require_activation_bundle(bundle)


def test_activation_bundle_refuses_without_a_reviewed_full_production_lock(
    tmp_path: Path,
) -> None:
    bundle = _production_activation_bundle(tmp_path)

    with pytest.raises(PrivilegeLifecycleUnavailable, match="reviewed production lock"):
        _require_activation_bundle(bundle)


def test_activation_bundle_catalogue_requires_new_root_popup_and_observation_artifacts(
    tmp_path: Path,
) -> None:
    bundle = _production_activation_bundle(tmp_path)

    with pytest.raises(PrivilegeLifecycleUnavailable, match="reviewed production lock"):
        _require_activation_bundle(bundle)


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        (
            "payload",
            "/tmp/privilege-popup-verify",
            "canonical payload",
        ),
        ("owner", "ntw", "canonical owner"),
        ("mode", 0o777, "canonical mode"),
    ],
)
def test_activation_bundle_rejects_substituted_root_popup_payload_metadata(
    tmp_path: Path,
    field: str,
    replacement: int | str,
    message: str,
) -> None:
    bundle = _production_activation_bundle(tmp_path)
    manifest = _manifest(bundle)
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, dict)
    artifact_records = cast("dict[str, object]", artifacts)
    popup_verifier = artifact_records["privilege_popup_verify"]
    assert isinstance(popup_verifier, dict)
    popup_verifier_record = cast("dict[str, object]", popup_verifier)
    popup_verifier_record[field] = replacement
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match=message):
        _require_activation_bundle(bundle)


def test_activation_bundle_rejects_a_user_owned_candidate_before_reading_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _production_activation_bundle(tmp_path)
    monkeypatch.setattr(privilege_install, "_activation_owner_uid", lambda: 0)

    with pytest.raises(
        PrivilegeBundleError, match="activation bundle directory is unsafe"
    ):
        require_reviewed_activation_bundle(bundle)


def test_activation_bundle_rejects_a_source_checkout_before_reading_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkout = Path(__file__).resolve().parent.parent
    monkeypatch.setattr(privilege_install, "_activation_owner_uid", lambda: 0)

    with pytest.raises(
        PrivilegeBundleError, match="activation bundle directory is unsafe"
    ):
        require_reviewed_activation_bundle(checkout)


def test_activation_bundle_rejects_an_unpinned_selected_key_before_root_lifecycle(
    tmp_path: Path,
) -> None:
    bundle = _production_activation_bundle(tmp_path)
    manifest = _manifest(bundle)
    manifest["selected_keys"] = {
        "0406": {"public_key": "candidate", "sha256": _digest(b"candidate")},
        "0407": {
            "public_key": "candidate-2",
            "sha256": _digest(b"candidate-2"),
        },
    }
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match="selected key binding differs"):
        _require_activation_bundle(bundle)


@pytest.mark.parametrize(
    "command",
    [
        "enroll",
        "activate-profile",
        "reactivate",
        "maintenance",
        "disable",
        "rollback",
        "recover-to-disabled",
        "boot-guard",
    ],
)
def test_inactive_root_command_template_never_performs_a_lifecycle_action(
    command: str,
) -> None:
    root = Path(__file__).resolve().parent.parent
    command_path = root / "privilege/packaging/install-root.py"

    result = subprocess.run(
        ["python3", str(command_path), "--inactive-template", command],
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 0
    assert "no root lifecycle action was performed" in result.stdout


@pytest.mark.parametrize(
    "command",
    [
        "maintenance",
        "disable",
        "activate-profile",
        "reactivate",
        "rollback",
        "recover-to-disabled",
        "boot-guard",
    ],
)
def test_uninstalled_root_command_refuses_lifecycle_execution(command: str) -> None:
    root = Path(__file__).resolve().parent.parent
    command_path = root / "privilege/packaging/install-root.py"
    child = """
import sys
from pathlib import Path

source = Path(sys.argv[1])
namespace = {"__file__": str(source), "__name__": "install_root_under_test"}
exec(compile(source.read_bytes(), str(source), "exec"), namespace)
marker = Path("/etc/omarchy-privilege/installed")
original_lstat = Path.lstat

def missing_marker(path):
    if path == marker:
        raise FileNotFoundError(path)
    return original_lstat(path)

def unexpected_subprocess(*args, **kwargs):
    raise AssertionError("lifecycle helper must not run when the marker is absent")

Path.lstat = missing_marker
namespace["subprocess"].run = unexpected_subprocess
raise SystemExit(namespace["main"]([sys.argv[2]]))
"""

    result = subprocess.run(
        [sys.executable, "-I", "-c", child, str(command_path), command],
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 2
    assert "not installed" in result.stderr


def test_maintenance_hook_covers_reviewed_sources_and_aborts_on_failure() -> None:
    root = Path(__file__).resolve().parent.parent
    hook = (root / "privilege/packaging/privilege-policy-maintenance.hook").read_text()

    assert not list((root / "privilege/systemd").glob("*.service"))
    assert "--inactive-template" not in hook
    assert "install-root.py maintenance" in hook
    assert "AbortOnFail" in hook
    assert "When = PreTransaction" in hook
    source_directories = json.loads(
        (root / "privilege/policy-profile-v1.json").read_text()
    )["sourceDirectories"]
    for directory in source_directories:
        assert f"Target = {directory.lstrip('/')}/*\n" in hook
    for operation in ("Install", "Upgrade", "Remove"):
        assert f"Operation = {operation}\n" in hook
    for unit in ("omarchy-privilege-broker", "omarchy-privilege-seat"):
        contents = (root / f"privilege/packaging/{unit}.service").read_text()
        assert "UMask=0022" in contents
        assert "[Install]" not in contents
    broker_unit = (
        root / "privilege/packaging/omarchy-privilege-broker.service"
    ).read_text()
    assert "Requires=polkit.service" not in broker_unit
    assert "Wants=polkit.service" in broker_unit


def _maintenance_hook_matches(hook: str, *, target_type: str, target: str) -> bool:
    """Model pacman's OR matching across the hook's trigger sections."""
    for block in hook.split("[Trigger]\n")[1:]:
        lines = block.split("[Action]", maxsplit=1)[0].splitlines()
        fields = {
            key: value
            for line in lines
            if " = " in line
            for key, value in [line.split(" = ", maxsplit=1)]
        }
        if fields.get("Type") != target_type:
            continue
        patterns = [
            value
            for line in lines
            if line.startswith("Target = ")
            for value in [line.removeprefix("Target = ")]
        ]
        if any(fnmatch.fnmatchcase(target, pattern) for pattern in patterns):
            return True
    return False


def test_maintenance_hook_covers_the_exact_runtime_without_catching_aspell() -> None:
    """A random shared library must not disable approval before a package transaction."""
    root = Path(__file__).resolve().parent.parent
    hook = (root / "privilege/packaging/privilege-policy-maintenance.hook").read_text()
    packages = {
        "audit",
        "brotli",
        "bzip2",
        "duktape",
        "e2fsprogs",
        "expat",
        "gdbm",
        "glib2",
        "glibc",
        "keyutils",
        "krb5",
        "libcap-ng",
        "libcbor",
        "libedit",
        "libffi",
        "libfido2",
        "libgcc",
        "libmd",
        "libnsl",
        "libstdc++",
        "libtirpc",
        "libxcrypt",
        "hidapi",
        "mpdecimal",
        "ncurses",
        "openssl",
        "openssh",
        "pam",
        "pam-u2f",
        "pambase",
        "pcre2",
        "polkit",
        "python",
        "readline",
        "sqlite",
        "systemd",
        "systemd-libs",
        "util-linux-libs",
        "xz",
        "zlib",
        "zstd",
    }
    fallback_libraries = {
        "usr/lib/libaudit.so.1",
        "usr/lib/libbrotlicommon.so.1",
        "usr/lib/libbz2.so.1",
        "usr/lib/libcom_err.so.2",
        "usr/lib/libcrypt.so.2",
        "usr/lib/libcrypto.so.3",
        "usr/lib/libc.so.6",
        "usr/lib/libduktape.so.207",
        "usr/lib/libedit.so.0",
        "usr/lib/libexpat.so.1",
        "usr/lib/libffi.so.8",
        "usr/lib/libfido2.so.1",
        "usr/lib/libgcc_s.so.1",
        "usr/lib/libgdbm.so.6",
        "usr/lib/libgssapi_krb5.so.2",
        "usr/lib/libglib-2.0.so.0",
        "usr/lib/libgobject-2.0.so.0",
        "usr/lib/libhidapi-hidraw.so.0",
        "usr/lib/libk5crypto.so.3",
        "usr/lib/libkeyutils.so.1",
        "usr/lib/libkrb5.so.3",
        "usr/lib/libkrb5support.so.0",
        "usr/lib/liblzma.so.5",
        "usr/lib/libm.so.6",
        "usr/lib/libmd.so.0",
        "usr/lib/libmpdec.so.4",
        "usr/lib/libncursesw.so.6",
        "usr/lib/libnsl.so.3",
        "usr/lib/libpam.so.0",
        "usr/lib/libpcre2-8.so.0",
        "usr/lib/libpolkit-agent-1.so.0",
        "usr/lib/libpolkit-gobject-1.so.0",
        "usr/lib/libpython3.14.so.1.0",
        "usr/lib/libreadline.so.8",
        "usr/lib/libresolv.so.2",
        "usr/lib/libssl.so.3",
        "usr/lib/libstdc++.so.6",
        "usr/lib/libsystemd.so.0",
        "usr/lib/libtirpc.so.3",
        "usr/lib/libudev.so.1",
        "usr/lib/libuuid.so.1",
        "usr/lib/libz.so.1",
        "usr/lib/libzstd.so.1",
    }

    for package in packages:
        assert _maintenance_hook_matches(hook, target_type="Package", target=package)
    for library in fallback_libraries:
        assert _maintenance_hook_matches(hook, target_type="Path", target=library)
    assert _maintenance_hook_matches(hook, target_type="Path", target="usr/bin/pkexec")
    assert not _maintenance_hook_matches(hook, target_type="Package", target="aspell")
    assert not _maintenance_hook_matches(hook, target_type="Path", target="usr/lib/libaspell.so.15")


@pytest.mark.parametrize(
    ("command", "operation"),
    [
        ("activate-profile", "reactivate"),
        ("reactivate", "reactivate"),
        ("maintenance", "maintenance"),
        ("disable", "disable"),
        ("rollback", "rollback"),
        ("recover-to-disabled", "recover-to-disabled"),
        ("boot-guard", "boot-guard"),
    ],
)
def test_installed_lifecycle_dispatch_is_fixed_and_argument_free(
    command: str, operation: str
) -> None:
    root = Path(__file__).resolve().parent.parent
    source = root / "privilege/packaging/install-root.py"
    child = """
import sys
from pathlib import Path
source = Path(sys.argv[1])
namespace = {"__file__": str(source), "__name__": "root_dispatch_fixture"}
exec(compile(source.read_bytes(), str(source), "exec"), namespace)
calls = []
namespace["_execute_runtime_lifecycle"] = calls.append
result = namespace["main"]([sys.argv[2]])
assert result == 0, result
assert calls == [sys.argv[3]], calls
"""
    completed = subprocess.run(
        [sys.executable, "-I", "-c", child, str(source), command, operation],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr

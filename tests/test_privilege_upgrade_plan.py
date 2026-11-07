"""Preparation of fixed, reviewed root-upgrade plans."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import override

import pytest

from privilege.packaging import upgrade_plan
from privilege.packaging.upgrade_plan import (
    PlanPreparationBackend,
    PolicyImageMeasurement,
    PreparedUpgradePlan,
    ReviewedPolicyInputs,
    RuntimeSnapshot,
    TargetUserRelease,
    UpgradePlanError,
    UpgradePlanFilesystem,
    prepare_upgrade_plan,
)
from privilege.packaging.upgrade_records import (
    TARGET_ARTIFACT_ROLES,
    decode_plan,
    decode_target_manifest,
)


def _sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _write(path: Path, contents: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(contents)
    path.chmod(mode)


def _document(*, generation: int) -> tuple[bytes, bytes, bytes]:
    route = {
        "route_id": "a" * 32,
        "requester": "laptop",
        "target": "laptop",
        "seat": "main",
        "selected_keys": ["key-0407"],
        "host": {
            "address": "192.0.2.1",
            "port": 22,
            "public_key": "ssh-ed25519 host",
            "identity_files": {"key-0407": "/home/ntw/.ssh/owner-0407"},
        },
    }
    root = {
        "version": 1,
        "boot_identity": "old-boot",
        "profile": "old-profile",
        "policy_generation": generation,
        "limits": {"maximum_route_seconds": 600},
        "routes": [
            {
                "id": route["route_id"],
                "requester": "laptop",
                "target": "laptop",
                "seat": "main",
                "requester_broker": "requester",
                "target_broker": "target",
                "seat_broker": "seat",
                "selected_key": "key-0407",
                "allowed_keys": ["key-0407"],
                "caller_uids": [1000],
                "administrator_uids": [1000],
                "route_seconds": 600,
            }
        ],
        "displayed_keys": [],
    }
    public = {
        "version": 2,
        "local_machine": "main",
        "machines": [
            {"id": "laptop", "label": "Laptop", "broker_public_key": "bGFwdG9w"},
            {"id": "main", "label": "Main", "broker_public_key": "bWFpbg=="},
        ],
        "keys": [
            {
                "fingerprint": "key-0407",
                "label": "0407",
                "public_key": "ssh-ed25519 owner",
            }
        ],
        "routes": [route],
    }
    inbox = {
        "version": 1,
        "runtime_base": "/run/user/1000/omarchy-auth-prompts/privilege-connection",
        "routes": [
            {
                "route_id": route["route_id"],
                "selected_key": "key-0407",
                "generation": generation,
                "requester_broker": "requester",
                "target_broker": "target",
                "seat_broker": "seat",
                "host": {
                    "id": "laptop",
                    "address": "192.0.2.1",
                    "port": 22,
                    "public_key": "ssh-ed25519 host",
                    "identity_file": "/home/ntw/.ssh/owner-0407",
                    "security_key_public": "key-0407",
                },
                "record_key": "record",
            }
        ],
    }
    root_bytes = json.dumps(root, sort_keys=True, separators=(",", ":")).encode()
    public_bytes = json.dumps(public, sort_keys=True, separators=(",", ":")).encode()
    inbox_bytes = json.dumps(inbox, sort_keys=True, separators=(",", ":")).encode()
    return root_bytes, public_bytes, inbox_bytes


@dataclass
class _Backend(PlanPreparationBackend):
    snapshot: RuntimeSnapshot
    calls: list[str]
    verity_sha256: str

    @override
    def observe_old_runtime(
        self, candidate_sha256: str, machine: str, filesystem: UpgradePlanFilesystem
    ) -> RuntimeSnapshot:
        del candidate_sha256, machine, filesystem
        self.calls.append("old")
        return self.snapshot

    @override
    def measure_policy_image(
        self, path: Path, *, required_uid: int
    ) -> PolicyImageMeasurement:
        del required_uid
        self.calls.append("image")
        return PolicyImageMeasurement(
            image_sha256=_sha256(path.read_bytes()), verity_sha256=self.verity_sha256
        )


@dataclass
class _Fixture:
    root: Path
    filesystem: UpgradePlanFilesystem
    candidate_sha256: str
    inputs: ReviewedPolicyInputs
    backend: _Backend
    old_root: bytes
    old_public: bytes
    old_image: bytes


def _fixture(tmp_path: Path) -> _Fixture:
    root = tmp_path / "root"
    root.mkdir(mode=0o700)
    filesystem = UpgradePlanFilesystem.for_test(root, uid=os.getuid())
    old_root, old_public, inbox = _document(generation=4)
    old_image = b"old-policy-image"
    _write(filesystem.root_policy, old_root)
    _write(filesystem.public_enrollment, old_public, 0o644)
    _write(filesystem.administrator_enrollment, b"version=1\nuid=1000\n")
    _write(filesystem.seat_inbox_configuration, inbox)
    _write(filesystem.profile_epoch, b"4\n")
    _write(filesystem.policy_image, old_image, 0o444)

    recovery = b"<policyconfig>recovery</policyconfig>\n"
    payload = "payload/recovery.policy"
    manifest = {
        "artifacts": {
            "root_recovery_policy": {
                "path": payload,
                "sha256": _sha256(recovery),
            }
        }
    }
    manifest_bytes = json.dumps(
        manifest, sort_keys=True, separators=(",", ":")
    ).encode()
    candidate_sha256 = _sha256(manifest_bytes)
    _write(
        filesystem.candidate_root / candidate_sha256 / "manifest.json", manifest_bytes
    )
    _write(filesystem.candidate_root / candidate_sha256 / payload, recovery)

    source_sha256 = "b" * 64
    frozen = filesystem.staging_root / "policy/main" / source_sha256
    inventory = {
        "files": [
            {
                "path": "6/org.omarchy.privilege.recovery.policy",
                "sha256": _sha256(recovery),
                "mode": 0o644,
                "gid": os.getgid(),
                "content": recovery.decode(),
            }
        ],
        "source_tree_sha256": source_sha256,
        "state": "pending-review",
    }
    inventory_bytes = (
        json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    _write(frozen / "inventory.json", inventory_bytes)
    _write(frozen / "tree/6/org.omarchy.privilege.recovery.policy", recovery, 0o644)
    review = {
        "version": 1,
        "inventory_sha256": _sha256(inventory_bytes),
        "source_tree_sha256": source_sha256,
        "complete_dependency_review": True,
        "no_retained_authorization": True,
        "reviewed_mappings": [
            {
                "executable_path": "/usr/bin/true",
                "action_id": "org.freedesktop.policykit.exec",
                "argv1": "/usr/bin/true",
            }
        ],
    }
    review_bytes = (
        json.dumps(review, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    review_sha256 = _sha256(review_bytes)
    _write(
        filesystem.staging_root / "policy-reviews/main" / f"{review_sha256}.json",
        review_bytes,
    )
    image = b"reviewed-policy-image"
    profile = {
        "state": "pending-activation",
        "inventory_sha256": _sha256(inventory_bytes),
        "source_tree_sha256": source_sha256,
        "review_sha256": review_sha256,
        "profile": {
            "profile": "verified",
            "profile_id": _sha256(image) + "d" * 64,
            "source_tree_sha256": source_sha256,
            "image_sha256": _sha256(image),
            "verity_sha256": "d" * 64,
        },
    }
    profile_root = (
        filesystem.staging_root / "profiles/main" / f"{source_sha256}-{review_sha256}"
    )
    _write(profile_root / "policy.squashfs", image, 0o444)
    _write(
        profile_root / "policy.enrollment",
        b"version=1\nsource_tree_sha256="
        + source_sha256.encode()
        + b"\nreview_evidence_sha256="
        + review_sha256.encode()
        + b"\nmapping=/usr/bin/true|org.freedesktop.policykit.exec|/usr/bin/true\n",
    )
    _write(profile_root / "policy.review", review_bytes)
    _write(
        profile_root / "manifest.json",
        (json.dumps(profile, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    _write(filesystem.user_current, b"abcdef0\n")
    _write(filesystem.user_releases / "abcdef0" / "RELEASE.json", b"{}")

    snapshot = RuntimeSnapshot(
        boot_sha256="a" * 64,
        old_epoch=4,
        broker_pid=41,
        broker_start=42,
        seat_pid=0,
        seat_start=0,
        authority_pid=0,
        authority_start=0,
        authority_bus_owner="-",
        authority_namespace_device=0,
        authority_namespace_inode=0,
    )
    backend = _Backend(
        snapshot,
        [],
        "d" * 64,
    )
    return _Fixture(
        root,
        filesystem,
        candidate_sha256,
        ReviewedPolicyInputs(source_sha256, review_sha256, _sha256(image)),
        backend,
        old_root,
        old_public,
        old_image,
    )


def test_preparation_captures_old_state_before_staging_a_reviewed_recovery_target(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)

    prepared = prepare_upgrade_plan(
        fixture.candidate_sha256,
        "main",
        reviewed_policy=fixture.inputs,
        target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
        target_generation=5,
        filesystem=fixture.filesystem,
        backend=fixture.backend,
    )

    assert isinstance(prepared, PreparedUpgradePlan)
    assert fixture.backend.calls[0] == "old"
    assert fixture.filesystem.root_policy.read_bytes() == fixture.old_root
    assert fixture.filesystem.public_enrollment.read_bytes() == fixture.old_public
    assert fixture.filesystem.policy_image.read_bytes() == fixture.old_image
    plan_bytes = (prepared.directory / "plan").read_bytes()
    plan = decode_plan(plan_bytes)
    assert prepared.plan == plan
    assert prepared.plan_sha256 == _sha256(plan_bytes)
    assert plan.backup_manifest_sha256 == plan.legacy_inventory_sha256
    target = decode_target_manifest(
        (prepared.directory / "target/target-manifest.json").read_bytes()
    )
    assert tuple(role for role, _ in target.artifacts) == TARGET_ARTIFACT_ROLES
    target_root = json.loads((prepared.directory / "target/root_policy").read_bytes())
    target_public = json.loads(
        (prepared.directory / "target/public_enrollment").read_bytes()
    )
    assert target_root["policy_generation"] == 5
    assert target_root["profile"] == _sha256(b"reviewed-policy-image") + "d" * 64
    assert target_public["version"] == 3
    assert target_public["policy_generation"] == 5
    assert (prepared.directory / "target/policy_image").stat().st_ino == (
        fixture.filesystem.staging_root
        / "profiles/main"
        / f"{fixture.inputs.source_sha256}-{fixture.inputs.review_sha256}"
        / "policy.squashfs"
    ).stat().st_ino


def test_preparation_refuses_missing_operator_review_before_publishing_a_plan(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    review = (
        fixture.filesystem.staging_root
        / "policy-reviews/main"
        / f"{fixture.inputs.review_sha256}.json"
    )
    review.unlink()

    with pytest.raises(UpgradePlanError, match="operator-approved policy review"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )

    assert not fixture.filesystem.plan_root.exists()


def test_preparation_derives_the_missing_legacy_inbox_only_from_preserved_routes(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    fixture.filesystem.seat_inbox_configuration.unlink()

    prepared = prepare_upgrade_plan(
        fixture.candidate_sha256,
        "main",
        reviewed_policy=fixture.inputs,
        target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
        target_generation=5,
        filesystem=fixture.filesystem,
        backend=fixture.backend,
    )

    inbox = json.loads(
        (prepared.directory / "target/seat_inbox_configuration").read_bytes()
    )
    assert inbox["routes"][0]["route_id"] == "a" * 32
    assert inbox["routes"][0]["generation"] == 5
    assert len(inbox["routes"][0]["record_key"]) == 64


def test_preparation_refuses_a_reviewed_source_without_candidate_recovery_policy(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    inventory = (
        fixture.filesystem.staging_root
        / "policy/main"
        / fixture.inputs.source_sha256
        / "inventory.json"
    )
    inventory.write_bytes(
        inventory.read_bytes().replace(
            b"recovery</policyconfig>", b"different</policyconfig>"
        )
    )

    with pytest.raises(UpgradePlanError, match="recovery policy"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )


@pytest.mark.parametrize(
    ("profile_field", "replacement"),
    [("verity_sha256", "e" * 64), ("profile_id", "f" * 128)],
)
def test_preparation_refuses_profile_metadata_that_differs_from_native_inspection(
    tmp_path: Path, profile_field: str, replacement: str
) -> None:
    fixture = _fixture(tmp_path)
    manifest_path = (
        fixture.filesystem.staging_root
        / "profiles/main"
        / f"{fixture.inputs.source_sha256}-{fixture.inputs.review_sha256}"
        / "manifest.json"
    )
    manifest = json.loads(manifest_path.read_bytes())
    profile = manifest["profile"]
    assert isinstance(profile, dict)
    profile[profile_field] = replacement
    manifest_path.write_bytes(
        (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    )

    with pytest.raises(UpgradePlanError, match="kernel measurement"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )


def test_preparation_refuses_enrollment_mapping_not_in_review(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    enrollment = (
        fixture.filesystem.staging_root
        / "profiles/main"
        / f"{fixture.inputs.source_sha256}-{fixture.inputs.review_sha256}"
        / "policy.enrollment"
    )
    enrollment.write_bytes(
        enrollment.read_bytes().replace(
            b"mapping=/usr/bin/true", b"mapping=/usr/bin/false"
        )
    )

    with pytest.raises(UpgradePlanError, match="enrollment"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )


def test_preparation_refuses_a_changed_kernel_verity_measurement(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    fixture.backend.verity_sha256 = "e" * 64

    with pytest.raises(UpgradePlanError, match="kernel measurement"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )


def test_preparation_accepts_an_offline_inspected_profile(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    manifest_path = (
        fixture.filesystem.staging_root
        / "profiles/main"
        / f"{fixture.inputs.source_sha256}-{fixture.inputs.review_sha256}"
        / "manifest.json"
    )
    manifest = json.loads(manifest_path.read_bytes())
    profile = manifest["profile"]
    assert isinstance(profile, dict)
    profile["profile"] = "inspected"
    manifest_path.write_bytes(
        (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    )

    prepared = prepare_upgrade_plan(
        fixture.candidate_sha256,
        "main",
        reviewed_policy=fixture.inputs,
        target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
        target_generation=5,
        filesystem=fixture.filesystem,
        backend=fixture.backend,
    )

    assert prepared.plan.target_generation == 5


def test_preparation_includes_a_nested_release_manifest_and_refuses_its_tampering(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    release = fixture.filesystem.user_releases / "abcdef0"
    nested = release / "nested/RELEASE.json"
    _write(nested, b"nested release evidence\n")
    manifest = json.dumps(
        {"nested/RELEASE.json": _sha256(nested.read_bytes())},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    _write(release / "RELEASE.json", manifest)
    target_release = TargetUserRelease("abcdef0", _sha256(manifest))

    prepare_upgrade_plan(
        fixture.candidate_sha256,
        "main",
        reviewed_policy=fixture.inputs,
        target_release=target_release,
        target_generation=5,
        filesystem=fixture.filesystem,
        backend=fixture.backend,
    )

    nested.write_bytes(b"tampered nested release evidence\n")
    with pytest.raises(UpgradePlanError, match="files differ"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=target_release,
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )


def test_preparation_synchronizes_each_created_plan_directory_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _fixture(tmp_path)
    synchronized: list[str] = []
    real_fsync = os.fsync

    def record_fsync(descriptor: int) -> None:
        synchronized.append(str(Path(f"/proc/self/fd/{descriptor}").readlink()))
        real_fsync(descriptor)

    monkeypatch.setattr(upgrade_plan.os, "fsync", record_fsync)
    prepared = prepare_upgrade_plan(
        fixture.candidate_sha256,
        "main",
        reviewed_policy=fixture.inputs,
        target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
        target_generation=5,
        filesystem=fixture.filesystem,
        backend=fixture.backend,
    )

    expected = (
        str(fixture.filesystem.staging_root),
        str(fixture.filesystem.plan_root),
        str(fixture.filesystem.plan_root / "main"),
        str(prepared.directory),
    )
    positions = tuple(synchronized.index(path) for path in expected)
    assert positions == tuple(sorted(positions))


@pytest.mark.parametrize("target_generation", [4, 21, True])
def test_preparation_refuses_an_uncoordinated_target_generation(
    tmp_path: Path, target_generation: int
) -> None:
    fixture = _fixture(tmp_path)

    with pytest.raises(UpgradePlanError, match="epoch cannot advance"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=target_generation,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )


def test_preparation_accepts_a_coordinated_generation_above_the_local_epoch(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)

    prepared = prepare_upgrade_plan(
        fixture.candidate_sha256,
        "main",
        reviewed_policy=fixture.inputs,
        target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
        target_generation=11,
        filesystem=fixture.filesystem,
        backend=fixture.backend,
    )

    assert prepared.plan.old_epoch == 4
    assert prepared.plan.target_generation == 11


def test_preparation_refuses_a_dangling_legacy_inbox_link(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    fixture.filesystem.seat_inbox_configuration.unlink()
    fixture.filesystem.seat_inbox_configuration.symlink_to("absent-inbox.json")

    with pytest.raises(UpgradePlanError, match="fixed root-owned input"):
        prepare_upgrade_plan(
            fixture.candidate_sha256,
            "main",
            reviewed_policy=fixture.inputs,
            target_release=TargetUserRelease("abcdef0", _sha256(b"{}")),
            target_generation=5,
            filesystem=fixture.filesystem,
            backend=fixture.backend,
        )

"""Filesystem-level crash and rollback coverage for the root upgrade coordinator."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from typing import TYPE_CHECKING, final, override

import pytest

from privilege.packaging.upgrade import (
    ProductionBackend,
    UpgradeCoordinator,
    UpgradeError,
    UpgradeFilesystem,
    VerifiedReceipt,
)
from privilege.packaging.upgrade_journal import (
    PublicationEvent,
    ReceiptEvent,
    UpgradeJournalStore,
    UpgradePhase,
    append_publication,
    transition_journal,
)
from privilege.packaging.upgrade_records import (
    RUNTIME_DESTINATIONS,
    GuardReceipt,
    TargetManifest,
    UpgradePlan,
    capture_inventory,
    encode_guard_receipt,
    encode_plan,
)

if TYPE_CHECKING:
    from pathlib import Path


def _sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _digest(letter: str) -> str:
    return letter * 64


def _write(path: Path, contents: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(contents)
    path.chmod(mode)


def _document(
    *, generation: int, public_version: int, include_inbox: bool
) -> tuple[bytes, bytes, bytes | None]:
    route = {
        "route_id": "a" * 32,
        "requester": "laptop",
        "target": "laptop",
        "seat": "main",
        "selected_keys": ["key-0406", "key-0407"],
        "host": {
            "address": "192.0.2.1",
            "port": 22,
            "public_key": "ssh-ed25519 host",
            "identity_files": {
                "key-0406": "/home/ntw/.ssh/owner-0406",
                "key-0407": "/home/ntw/.ssh/owner-0407",
            },
        },
    }
    public: dict[str, object] = {
        "version": public_version,
        "local_machine": "main",
        "machines": [],
        "keys": [],
        "routes": [route],
    }
    if public_version == 3:
        public["policy_generation"] = generation
    root = {
        "version": 1,
        "boot_identity": "old",
        "profile": "old",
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
                "allowed_keys": ["key-0406", "key-0407"],
                "caller_uids": [1000],
                "administrator_uids": [1000],
                "route_seconds": 600,
            }
        ],
        "displayed_keys": [],
    }
    inbox: bytes | None = None
    if include_inbox:
        inbox = json.dumps(
            {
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
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    return (
        json.dumps(root, sort_keys=True, separators=(",", ":")).encode(),
        json.dumps(public, sort_keys=True, separators=(",", ":")).encode(),
        inbox,
    )


@final
class _IoBackend(ProductionBackend):
    def _receipt(
        self,
        operation: str,
        plan: UpgradePlan,
        plan_sha256: str,
        *,
        before: int,
        after: int,
        proof: str,
        reconciliation: str = "not_applicable",
    ) -> VerifiedReceipt:
        receipt = GuardReceipt(
            operation=operation,
            machine=plan.machine,
            plan_sha256=plan_sha256,
            candidate_sha256=plan.candidate_sha256,
            nonce=plan.nonce,
            boot_sha256=plan.boot_sha256,
            before_epoch=before,
            after_epoch=after,
            policy_generation=after,
            proof_kind=proof,
            reconciliation=reconciliation,
            active_committed_jobs=0,
            evidence_sha256=_digest("e"),
        )
        return VerifiedReceipt(receipt, _sha256(b"test-" + operation.encode()))

    @override
    def reconcile(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._receipt(
            "reconcile",
            plan,
            plan_sha256,
            before=plan.old_epoch,
            after=plan.old_epoch,
            proof="reconciliation",
            reconciliation="old_closed",
        )

    @override
    def inspect(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._receipt(
            "inspect", plan, plan_sha256, before=4, after=4, proof="inventory"
        )

    @override
    def close(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._receipt(
            "close", plan, plan_sha256, before=4, after=4, proof="modern_settlement"
        )

    @override
    def advance(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._receipt(
            "advance", plan, plan_sha256, before=4, after=5, proof="epoch_transition"
        )

    @override
    def retire(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._receipt(
            "retire",
            plan,
            plan_sha256,
            before=5,
            after=5,
            proof="historical_retirement",
        )

    @override
    def cold(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        raise AssertionError("modern test path does not cold-adopt")

    @override
    def acknowledge(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._receipt(
            "reconcile",
            plan,
            plan_sha256,
            before=5,
            after=5,
            proof="reconciliation",
            reconciliation="acknowledged",
        )


@final
class _Fixture:
    def __init__(
        self,
        tmp_path: Path,
        *,
        administrator_target: bytes | None = None,
        release_files: dict[str, bytes] | None = None,
    ) -> None:
        root = tmp_path / "root"
        self.files = UpgradeFilesystem.for_test(root, uid=os.getuid())
        self.files.root.mkdir(mode=0o700)
        self.old_runtime: dict[str, bytes] = {}
        self.new_runtime: dict[str, bytes] = {}
        for index, (role, destination) in enumerate(RUNTIME_DESTINATIONS.items()):
            new = f"new:{role}".encode()
            self.new_runtime[role] = new
            path = self.files.path(destination)
            if index == 0:
                continue
            old = f"old:{role}".encode()
            self.old_runtime[role] = old
            _write(path, old, 0o755 if index % 2 else 0o644)

        old_root, old_public, _ = _document(
            generation=4, public_version=2, include_inbox=False
        )
        new_root, new_public, inbox = _document(
            generation=5, public_version=3, include_inbox=True
        )
        assert inbox is not None
        self.old_fence = {
            "administrator_enrollment": b"version=1\nuid=1000\n",
            "policy_enrollment": b"version=1\nsource_tree_sha256="
            + _digest("a").encode()
            + b"\nreview_evidence_sha256="
            + _digest("b").encode()
            + b"\n",
            "policy_image": b"old-squashfs",
            "policy_manifest": json.dumps(
                {"profile": {"image_sha256": _sha256(b"old-squashfs")}}
            ).encode(),
            "policy_review": b"old-review",
            "public_enrollment": old_public,
            "root_policy": old_root,
        }
        for role, contents in self.old_fence.items():
            _write(self.files.path_for_target(role), contents)

        image = b"new-squashfs"
        review = b"new-review"
        self.new_fence = {
            "administrator_enrollment": (
                b"version=1\nuid=1000\n"
                if administrator_target is None
                else administrator_target
            ),
            "policy_enrollment": b"version=1\nsource_tree_sha256="
            + _digest("c").encode()
            + b"\nreview_evidence_sha256="
            + _sha256(review).encode()
            + b"\n",
            "policy_image": image,
            "policy_manifest": json.dumps(
                {"profile": {"image_sha256": _sha256(image)}}
            ).encode(),
            "policy_review": review,
            "public_enrollment": new_public,
            "root_policy": new_root,
            "seat_inbox_configuration": inbox,
        }
        candidate_payloads = {role: f"payload/{role}" for role in RUNTIME_DESTINATIONS}
        manifest = {
            "artifacts": {
                role: {
                    "path": candidate_payloads[role],
                    "sha256": _sha256(contents),
                    "payload": destination,
                    "mode": 0o755,
                }
                for role, (destination, contents) in (
                    (role, (RUNTIME_DESTINATIONS[role], self.new_runtime[role]))
                    for role in RUNTIME_DESTINATIONS
                )
            }
        }
        manifest_bytes = json.dumps(
            manifest, sort_keys=True, separators=(",", ":")
        ).encode()
        candidate_sha256 = _sha256(manifest_bytes)
        candidate = self.files.candidate_root / candidate_sha256
        _write(candidate / "manifest.json", manifest_bytes)
        for role, relative in candidate_payloads.items():
            _write(candidate / relative, self.new_runtime[role], 0o755)

        release_files = {} if release_files is None else release_files
        release_manifest = json.dumps(
            {name: _sha256(contents) for name, contents in release_files.items()},
            sort_keys=True,
        ).encode()
        target_artifacts = tuple(
            (role, _sha256(contents)) for role, contents in self.new_fence.items()
        )
        self.target = TargetManifest(
            machine="main",
            target_generation=5,
            artifacts=target_artifacts,
            user_release="abcdef0",
            user_release_manifest_sha256=_sha256(release_manifest),
        )
        target_bytes = (
            b"version=1\n"
            b"machine=main\n"
            b"target_generation=5\n"
            + b"".join(
                f"artifact={role}|{digest}\n".encode()
                for role, digest in target_artifacts
            )
            + b"user_release=abcdef0\nuser_release_manifest_sha256="
            + _sha256(release_manifest).encode()
            + b"\n"
        )
        target_sha256 = _sha256(target_bytes)
        self.plan = UpgradePlan(
            machine="main",
            candidate_sha256=candidate_sha256,
            legacy_inventory_sha256=_digest("b"),
            boot_sha256=_digest("c"),
            nonce=_digest("d"),
            old_policy_sha256=_sha256(old_root),
            old_public_sha256=_sha256(old_public),
            old_profile_sha256=_sha256(b"old-squashfs"),
            old_epoch=4,
            target_generation=5,
            identity_manifest_sha256=_digest("2"),
            backup_manifest_sha256=_sha256(
                capture_inventory(
                    candidate_sha256, "main", root=root, required_uid=os.getuid()
                )
            ),
            target_manifest_sha256=target_sha256,
            old_broker_pid=91,
            old_broker_start=92,
            old_seat_pid=0,
            old_seat_start=0,
            old_authority_pid=0,
            old_authority_start=0,
            old_authority_bus_owner="-",
            old_authority_namespace_device=0,
            old_authority_namespace_inode=0,
        )
        self.plan_bytes = encode_plan(self.plan)
        self.plan_sha256 = _sha256(self.plan_bytes)
        target_dir = self.files.plan_root / "main" / self.plan_sha256 / "target"
        _write(target_dir / "target-manifest.json", target_bytes)
        for role, contents in self.new_fence.items():
            _write(target_dir / role, contents)
        _write(self.files.profile_epoch, b"5\n")
        _write(self.files.user_current, b"abcdef0\n")
        _write(self.files.user_releases / "abcdef0" / "RELEASE.json", release_manifest)
        for name, contents in release_files.items():
            _write(self.files.user_releases / "abcdef0" / name, contents)
        self.store = UpgradeJournalStore(
            self.files.upgrade_root, required_uid=os.getuid()
        )
        self.backend = _IoBackend(
            self.files, image_measurement=lambda path: _sha256(path.read_bytes())
        )

    def coordinator(self) -> UpgradeCoordinator:
        def loader(identifier: str, machine: str) -> bytes:
            assert (identifier, machine) == (self.plan_sha256, "main")
            return self.plan_bytes

        return UpgradeCoordinator(
            backend=self.backend,
            journal_store=self.store,
            plan_loader=loader,
            target_manifest_loader=lambda plan, plan_sha256: self.target,
            filesystem=self.files,
        )

    def back_up_journal(self) -> None:
        journal = self.store.create(self.plan, self.plan_sha256)
        journal = transition_journal(journal, UpgradePhase.ADMISSION_CLOSED)
        journal = transition_journal(journal, UpgradePhase.MODERN_SETTLED)
        self.backend.backup(self.plan, self.plan_sha256)
        for role, contents in self.old_runtime.items():
            journal = append_publication(
                journal,
                role=role,
                before_sha256=_sha256(contents),
                after_sha256=_sha256(contents),
                state="backed-up",
            )
        first_role = next(iter(RUNTIME_DESTINATIONS))
        journal = append_publication(
            journal,
            role=first_role,
            before_sha256=None,
            after_sha256=None,
            state="backed-up",
        )
        for role, contents in self.old_fence.items():
            journal = append_publication(
                journal,
                role=role,
                before_sha256=_sha256(contents),
                after_sha256=_sha256(contents),
                state="backed-up",
            )
        journal = append_publication(
            journal,
            role="seat_inbox_configuration",
            before_sha256=None,
            after_sha256=None,
            state="backed-up",
        )
        self.store.publish(transition_journal(journal, UpgradePhase.BACKED_UP))

    def installed_journal(self) -> None:
        self.back_up_journal()
        self.backend.install_artifacts(self.plan, self.plan_sha256)
        journal = self.store.load(self.plan_sha256)
        for role, contents in self.new_runtime.items():
            previous = next(
                event
                for event in reversed(journal.events)
                if isinstance(event, PublicationEvent) and event.role == role
            )
            journal = append_publication(
                journal,
                role=role,
                before_sha256=previous.after_sha256,
                after_sha256=_sha256(contents),
                state="installed",
            )
        self.store.publish(
            transition_journal(journal, UpgradePhase.ARTIFACTS_INSTALLED)
        )


@pytest.mark.parametrize("operation", ["upgrade", "resume", "rollback"])
def test_pending_offline_recovery_blocks_upgrade_before_journal_creation(
    tmp_path: Path, operation: str
) -> None:
    fixture = _Fixture(tmp_path)
    journal = (
        fixture.files.upgrade_root.parent / "interrupted-authentication-recovery-v1"
    )
    journal.symlink_to("missing")

    with pytest.raises(
        UpgradeError, match="offline authentication recovery is pending"
    ):
        fixture.coordinator().run(
            operation, fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
        )

    assert not fixture.files.upgrade_root.exists()


def test_resume_records_written_candidate_bytes_after_crash_before_event(
    tmp_path: Path,
) -> None:
    fixture = _Fixture(tmp_path)
    fixture.back_up_journal()
    fixture.backend.install_artifacts(fixture.plan, fixture.plan_sha256)

    completed = fixture.coordinator().run(
        "resume", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
    )

    assert completed.phase is UpgradePhase.ACKNOWLEDGED
    assert fixture.files.path_for_target("seat_inbox_configuration").exists()
    assert (
        fixture.files.path_for_target("policy_image").stat().st_ino
        == (
            fixture.files.plan_root
            / "main"
            / fixture.plan_sha256
            / "target"
            / "policy_image"
        )
        .stat()
        .st_ino
    )


def test_resume_refuses_unknown_bytes_in_a_crashed_publication(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    fixture.back_up_journal()
    changed = fixture.files.path(RUNTIME_DESTINATIONS["helper_broker_sign"])
    _write(changed, b"unknown", 0o755)

    with pytest.raises(UpgradeError, match="unknown bytes"):
        fixture.coordinator().run(
            "resume", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
        )
    assert changed.read_bytes() == b"unknown"
    for role, contents in fixture.old_runtime.items():
        path = fixture.files.path(RUNTIME_DESTINATIONS[role])
        if path != changed:
            assert path.read_bytes() == contents


def test_rollback_restores_original_modes_and_recorded_absences(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    fixture.backend.backup(fixture.plan, fixture.plan_sha256)
    fixture.backend.install_artifacts(fixture.plan, fixture.plan_sha256)

    fixture.backend.rollback_artifacts(fixture.plan, fixture.plan_sha256)

    absent_role = next(iter(RUNTIME_DESTINATIONS))
    assert not fixture.files.path(RUNTIME_DESTINATIONS[absent_role]).exists()
    for role, contents in fixture.old_runtime.items():
        restored = fixture.files.path(RUNTIME_DESTINATIONS[role])
        assert restored.read_bytes() == contents
    assert fixture.files.path_for_target("policy_image").read_bytes() == b"old-squashfs"


def test_rollback_regenerates_fence_documents_without_restoring_them(
    tmp_path: Path,
) -> None:
    fixture = _Fixture(tmp_path)
    fixture.installed_journal()

    completed = fixture.coordinator().run(
        "rollback", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
    )

    assert completed.phase is UpgradePhase.ROLLED_BACK
    assert (
        fixture.files.path_for_target("root_policy").read_bytes()
        == fixture.new_fence["root_policy"]
    )
    assert (
        fixture.files.path_for_target("policy_image").read_bytes()
        == fixture.new_fence["policy_image"]
    )


def test_resume_installs_every_previously_absent_runtime_role(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    fixture.back_up_journal()

    completed = fixture.coordinator().run(
        "resume", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
    )

    absent_role = next(iter(RUNTIME_DESTINATIONS))
    assert completed.phase is UpgradePhase.ACKNOWLEDGED
    assert (
        fixture.files.path(RUNTIME_DESTINATIONS[absent_role]).read_bytes()
        == (fixture.new_runtime[absent_role])
    )


def test_repeated_rollback_leaves_previously_absent_role_absent(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    fixture.backend.backup(fixture.plan, fixture.plan_sha256)
    fixture.backend.install_artifacts(fixture.plan, fixture.plan_sha256)

    fixture.backend.rollback_artifacts(fixture.plan, fixture.plan_sha256)
    fixture.backend.rollback_artifacts(fixture.plan, fixture.plan_sha256)

    absent_role = next(iter(RUNTIME_DESTINATIONS))
    assert not fixture.files.path(RUNTIME_DESTINATIONS[absent_role]).exists()


def test_rollback_refuses_a_damaged_backup_before_restoring_any_role(
    tmp_path: Path,
) -> None:
    fixture = _Fixture(tmp_path)
    fixture.backend.backup(fixture.plan, fixture.plan_sha256)
    fixture.backend.install_artifacts(fixture.plan, fixture.plan_sha256)
    role = next(iter(fixture.old_runtime))
    backup = fixture.files.upgrade_root / fixture.plan_sha256 / "backups" / role
    _write(backup, b"damaged")
    unchanged = fixture.files.path(RUNTIME_DESTINATIONS[role]).read_bytes()

    with pytest.raises(UpgradeError, match="backup"):
        fixture.backend.rollback_artifacts(fixture.plan, fixture.plan_sha256)

    assert fixture.files.path(RUNTIME_DESTINATIONS[role]).read_bytes() == unchanged


def test_resume_from_admission_closed_revalidates_closure(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    journal = transition_journal(
        fixture.store.create(fixture.plan, fixture.plan_sha256),
        UpgradePhase.ADMISSION_CLOSED,
    )
    fixture.store.publish(journal)

    completed = fixture.coordinator().run(
        "resume", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
    )

    assert completed.phase is UpgradePhase.ACKNOWLEDGED


def test_profile_preparation_refuses_changed_administrator_enrollment(
    tmp_path: Path,
) -> None:
    fixture = _Fixture(tmp_path, administrator_target=b"version=1\nuid=0\n")

    with pytest.raises(UpgradeError, match="administrator enrollment"):
        fixture.backend.prepare_profile(fixture.plan, fixture.plan_sha256)

    assert (
        fixture.files.path_for_target("administrator_enrollment").read_bytes()
        == (fixture.old_fence["administrator_enrollment"])
    )


@pytest.mark.parametrize("prepared", [True, False])
def test_old_active_native_state_permits_only_initial_fresh_closure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepared: bool
) -> None:
    fixture = _Fixture(tmp_path)
    if not prepared:
        fixture.back_up_journal()

    original = _IoBackend.reconcile

    def reconcile(
        self: _IoBackend, plan: UpgradePlan, plan_sha256: str
    ) -> VerifiedReceipt:
        verified = original(self, plan, plan_sha256)
        receipt = replace(verified.receipt, reconciliation="old_active")
        return VerifiedReceipt(receipt, _sha256(encode_guard_receipt(receipt)))

    monkeypatch.setattr(_IoBackend, "reconcile", reconcile)
    if prepared:
        completed = fixture.coordinator().run(
            "upgrade", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
        )
        assert completed.phase is UpgradePhase.ACKNOWLEDGED
        assert any(
            isinstance(event, ReceiptEvent) and event.operation == "close"
            for event in completed.events
        )
    else:
        with pytest.raises(UpgradeError, match="not closed"):
            fixture.coordinator().run(
                "resume", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
            )
        for role, contents in fixture.old_runtime.items():
            assert (
                fixture.files.path(RUNTIME_DESTINATIONS[role]).read_bytes() == contents
            )


def test_profile_backup_and_publication_preserve_existing_immutable_aliases(
    tmp_path: Path,
) -> None:
    fixture = _Fixture(tmp_path)
    old = fixture.files.path_for_target("policy_image")
    old_cache = old.with_name("old-staged-policy.squashfs")
    os.link(old, old_cache)
    target = (
        fixture.files.plan_root
        / "main"
        / fixture.plan_sha256
        / "target"
        / "policy_image"
    )
    target_cache = target.with_name("built-policy.squashfs")
    os.link(target, target_cache)
    assert old.stat().st_nlink == 2
    assert target.stat().st_nlink == 2
    old_inode = old.stat().st_ino
    target_inode = target.stat().st_ino

    fixture.backend.backup(fixture.plan, fixture.plan_sha256)
    backup = (
        fixture.files.upgrade_root
        / fixture.plan_sha256
        / "backups"
        / "fence"
        / "policy_image"
    )
    assert backup.stat().st_ino == old_inode
    assert old.stat().st_nlink == 3
    fixture.backend.prepare_profile(fixture.plan, fixture.plan_sha256)
    fixture.backend.prepare_profile(fixture.plan, fixture.plan_sha256)
    assert old.stat().st_ino == target_inode
    assert target.stat().st_nlink == 3
    assert backup.stat().st_ino == old_cache.stat().st_ino == old_inode
    assert old_cache.read_bytes() == b"old-squashfs"


def test_nested_release_manifest_is_verified_through_coordinator_alignment(
    tmp_path: Path,
) -> None:
    fixture = _Fixture(
        tmp_path, release_files={"nested/RELEASE.json": b"nested content"}
    )
    journal = fixture.coordinator().run(
        "upgrade", fixture.plan.candidate_sha256, fixture.plan_sha256, "main"
    )
    assert journal.phase is UpgradePhase.ACKNOWLEDGED
    _write(
        fixture.files.user_releases / "abcdef0" / "nested/RELEASE.json",
        b"changed content",
    )
    with pytest.raises(UpgradeError, match="files differ"):
        fixture.backend.align_user(fixture.plan, fixture.plan_sha256)

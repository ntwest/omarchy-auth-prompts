from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, final

import pytest

from privilege.packaging.upgrade import (
    UpgradeCoordinator,
    UpgradeError,
    VerifiedReceipt,
)
from privilege.packaging.upgrade_journal import (
    UpgradeJournalStore,
    UpgradePhase,
    transition_journal,
)
from privilege.packaging.upgrade_records import (
    GuardReceipt,
    TargetManifest,
    UpgradePlan,
    encode_guard_receipt,
    encode_plan,
)

if TYPE_CHECKING:
    from pathlib import Path


def _digest(letter: str) -> str:
    return letter * 64


def _plan() -> UpgradePlan:
    return UpgradePlan(
        machine="main",
        candidate_sha256=_digest("a"),
        legacy_inventory_sha256=_digest("b"),
        boot_sha256=_digest("c"),
        nonce=_digest("d"),
        old_policy_sha256=_digest("e"),
        old_public_sha256=_digest("f"),
        old_profile_sha256=_digest("1"),
        old_epoch=4,
        target_generation=5,
        identity_manifest_sha256=_digest("2"),
        backup_manifest_sha256=_digest("3"),
        target_manifest_sha256=_digest("4"),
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


def _target_loader(plan: UpgradePlan, plan_sha256: str) -> TargetManifest:
    assert plan_sha256 == hashlib.sha256(encode_plan(plan)).hexdigest()
    return TargetManifest(
        machine=plan.machine,
        target_generation=plan.target_generation,
        artifacts=(
            ("administrator_enrollment", _digest("1")),
            ("policy_enrollment", _digest("2")),
            ("policy_image", _digest("3")),
            ("policy_manifest", _digest("4")),
            ("policy_review", _digest("5")),
            ("public_enrollment", _digest("6")),
            ("root_policy", _digest("7")),
            ("seat_inbox_configuration", _digest("8")),
        ),
        user_release="abcdef0",
        user_release_manifest_sha256=_digest("9"),
    )


@final
class _AcknowledgedBackend:
    def __init__(self, plan: UpgradePlan, plan_sha256: str) -> None:
        self._plan: UpgradePlan = plan
        self._plan_sha256: str = plan_sha256

    def reconcile(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        assert plan == self._plan
        assert plan_sha256 == self._plan_sha256
        receipt = GuardReceipt(
            operation="reconcile",
            machine=plan.machine,
            plan_sha256=plan_sha256,
            candidate_sha256=plan.candidate_sha256,
            nonce=plan.nonce,
            boot_sha256=plan.boot_sha256,
            before_epoch=plan.target_generation,
            after_epoch=plan.target_generation,
            policy_generation=plan.target_generation,
            proof_kind="reconciliation",
            reconciliation="acknowledged",
            active_committed_jobs=0,
            evidence_sha256=_digest("4"),
        )
        return VerifiedReceipt(
            receipt, hashlib.sha256(encode_guard_receipt(receipt)).hexdigest()
        )

    def inspect(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        raise AssertionError("acknowledged transaction must not inspect")

    def close(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        raise AssertionError("acknowledged transaction must not close")

    def advance(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        raise AssertionError("acknowledged transaction must not advance")

    def cold(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        raise AssertionError("acknowledged transaction must not cold-adopt")

    def retire(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        raise AssertionError("acknowledged transaction must not retire")


def test_coordinator_reconciles_native_ack_before_automatic_rollback(
    tmp_path: Path,
) -> None:
    plan = _plan()
    plan_bytes = encode_plan(plan)
    plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()
    store = UpgradeJournalStore(tmp_path, required_uid=None)
    stale = transition_journal(
        store.create(plan, plan_sha256),
        UpgradePhase.USER_ALIGNED,
        allow_replay=True,
    )
    store.publish(stale)

    def loader(identifier: str, machine: str) -> bytes:
        assert identifier == plan_sha256
        assert machine == plan.machine
        return plan_bytes

    coordinator = UpgradeCoordinator(
        backend=_AcknowledgedBackend(plan, plan_sha256),
        journal_store=store,
        plan_loader=loader,
        target_manifest_loader=_target_loader,
    )

    with pytest.raises(UpgradeError, match="acknowledged"):
        coordinator.run("rollback", plan.candidate_sha256, plan_sha256, plan.machine)

    assert store.load(plan_sha256).phase is UpgradePhase.ACKNOWLEDGED


def test_coordinator_refuses_a_changed_candidate_before_calling_backend(
    tmp_path: Path,
) -> None:
    plan = _plan()
    plan_bytes = encode_plan(plan)
    plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()
    store = UpgradeJournalStore(tmp_path, required_uid=None)

    def loader(identifier: str, machine: str) -> bytes:
        assert identifier == plan_sha256
        assert machine == plan.machine
        return plan_bytes

    coordinator = UpgradeCoordinator(
        backend=_AcknowledgedBackend(plan, plan_sha256),
        journal_store=store,
        plan_loader=loader,
        target_manifest_loader=_target_loader,
    )

    with pytest.raises(UpgradeError, match="candidate"):
        coordinator.run("upgrade", _digest("9"), plan_sha256, plan.machine)

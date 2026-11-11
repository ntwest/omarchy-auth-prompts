from __future__ import annotations

import ast
import hashlib
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, TypeIs

import pytest

from privilege.packaging.upgrade_records import (
    RUNTIME_DESTINATIONS,
    GuardReceipt,
    NativeReceiptStore,
    UpgradePlan,
    UpgradeRecordError,
    capture_inventory,
    decode_inventory,
    decode_plan,
    decode_target_manifest,
    encode_guard_receipt,
    encode_plan,
)

if TYPE_CHECKING:
    from collections.abc import Callable


def _digest(letter: str) -> str:
    return letter * 64


def _plan(*, target_generation: int = 10) -> UpgradePlan:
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
        target_generation=target_generation,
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


def _receipt(*, active_committed_jobs: int = 0) -> GuardReceipt:
    plan = _plan()
    return GuardReceipt(
        operation="inspect",
        machine=plan.machine,
        plan_sha256=hashlib.sha256(encode_plan(plan)).hexdigest(),
        candidate_sha256=plan.candidate_sha256,
        nonce=plan.nonce,
        boot_sha256=plan.boot_sha256,
        before_epoch=plan.old_epoch,
        after_epoch=plan.old_epoch,
        policy_generation=plan.old_epoch,
        proof_kind="inventory",
        reconciliation="not_applicable",
        active_committed_jobs=active_committed_jobs,
        evidence_sha256=_digest("4"),
    )


def _reorder_machine(record: bytes) -> bytes:
    return record.replace(
        b"machine=main\n",
        b"candidate_sha256=" + _digest("a").encode() + b"\nmachine=main\n",
        1,
    )


def _duplicate_machine(record: bytes) -> bytes:
    return record.replace(b"machine=main\n", b"machine=main\nmachine=main\n", 1)


def _append_unknown_field(record: bytes) -> bytes:
    return record + b"extra=value\n"


def test_plan_round_trip_has_only_canonical_ordered_fields() -> None:
    plan = _plan()

    assert decode_plan(encode_plan(plan)) == plan


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (_reorder_machine, "field"),
        (_duplicate_machine, "field"),
        (_append_unknown_field, "field count"),
    ],
)
def test_plan_rejects_reordered_duplicate_or_unknown_fields(
    change: Callable[[bytes], bytes], expected: str
) -> None:
    record = encode_plan(_plan())

    with pytest.raises(UpgradeRecordError, match=expected):
        decode_plan(change(record))


def test_plan_refuses_more_than_sixteen_epoch_advances() -> None:
    with pytest.raises(UpgradeRecordError, match="sixteen"):
        encode_plan(_plan(target_generation=21))


def test_receipt_refuses_counter_overflow_and_mutating_positive_count() -> None:
    with pytest.raises(UpgradeRecordError, match="active_committed_jobs"):
        encode_guard_receipt(_receipt(active_committed_jobs=(1 << 32)))

    with pytest.raises(UpgradeRecordError, match="zero committed"):
        encode_guard_receipt(_receipt(active_committed_jobs=1))


def test_native_store_rehashes_receipt_and_evidence_before_decoding(
    tmp_path: Path,
) -> None:
    plan = _plan()
    plan_sha256 = hashlib.sha256(encode_plan(plan)).hexdigest()
    evidence = b"native evidence\n"
    receipt = GuardReceipt(
        operation="inspect",
        machine=plan.machine,
        plan_sha256=plan_sha256,
        candidate_sha256=plan.candidate_sha256,
        nonce=plan.nonce,
        boot_sha256=plan.boot_sha256,
        before_epoch=plan.old_epoch,
        after_epoch=plan.old_epoch,
        policy_generation=plan.old_epoch,
        proof_kind="inventory",
        reconciliation="not_applicable",
        active_committed_jobs=0,
        evidence_sha256=hashlib.sha256(evidence).hexdigest(),
    )
    receipt_bytes = encode_guard_receipt(receipt)
    receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
    base = tmp_path / plan_sha256 / "native"
    receipts = base / "receipts"
    evidence_directory = base / "evidence"
    receipts.mkdir(parents=True)
    evidence_directory.mkdir()
    for directory in (
        tmp_path,
        tmp_path / plan_sha256,
        base,
        receipts,
        evidence_directory,
    ):
        directory.chmod(0o700)
    receipt_path = receipts / f"{receipt_sha256}.receipt"
    evidence_path = evidence_directory / f"{receipt.evidence_sha256}.evidence"
    receipt_path.write_bytes(receipt_bytes)
    evidence_path.write_bytes(evidence)
    receipt_path.chmod(0o600)
    evidence_path.chmod(0o600)
    store = NativeReceiptStore(tmp_path, required_uid=os.getuid())

    assert store.read_receipt(plan, plan_sha256, receipt_sha256) == receipt

    receipt_path.write_bytes(b"changed")
    receipt_path.chmod(0o600)
    with pytest.raises(UpgradeRecordError, match="digest"):
        store.read_receipt(plan, plan_sha256, receipt_sha256)


def test_inventory_capture_is_complete_and_canonical_without_activation(
    tmp_path: Path,
) -> None:
    inventory = capture_inventory(
        _digest("a"), "main", root=tmp_path, required_uid=os.getuid()
    )

    entries = decode_inventory(inventory)

    assert entries
    assert all(entry.presence == "absent" for entry in entries)


def test_target_manifest_requires_every_ordered_fixed_artifact() -> None:
    roles = (
        "administrator_enrollment",
        "policy_enrollment",
        "policy_image",
        "policy_manifest",
        "policy_review",
        "public_enrollment",
        "root_policy",
        "seat_inbox_configuration",
    )
    manifest = (
        "version=1\n"
        "machine=main\n"
        "target_generation=10\n"
        + "".join(
            f"artifact={role}|{_digest(str(index))}\n"
            for index, role in enumerate(roles, start=1)
        )
        + "user_release=abcdef0\n"
        + f"user_release_manifest_sha256={_digest('a')}\n"
    ).encode()

    assert decode_target_manifest(manifest).target_generation == 10
    with pytest.raises(UpgradeRecordError, match="artifact order"):
        decode_target_manifest(
            manifest.replace(b"artifact=policy_image", b"artifact=profile_image", 1)
        )


def _is_catalogue_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def test_native_python_and_installer_share_the_complete_runtime_catalogue() -> None:
    root = Path(__file__).resolve().parents[1]
    tree = ast.parse((root / "privilege/packaging/install-root.py").read_text())
    expected: dict[str, str] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "_RUNTIME_DESTINATIONS"
        ):
            assert node.value is not None
            value: object = ast.literal_eval(node.value)
            assert _is_catalogue_object(value)
            for role, path in value.items():
                assert isinstance(path, str)
                expected[role] = path
    assert expected
    assert expected == RUNTIME_DESTINATIONS
    source = (root / "privilege/native/upgrade_records.cpp").read_text()
    block = source.split("// BEGIN fixed runtime catalogue:", 1)[1].split(
        "// END fixed runtime catalogue.", 1
    )[0]
    entries = list(
        re.finditer(
            r'UpgradeRuntimeRole\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,?\s*\}', block
        )
    )
    native = {entry.group(1): entry.group(2) for entry in entries}
    assert len(native) == len(entries)
    assert native == expected

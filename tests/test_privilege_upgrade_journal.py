from __future__ import annotations

import threading
from typing import TYPE_CHECKING

import pytest

from privilege.packaging.upgrade_journal import (
    PublicationEvent,
    UpgradeJournal,
    UpgradeJournalError,
    UpgradeJournalStore,
    UpgradePhase,
    append_publication,
    decode_journal,
    encode_journal,
    transition_journal,
)

if TYPE_CHECKING:
    from pathlib import Path


def _digest(letter: str) -> str:
    return letter * 64


def _journal() -> UpgradeJournal:
    return UpgradeJournal(
        machine="main",
        plan_sha256=_digest("a"),
        candidate_sha256=_digest("b"),
        nonce=_digest("c"),
        phase=UpgradePhase.PREPARED,
        sequence=1,
        backup_manifest_sha256=_digest("d"),
        ever_acknowledged=False,
    )


def test_journal_enforces_the_branching_phase_chain() -> None:
    journal = _journal()

    with pytest.raises(UpgradeJournalError, match="phase transition"):
        transition_journal(journal, UpgradePhase.BACKED_UP)

    closed = transition_journal(journal, UpgradePhase.ADMISSION_CLOSED)
    assert (
        transition_journal(closed, UpgradePhase.MODERN_SETTLED).phase
        is UpgradePhase.MODERN_SETTLED
    )


def test_native_acknowledgement_can_reconcile_stale_journal_without_rollback() -> None:
    reconciled = transition_journal(
        _journal(), UpgradePhase.ACKNOWLEDGED, native_acknowledged=True
    )

    assert reconciled.phase is UpgradePhase.ACKNOWLEDGED
    assert reconciled.ever_acknowledged is True
    with pytest.raises(UpgradeJournalError, match="rollback"):
        transition_journal(reconciled, UpgradePhase.ROLLED_BACK)


def test_acknowledgement_phase_requires_a_native_receipt() -> None:
    aligned = transition_journal(
        _journal(), UpgradePhase.USER_ALIGNED, allow_replay=True
    )

    with pytest.raises(UpgradeJournalError, match="native"):
        transition_journal(aligned, UpgradePhase.ACKNOWLEDGED)


def test_publication_records_are_append_only_and_idempotent() -> None:
    backup = append_publication(
        _journal(),
        role="native_broker",
        before_sha256=_digest("1"),
        after_sha256=_digest("1"),
        state="backed-up",
    )
    installed = append_publication(
        backup,
        role="native_broker",
        before_sha256=_digest("1"),
        after_sha256=_digest("2"),
        state="installed",
    )

    assert (
        append_publication(
            installed,
            role="native_broker",
            before_sha256=_digest("1"),
            after_sha256=_digest("2"),
            state="installed",
        )
        == installed
    )
    with pytest.raises(UpgradeJournalError, match="publication"):
        append_publication(
            installed,
            role="native_broker",
            before_sha256=_digest("2"),
            after_sha256=_digest("3"),
            state="installed",
        )


def test_fence_bound_roles_cannot_be_byte_restored() -> None:
    backup = append_publication(
        _journal(),
        role="root_policy",
        before_sha256=_digest("1"),
        after_sha256=_digest("1"),
        state="backed-up",
    )

    with pytest.raises(UpgradeJournalError, match="fence"):
        append_publication(
            backup,
            role="root_policy",
            before_sha256=_digest("1"),
            after_sha256=_digest("2"),
            state="restored",
        )


def test_fence_bound_roles_record_regeneration_without_restoration() -> None:
    backup = append_publication(
        _journal(),
        role="root_policy",
        before_sha256=_digest("1"),
        after_sha256=_digest("1"),
        state="backed-up",
    )

    regenerated = append_publication(
        backup,
        role="root_policy",
        before_sha256=_digest("1"),
        after_sha256=_digest("2"),
        state="fence-regenerated",
    )

    event = regenerated.events[-1]
    assert isinstance(event, PublicationEvent)
    assert event.state == "fence-regenerated"


def test_journal_encoding_rejects_missing_event_ids() -> None:
    journal = append_publication(
        _journal(),
        role="native_broker",
        before_sha256=_digest("1"),
        after_sha256=_digest("1"),
        state="backed-up",
    )
    malformed = encode_journal(journal).replace(b"publication=1|", b"publication=2|")

    with pytest.raises(UpgradeJournalError, match="event"):
        decode_journal(malformed)


def test_machine_wide_lock_blocks_a_second_plan(tmp_path: Path) -> None:
    store = UpgradeJournalStore(tmp_path, required_uid=None)
    first = _digest("a")
    second = _digest("b")
    acquired = threading.Event()

    def acquire_second() -> None:
        with store.lock(second):
            acquired.set()

    with store.lock(first):
        worker = threading.Thread(target=acquire_second)
        worker.start()
        assert not acquired.wait(timeout=0.05)
    assert acquired.wait(timeout=1)
    worker.join(timeout=1)
    assert not worker.is_alive()

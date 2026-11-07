"""Durable append-only upgrade journal records and publication transitions."""

from __future__ import annotations

import fcntl
import os
import stat
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Final

from privilege.packaging.upgrade_records import (
    MAX_INVENTORY_BYTES,
    RUNTIME_DESTINATIONS,
    UpgradePlan,
    UpgradeRecordError,
    parse_decimal,
    read_regular,
    require_digest,
    require_machine,
)

if TYPE_CHECKING:
    from collections.abc import Generator


JOURNAL_ROOT: Final = Path("/var/lib/omarchy-privilege/upgrades")
MAX_JOURNAL_BYTES: Final = MAX_INVENTORY_BYTES
_HEADER_FIELDS: Final = (
    "version",
    "machine",
    "plan_sha256",
    "candidate_sha256",
    "nonce",
    "phase",
    "sequence",
    "backup_manifest_sha256",
    "ever_acknowledged",
)
_PUBLICATION_STATES: Final = frozenset(
    {"backed-up", "installed", "restored", "removed", "fence-regenerated"}
)
_FENCE_BOUND_ROLES: Final = frozenset(
    {
        "administrator_enrollment",
        "policy_enrollment",
        "policy_image",
        "policy_manifest",
        "policy_review",
        "seat_inbox_configuration",
        "root_policy",
        "public_enrollment",
        "seat_mapping",
        "policy_profile",
        "authority_instance",
        "policy_witness",
        "activation_transaction",
    }
)
_DOCUMENT_ROLES: Final = _FENCE_BOUND_ROLES
_PUBLICATION_ROLES: Final = frozenset(RUNTIME_DESTINATIONS) | _DOCUMENT_ROLES


class UpgradeJournalError(ValueError):
    """A journal record or requested transition violates upgrade durability rules."""


class UpgradePhase(StrEnum):
    """The only durable upgrade milestones."""

    PREPARED = "prepared"
    ADMISSION_CLOSED = "admission-closed"
    LEGACY_RETIRED = "legacy-retired"
    MODERN_SETTLED = "modern-settled"
    BACKED_UP = "backed-up"
    ARTIFACTS_INSTALLED = "artifacts-installed"
    PROFILE_PREPARED = "profile-prepared"
    USER_ALIGNED = "user-aligned"
    ACKNOWLEDGED = "acknowledged"
    ROLLED_BACK = "rolled-back"


@dataclass(frozen=True, slots=True)
class ReceiptEvent:
    """A content-addressed native receipt retained by the journal."""

    event_id: int
    operation: str
    after_epoch: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PublicationEvent:
    """One append-only before/after publication observation."""

    event_id: int
    role: str
    before_sha256: str | None
    after_sha256: str | None
    state: str


@dataclass(frozen=True, slots=True)
class UpgradeJournal:
    """A bound transaction header with an append-only receipt/publication log."""

    machine: str
    plan_sha256: str
    candidate_sha256: str
    nonce: str
    phase: UpgradePhase
    sequence: int
    backup_manifest_sha256: str
    ever_acknowledged: bool
    events: tuple[ReceiptEvent | PublicationEvent, ...] = ()


def _require_journal_digest(value: str, name: str) -> None:
    try:
        require_digest(value, name)
    except UpgradeRecordError as error:
        raise UpgradeJournalError(str(error)) from error


def _require_journal_machine(value: str) -> None:
    try:
        require_machine(value)
    except UpgradeRecordError as error:
        raise UpgradeJournalError(str(error)) from error


def _parse_journal_decimal(value: str, name: str, *, minimum: int, maximum: int) -> int:
    try:
        return parse_decimal(value, name, minimum=minimum, maximum=maximum)
    except UpgradeRecordError as error:
        raise UpgradeJournalError(str(error)) from error


def _validate_event(
    event: ReceiptEvent | PublicationEvent,
    previous: PublicationEvent | None,
    original: PublicationEvent | None,
) -> PublicationEvent | None:
    if isinstance(event, ReceiptEvent):
        if event.operation not in {
            "inspect",
            "close",
            "advance",
            "cold",
            "retire",
            "reconcile",
        }:
            raise UpgradeJournalError("receipt event operation is invalid")
        _parse_journal_decimal(
            str(event.after_epoch),
            "after_epoch",
            minimum=1,
            maximum=9_223_372_036_854_775_806,
        )
        _require_journal_digest(event.sha256, "receipt sha256")
        return previous
    if event.role not in _PUBLICATION_ROLES:
        raise UpgradeJournalError("publication role is not in the fixed catalogue")
    if event.state not in _PUBLICATION_STATES:
        raise UpgradeJournalError("publication state is invalid")
    for name, value in (
        ("before sha256", event.before_sha256),
        ("after sha256", event.after_sha256),
    ):
        if value is not None:
            _require_journal_digest(value, name)
    is_fence_bound = event.role in _FENCE_BOUND_ROLES
    if previous is None:
        if event.state != "backed-up":
            raise UpgradeJournalError("publication must begin with backed-up")
        if event.before_sha256 != event.after_sha256:
            raise UpgradeJournalError(
                "backed-up publication must retain the exact old state"
            )
        return event
    if event.before_sha256 != previous.after_sha256:
        raise UpgradeJournalError(
            "publication before hash does not match prior live bytes"
        )
    if is_fence_bound:
        if event.state != "fence-regenerated" or event.after_sha256 is None:
            raise UpgradeJournalError(
                "fence-bound documents require fence regeneration"
            )
        return event
    if previous.state in {"restored", "removed"}:
        raise UpgradeJournalError(
            "terminal runtime publication cannot be installed again"
        )
    if previous.state == "backed-up":
        if event.state != "installed" or event.after_sha256 is None:
            raise UpgradeJournalError("runtime artifact must be installed after backup")
        return event
    if previous.state == "installed":
        if (
            event.state == "restored"
            and original is not None
            and original.after_sha256 is not None
            and event.after_sha256 == original.after_sha256
        ):
            return event
        if (
            event.state == "removed"
            and original is not None
            and original.after_sha256 is None
            and event.after_sha256 is None
        ):
            return event
    raise UpgradeJournalError("invalid publication transition")


def _validate_journal(journal: UpgradeJournal) -> None:
    _require_journal_machine(journal.machine)
    for name in ("plan_sha256", "candidate_sha256", "nonce", "backup_manifest_sha256"):
        _require_journal_digest(getattr(journal, name), name)
    if journal.sequence < 1:
        raise UpgradeJournalError("journal sequence must be positive")
    if journal.phase is UpgradePhase.ACKNOWLEDGED and not journal.ever_acknowledged:
        raise UpgradeJournalError("acknowledged phase requires its permanent latch")
    previous_by_role: dict[str, PublicationEvent] = {}
    original_by_role: dict[str, PublicationEvent] = {}
    for expected_id, event in enumerate(journal.events, start=1):
        if event.event_id != expected_id:
            raise UpgradeJournalError("journal event IDs must be contiguous")
        previous = (
            previous_by_role.get(event.role)
            if isinstance(event, PublicationEvent)
            else None
        )
        original = (
            original_by_role.get(event.role)
            if isinstance(event, PublicationEvent)
            else None
        )
        checked = _validate_event(event, previous, original)
        if checked is not None:
            previous_by_role[checked.role] = checked
            if original is None:
                original_by_role[checked.role] = checked


def encode_journal(journal: UpgradeJournal) -> bytes:
    """Encode a bounded canonical journal with its full append-only event log."""
    _validate_journal(journal)
    headers = (
        "1",
        journal.machine,
        journal.plan_sha256,
        journal.candidate_sha256,
        journal.nonce,
        journal.phase.value,
        str(journal.sequence),
        journal.backup_manifest_sha256,
        "1" if journal.ever_acknowledged else "0",
    )
    lines = [
        f"{name}={value}\n" for name, value in zip(_HEADER_FIELDS, headers, strict=True)
    ]
    for event in journal.events:
        if isinstance(event, ReceiptEvent):
            lines.append(
                f"receipt={event.event_id}|{event.operation}|{event.after_epoch}|{event.sha256}\n"
            )
        else:
            before = event.before_sha256 if event.before_sha256 is not None else "-"
            after = event.after_sha256 if event.after_sha256 is not None else "-"
            lines.append(
                f"publication={event.event_id}|{event.role}|{before}|{after}|{event.state}\n"
            )
    encoded = "".join(lines).encode("ascii")
    if len(encoded) > MAX_JOURNAL_BYTES:
        raise UpgradeJournalError("journal exceeds the record bound")
    return encoded


def _parse_event(line: str) -> ReceiptEvent | PublicationEvent:
    tag, separator, payload = line.partition("=")
    if separator != "=":
        raise UpgradeJournalError("journal event is malformed")
    parts = payload.split("|")
    if tag == "receipt" and len(parts) == 4:
        event_id = _parse_journal_decimal(
            parts[0], "event ID", minimum=1, maximum=9_223_372_036_854_775_807
        )
        after_epoch = _parse_journal_decimal(
            parts[2], "after_epoch", minimum=1, maximum=9_223_372_036_854_775_806
        )
        return ReceiptEvent(event_id, parts[1], after_epoch, parts[3])
    if tag == "publication" and len(parts) == 5:
        event_id = _parse_journal_decimal(
            parts[0], "event ID", minimum=1, maximum=9_223_372_036_854_775_807
        )
        before = None if parts[2] == "-" else parts[2]
        after = None if parts[3] == "-" else parts[3]
        return PublicationEvent(event_id, parts[1], before, after, parts[4])
    raise UpgradeJournalError("journal event is malformed")


def decode_journal(data: bytes) -> UpgradeJournal:
    """Decode a canonical journal without accepting unknown headers or events."""
    if not data or len(data) > MAX_JOURNAL_BYTES:
        raise UpgradeJournalError("journal exceeds the record bound")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise UpgradeJournalError("journal is not ASCII") from error
    if not text.endswith("\n"):
        raise UpgradeJournalError("journal has no final newline")
    lines = text[:-1].split("\n")
    if len(lines) < len(_HEADER_FIELDS):
        raise UpgradeJournalError("journal has missing headers")
    values: dict[str, str] = {}
    for expected, line in zip(_HEADER_FIELDS, lines, strict=False):
        name, separator, value = line.partition("=")
        if name != expected or separator != "=" or not value:
            raise UpgradeJournalError("journal header order is invalid")
        values[name] = value
    if values["version"] != "1":
        raise UpgradeJournalError("journal version is unsupported")
    try:
        phase = UpgradePhase(values["phase"])
    except ValueError as error:
        raise UpgradeJournalError("journal phase is invalid") from error
    latch = values["ever_acknowledged"]
    if latch not in {"0", "1"}:
        raise UpgradeJournalError("journal acknowledgement latch is invalid")
    journal = UpgradeJournal(
        machine=values["machine"],
        plan_sha256=values["plan_sha256"],
        candidate_sha256=values["candidate_sha256"],
        nonce=values["nonce"],
        phase=phase,
        sequence=_parse_journal_decimal(
            values["sequence"], "sequence", minimum=1, maximum=9_223_372_036_854_775_807
        ),
        backup_manifest_sha256=values["backup_manifest_sha256"],
        ever_acknowledged=latch == "1",
        events=tuple(_parse_event(line) for line in lines[len(_HEADER_FIELDS) :]),
    )
    _validate_journal(journal)
    if encode_journal(journal) != data:
        raise UpgradeJournalError("journal is not canonical")
    return journal


def _next_event_id(journal: UpgradeJournal) -> int:
    return len(journal.events) + 1


def append_receipt(
    journal: UpgradeJournal, *, operation: str, after_epoch: int, sha256: str
) -> UpgradeJournal:
    """Append one verified native receipt, leaving an exact retry unchanged."""
    proposed = ReceiptEvent(_next_event_id(journal), operation, after_epoch, sha256)
    for event in journal.events:
        if isinstance(event, ReceiptEvent) and (
            event.operation,
            event.after_epoch,
            event.sha256,
        ) == (operation, after_epoch, sha256):
            return journal
    updated = replace(
        journal, sequence=journal.sequence + 1, events=(*journal.events, proposed)
    )
    _validate_journal(updated)
    return updated


def append_publication(
    journal: UpgradeJournal,
    *,
    role: str,
    before_sha256: str | None,
    after_sha256: str | None,
    state: str,
) -> UpgradeJournal:
    """Append one valid publication state or return an exact durable retry."""
    for event in journal.events:
        if isinstance(event, PublicationEvent) and (
            event.role,
            event.before_sha256,
            event.after_sha256,
            event.state,
        ) == (role, before_sha256, after_sha256, state):
            return journal
    proposed = PublicationEvent(
        _next_event_id(journal), role, before_sha256, after_sha256, state
    )
    updated = replace(
        journal, sequence=journal.sequence + 1, events=(*journal.events, proposed)
    )
    _validate_journal(updated)
    return updated


def transition_journal(
    journal: UpgradeJournal,
    phase: UpgradePhase,
    *,
    native_acknowledged: bool = False,
    allow_rollback: bool = False,
    allow_replay: bool = False,
) -> UpgradeJournal:
    """Advance only through the legal migration chain, preserving the acknowledgement latch."""
    if phase is journal.phase:
        return journal
    if phase is UpgradePhase.ACKNOWLEDGED and native_acknowledged:
        return replace(
            journal,
            phase=phase,
            sequence=journal.sequence + 1,
            ever_acknowledged=True,
        )
    if phase is UpgradePhase.ACKNOWLEDGED:
        raise UpgradeJournalError("acknowledgement requires a native receipt")
    if phase is UpgradePhase.ROLLED_BACK:
        if journal.ever_acknowledged:
            raise UpgradeJournalError(
                "acknowledged journal cannot automatically rollback"
            )
        if not allow_rollback:
            raise UpgradeJournalError(
                "rollback requires fresh closure and restoration evidence"
            )
        return replace(journal, phase=phase, sequence=journal.sequence + 1)
    allowed: dict[UpgradePhase, frozenset[UpgradePhase]] = {
        UpgradePhase.PREPARED: frozenset({UpgradePhase.ADMISSION_CLOSED}),
        UpgradePhase.ADMISSION_CLOSED: frozenset(
            {UpgradePhase.LEGACY_RETIRED, UpgradePhase.MODERN_SETTLED}
        ),
        UpgradePhase.LEGACY_RETIRED: frozenset({UpgradePhase.BACKED_UP}),
        UpgradePhase.MODERN_SETTLED: frozenset({UpgradePhase.BACKED_UP}),
        UpgradePhase.BACKED_UP: frozenset({UpgradePhase.ARTIFACTS_INSTALLED}),
        UpgradePhase.ARTIFACTS_INSTALLED: frozenset({UpgradePhase.PROFILE_PREPARED}),
        UpgradePhase.PROFILE_PREPARED: frozenset({UpgradePhase.USER_ALIGNED}),
        UpgradePhase.USER_ALIGNED: frozenset({UpgradePhase.ACKNOWLEDGED}),
        UpgradePhase.ACKNOWLEDGED: frozenset(),
        UpgradePhase.ROLLED_BACK: frozenset(),
    }
    if phase not in allowed[journal.phase] and not allow_replay:
        raise UpgradeJournalError("illegal phase transition")
    return replace(
        journal,
        phase=phase,
        sequence=journal.sequence + 1,
        ever_acknowledged=journal.ever_acknowledged,
    )


class UpgradeJournalStore:
    """Root-owned, fsynced journal publication under a separate upgrade lock."""

    def __init__(
        self, root: Path = JOURNAL_ROOT, *, required_uid: int | None = 0
    ) -> None:
        self._root: Path = root
        self._required_uid: int | None = required_uid

    def _require_directory(self, directory: Path, *, create: bool) -> None:
        if create:
            try:
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError as error:
                raise UpgradeJournalError(
                    "journal directory cannot be created"
                ) from error
        try:
            metadata = directory.lstat()
        except OSError as error:
            raise UpgradeJournalError("journal directory is unavailable") from error
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise UpgradeJournalError("journal directory is unsafe")
        if stat.S_IMODE(metadata.st_mode) != 0o700:
            raise UpgradeJournalError("journal directory does not have mode 0700")
        if self._required_uid is not None and metadata.st_uid != self._required_uid:
            raise UpgradeJournalError("journal directory owner is not trusted")

    def _transaction_directory(self, plan_sha256: str, *, create: bool) -> Path:
        _require_journal_digest(plan_sha256, "plan_sha256")
        self._require_directory(self._root, create=create)
        transaction = self._root / plan_sha256
        self._require_directory(transaction, create=create)
        return transaction

    def create(self, plan: UpgradePlan, plan_sha256: str) -> UpgradeJournal:
        """Create an in-memory prepared journal after checking its complete binding."""
        _require_journal_digest(plan_sha256, "plan_sha256")
        return UpgradeJournal(
            machine=plan.machine,
            plan_sha256=plan_sha256,
            candidate_sha256=plan.candidate_sha256,
            nonce=plan.nonce,
            phase=UpgradePhase.PREPARED,
            sequence=1,
            backup_manifest_sha256=plan.backup_manifest_sha256,
            ever_acknowledged=False,
        )

    def load(self, plan_sha256: str) -> UpgradeJournal:
        """Load one bounded no-follow journal and verify its directory metadata."""
        transaction = self._transaction_directory(plan_sha256, create=False)
        try:
            data = read_regular(
                transaction / "journal",
                maximum=MAX_JOURNAL_BYTES,
                required_uid=self._required_uid,
            )
        except UpgradeRecordError as error:
            raise UpgradeJournalError(str(error)) from error
        journal = decode_journal(data)
        if journal.plan_sha256 != plan_sha256:
            raise UpgradeJournalError("journal plan binding changed")
        return journal

    def has_journal(self, plan_sha256: str) -> bool:
        """Return false only when the final fixed journal path is genuinely absent."""
        _require_journal_digest(plan_sha256, "plan_sha256")
        path = self._root / plan_sha256 / "journal"
        try:
            path.lstat()
        except FileNotFoundError:
            return False
        except OSError as error:
            raise UpgradeJournalError("journal path cannot be inspected") from error
        return True

    def publish(self, journal: UpgradeJournal) -> None:
        """Atomically publish a complete replacement and fsync the transaction directory."""
        data = encode_journal(journal)
        transaction = self._transaction_directory(journal.plan_sha256, create=True)
        temporary = transaction / f".journal.{os.getpid()}.{journal.sequence}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            descriptor = os.open(temporary, flags, 0o600)
            try:
                written = 0
                while written < len(data):
                    written += os.write(descriptor, data[written:])
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            temporary.replace(transaction / "journal")
            directory_descriptor = os.open(
                transaction, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
            )
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
        except OSError as error:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
            raise UpgradeJournalError("journal publication failed") from error

    @contextmanager
    def lock(self, plan_sha256: str) -> Generator[None]:
        """Serialize all machine upgrades without taking lifecycle/authentication locks."""
        _require_journal_digest(plan_sha256, "plan_sha256")
        self._require_directory(self._root, create=True)
        lock_path = self._root / "upgrade.lock"
        descriptor = os.open(
            lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600
        )
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise UpgradeJournalError("upgrade lock is unsafe")
            if self._required_uid is not None and metadata.st_uid != self._required_uid:
                raise UpgradeJournalError("upgrade lock owner is not trusted")
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            self._transaction_directory(plan_sha256, create=True)
            yield
        finally:
            os.close(descriptor)

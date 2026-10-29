"""Evidence-reader contracts for the fixed privilege lifecycle paths."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from types import ModuleType


class _CurrentPolicyWitness(Protocol):
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str


class _ActivationTransaction(Protocol):
    state: str
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str


class _SystemBackend(Protocol):
    def read(self, path: Path) -> bytes: ...

    def read_evidence_record(
        self, path: Path, *, require_private_parent: bool
    ) -> bytes: ...

    def boot_sha256(self) -> str: ...

    def current_policy_witness(self) -> _CurrentPolicyWitness: ...

    def activation_transaction(self) -> _ActivationTransaction: ...

    def begin_activation_transaction(self) -> _ActivationTransaction: ...


class _Module(Protocol):
    LifecycleError: type[Exception]
    SystemBackend: type[_SystemBackend]

    def parse_current_policy_witness(self, contents: bytes) -> _CurrentPolicyWitness: ...

    def parse_activation_transaction(
        self, contents: bytes
    ) -> _ActivationTransaction: ...

    def secure_ancestors(self, path: Path) -> bool: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return all(
        hasattr(value, name)
        for name in (
            "LifecycleError",
            "SystemBackend",
            "parse_current_policy_witness",
            "parse_activation_transaction",
        )
    )


def _module() -> _Module:
    path = Path(__file__).resolve().parent.parent / "privilege/packaging/lifecycle.py"
    loader = SourceFileLoader("privilege_lifecycle_evidence", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("lifecycle evidence reader has an invalid test interface")
    return module


_PROFILE = "a" * 128
_BOOT = "b" * 64
_CURRENT_POLICY_WITNESS = Path(
    "/run/omarchy-privilege-broker/current-policy-witness-v1"
)
_ACTIVATION_TRANSACTION = Path("/var/lib/omarchy-privilege/activation-transaction-v1")
_ROOT_POLICY = Path("/etc/omarchy-privilege/root-policy-v1.json")
_PUBLIC_ENROLLMENT = Path("/etc/omarchy-privilege/public-enrollment-v2.json")
_AUTHORITY_INSTANCE = Path("/run/omarchy-privilege/authority-instance-v1")


def _sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _allow_ancestors(_path: Path) -> bool:
    return True


def _instance(*, generation: int = 23) -> bytes:
    return (
        "version=1\n"
        f"profile={_PROFILE}\n"
        "pid=42\n"
        "start=100\n"
        "mount_namespace=101\n"
        "bus_owner=:1.4\n"
        "snapshot_sha256=c" + "c" * 63 + "\n"
        "snapshot_verity_sha256=d" + "d" * 63 + "\n"
        "snapshot_device=1\n"
        "snapshot_inode=2\n"
        "polkit_package=127-3\n"
        "authority_executable=/usr/lib/polkit-1/polkitd\n"
        "snapshot_image=/var/lib/omarchy-privilege/policy/profile.squashfs\n"
        f"boot_sha256={_BOOT}\n"
        f"generation={generation}\n"
    ).encode("ascii")


def _witness(*, instance: bytes, root_policy: bytes, enrollment: bytes) -> bytes:
    return (
        f"profile_id={_PROFILE}\n"
        "profile_epoch=23\n"
        "active_instance_generation=23\n"
        "root_policy_generation=41\n"
        f"boot_sha256={_BOOT}\n"
        f"root_policy_sha256={_sha256(root_policy)}\n"
        f"public_enrollment_sha256={_sha256(enrollment)}\n"
        f"authority_instance_sha256={_sha256(instance)}\n"
    ).encode("ascii")


def _transaction(*, witness: bytes, state: str = "pending") -> bytes:
    return b"version=1\nstate=" + state.encode("ascii") + b"\n" + witness


def test_current_policy_witness_parses_only_the_canonical_eight_lines() -> None:
    """Accepting reordered witness fields would let equivalent-looking stale data pass."""
    module = _module()
    instance = _instance()
    root_policy = b'{"policy_generation":41}'
    enrollment = b'{"version":2}'

    parsed = module.parse_current_policy_witness(
        _witness(
            instance=instance,
            root_policy=root_policy,
            enrollment=enrollment,
        )
    )

    assert parsed.profile_id == _PROFILE
    assert parsed.profile_epoch == 23
    assert parsed.active_instance_generation == 23
    assert parsed.root_policy_generation == 41


@pytest.mark.parametrize(
    "contents",
    [
        b"profile_epoch=23\nprofile_id=" + _PROFILE.encode("ascii") + b"\n",
        b"profile_id=" + _PROFILE.encode("ascii") + b"\nprofile_epoch=023\n",
        b"profile_id=" + _PROFILE.encode("ascii") + b"\n" * 8,
    ],
)
def test_current_policy_witness_rejects_noncanonical_content(contents: bytes) -> None:
    """Permitting a duplicate, reordering, or noncanonical decimal weakens the record seal."""
    module = _module()

    with pytest.raises(module.LifecycleError, match="current policy witness"):
        module.parse_current_policy_witness(contents)


def test_activation_transaction_parses_only_pending_or_acknowledged_state() -> None:
    """An unrecognized durable state must not become an implicit admission state."""
    module = _module()
    instance = _instance()
    root_policy = b'{"policy_generation":41}'
    enrollment = b'{"version":2}'
    witness = _witness(
        instance=instance,
        root_policy=root_policy,
        enrollment=enrollment,
    )

    parsed = module.parse_activation_transaction(_transaction(witness=witness))

    assert parsed.state == "pending"
    with pytest.raises(module.LifecycleError, match="activation transaction"):
        module.parse_activation_transaction(_transaction(witness=witness, state="open"))


def test_current_policy_witness_binds_all_current_root_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Changing one separately rooted input must make the witness unreadable."""
    module = _module()
    instance = _instance()
    root_policy = b'{"policy_generation":41}'
    enrollment = b'{"version":2}'
    witness = _witness(
        instance=instance,
        root_policy=root_policy,
        enrollment=enrollment,
    )
    contents = {
        _CURRENT_POLICY_WITNESS: witness,
        _ROOT_POLICY: root_policy,
        _PUBLIC_ENROLLMENT: enrollment,
        _AUTHORITY_INSTANCE: instance,
    }

    def read_evidence(
        _self: _SystemBackend, path: Path, *, require_private_parent: bool
    ) -> bytes:
        assert require_private_parent is False
        return contents[path]

    def read(_self: _SystemBackend, path: Path) -> bytes:
        return contents[path]

    def current_boot(_self: _SystemBackend) -> str:
        return _BOOT

    monkeypatch.setattr(module.SystemBackend, "read_evidence_record", read_evidence)
    monkeypatch.setattr(module.SystemBackend, "read", read)
    monkeypatch.setattr(module.SystemBackend, "boot_sha256", current_boot)

    parsed = module.SystemBackend().current_policy_witness()

    assert parsed.authority_instance_sha256 == _sha256(instance)
    contents[_PUBLIC_ENROLLMENT] = b'{"version":3}'
    with pytest.raises(module.LifecycleError, match="current policy witness"):
        module.SystemBackend().current_policy_witness()


def test_activation_transaction_requires_a_fresh_matching_witness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pending record from a changed policy must not be reused for activation."""
    module = _module()
    instance = _instance()
    root_policy = b'{"policy_generation":41}'
    enrollment = b'{"version":2}'
    witness = _witness(
        instance=instance,
        root_policy=root_policy,
        enrollment=enrollment,
    )
    transaction = _transaction(witness=witness)
    contents = {
        _CURRENT_POLICY_WITNESS: witness,
        _ACTIVATION_TRANSACTION: transaction,
        _ROOT_POLICY: root_policy,
        _PUBLIC_ENROLLMENT: enrollment,
        _AUTHORITY_INSTANCE: instance,
    }

    def read_evidence(
        _self: _SystemBackend, path: Path, *, require_private_parent: bool
    ) -> bytes:
        assert require_private_parent is (path == _ACTIVATION_TRANSACTION)
        return contents[path]

    def read(_self: _SystemBackend, path: Path) -> bytes:
        return contents[path]

    def current_boot(_self: _SystemBackend) -> str:
        return _BOOT

    monkeypatch.setattr(module.SystemBackend, "read_evidence_record", read_evidence)
    monkeypatch.setattr(module.SystemBackend, "read", read)
    monkeypatch.setattr(module.SystemBackend, "boot_sha256", current_boot)

    parsed = module.SystemBackend().activation_transaction()

    assert parsed.state == "pending"
    contents[_ACTIVATION_TRANSACTION] = transaction.replace(
        b"profile_epoch=23\nactive_instance_generation=23",
        b"profile_epoch=24\nactive_instance_generation=24",
    )
    with pytest.raises(module.LifecycleError, match="activation transaction"):
        module.SystemBackend().activation_transaction()


def test_evidence_read_rejects_a_file_changed_during_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reading a replacement record must fail instead of mixing metadata and bytes."""
    module = _module()
    path = tmp_path / "evidence"
    path.write_bytes(b"evidence\n")
    backend = module.SystemBackend()
    original_lstat = os.lstat
    original_fstat = os.fstat
    calls = 0

    def changed_lstat(candidate: Path) -> os.stat_result:
        nonlocal calls
        details = original_lstat(candidate)
        if candidate == path:
            calls += 1
            rooted = _root_metadata(details)
            if calls == 2:
                return os.stat_result(
                    (
                        rooted.st_mode,
                        rooted.st_ino + 1,
                        rooted.st_dev,
                        rooted.st_nlink,
                        0,
                        rooted.st_gid,
                        rooted.st_size,
                        rooted.st_atime,
                        rooted.st_mtime,
                        rooted.st_ctime,
                    )
                )
            return rooted
        return details

    monkeypatch.setattr(module, "secure_ancestors", _allow_ancestors)
    monkeypatch.setattr(os, "lstat", changed_lstat)

    def root_fstat(descriptor: int) -> os.stat_result:
        return _root_metadata(original_fstat(descriptor))

    monkeypatch.setattr(
        os, "fstat", root_fstat
    )

    with pytest.raises(module.LifecycleError, match="changed"):
        backend.read_evidence_record(path, require_private_parent=False)


@pytest.mark.parametrize(
    ("uid", "mode"),
    [
        (1000, 0o600),
        (0, 0o640),
    ],
)
def test_evidence_read_requires_a_root_owned_0600_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    uid: int,
    mode: int,
) -> None:
    """Accepting another owner or an extra reader would expose activation evidence."""
    module = _module()
    path = tmp_path / "evidence"
    path.write_bytes(b"evidence\n")
    original_lstat = os.lstat

    def unsafe_lstat(candidate: Path) -> os.stat_result:
        details = original_lstat(candidate)
        if candidate != path:
            return details
        rooted = _root_metadata(details)
        return os.stat_result(
            (
                (rooted.st_mode & ~0o777) | mode,
                rooted.st_ino,
                rooted.st_dev,
                rooted.st_nlink,
                uid,
                rooted.st_gid,
                rooted.st_size,
                rooted.st_atime,
                rooted.st_mtime,
                rooted.st_ctime,
            )
        )

    monkeypatch.setattr(module, "secure_ancestors", _allow_ancestors)
    monkeypatch.setattr(os, "lstat", unsafe_lstat)

    with pytest.raises(module.LifecycleError, match="unsafe"):
        module.SystemBackend().read_evidence_record(path, require_private_parent=False)


def test_evidence_read_uses_a_no_follow_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Removing O_NOFOLLOW would allow a late symlink swap of an evidence record."""
    module = _module()
    path = tmp_path / "evidence"
    path.write_bytes(b"evidence\n")
    original_lstat = os.lstat
    original_fstat = os.fstat
    original_open = os.open
    flags_seen: list[int] = []

    def root_lstat(candidate: Path) -> os.stat_result:
        details = original_lstat(candidate)
        return _root_metadata(details) if candidate == path else details

    def capture_open(candidate: Path, flags: int) -> int:
        flags_seen.append(flags)
        return original_open(candidate, flags)

    monkeypatch.setattr(module, "secure_ancestors", _allow_ancestors)
    monkeypatch.setattr(os, "lstat", root_lstat)

    def root_fstat(descriptor: int) -> os.stat_result:
        return _root_metadata(original_fstat(descriptor))

    monkeypatch.setattr(
        os, "fstat", root_fstat
    )
    monkeypatch.setattr(os, "open", capture_open)

    assert (
        module.SystemBackend().read_evidence_record(
            path, require_private_parent=False
        )
        == b"evidence\n"
    )
    assert flags_seen == [os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW]


def _root_metadata(details: os.stat_result) -> os.stat_result:
    return os.stat_result(
        (
            (details.st_mode & ~0o777) | 0o600,
            details.st_ino,
            details.st_dev,
            details.st_nlink,
            0,
            details.st_gid,
            details.st_size,
            details.st_atime,
            details.st_mtime,
            details.st_ctime,
        )
    )

"""Exercise evidence decoding and CLI refusal; never create a root job or authority."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import ModuleType
    from typing import TypeGuard

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "privilege/lab/upgrade-pair-blocker.py"
IDENTIFIER = bytes.fromhex("12" * 16)
BOOT = bytes.fromhex("34" * 16)
KEY = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + b"k" * 32


class Owner(Protocol):
    route: bytes
    scope: bytes
    scope_cgroup: int
    broker_key: bytes
    caller_uid: int
    original_uid: int
    original_pid: int
    original_start: int


class Child(Protocol):
    pid: int
    start: int
    namespace_device: int
    namespace_inode: int


class Outcome(Protocol):
    state: int
    code: int
    request_id: bytes
    owner: Owner
    child: Child | None


class InventoryValidator(Protocol):
    def approval_bundle(
        self, root: Path, expected: str, candidate: str
    ) -> dict[str, bytes]: ...
    def candidate_artifacts(self, root: Path, expected: str) -> dict[str, object]: ...
    def verify_current_inventory(
        self,
        contents: bytes,
        manifest: dict[str, object],
        destinations: Mapping[str, str],
    ) -> str: ...


class Catalogue(Protocol):
    RUNTIME_DESTINATIONS: Mapping[str, str]


class Blocker(Protocol):
    BlockerError: type[Exception]

    def classify_inventory(
        self,
        contents: bytes,
        manifest: dict[str, object],
        destinations: Mapping[str, str],
        fixture: InventoryValidator,
    ) -> dict[str, object]: ...
    def review_reuse(
        self, existing: bytes | None, reviewed: bytes, expected: str
    ) -> str: ...
    def verify_reused_profile(
        self,
        encoded: bytes,
        source: str,
        review: str,
        image: bytes,
        recovery: bytes,
        expected_recovery: bytes,
    ) -> dict[str, object]: ...

    def reap_hold_after_observation(
        self, child: subprocess.Popen[bytes], observation: Callable[[], None]
    ) -> None: ...

    def decode_outcome(
        self, contents: bytes, expected_id: bytes, boot: bytes
    ) -> Outcome: ...
    def config_record(self, contents: bytes, expected: str) -> dict[str, object]: ...


def _blocker(module: ModuleType) -> TypeGuard[Blocker]:
    return callable(getattr(module, "decode_outcome", None))


@pytest.fixture
def helper() -> Blocker:
    spec = importlib.util.spec_from_file_location("pair_blocker_test", HELPER)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert _blocker(module)
    return module


def _checksum(contents: bytes) -> bytes:
    value = 2166136261
    for byte in contents:
        value = ((value ^ byte) * 16777619) & 0xFFFFFFFF
    return struct.pack(">I", value)


def _record(
    state: int = 3, code: int = 0, *, key: bytes = KEY, trailer: bool = True
) -> bytes:
    # A bounded binary fixture for a read-only decoder. It is never submitted to
    # a guest, written as an outcome, or used as a native count/receipt/provider.
    header = (
        b"OAPR\x03"
        + bytes([state])
        + IDENTIFIER
        + struct.pack(">i", code)
        + BOOT
        + struct.pack(">QQQQ", 100, 200, 300, 400)
        + b"\x01"
    )
    owner = (
        b"r" * 16
        + b"s" * 16
        + struct.pack(">QI", 9876, len(key))
        + key
        + struct.pack(">IIiQ", 1000, 1000, 2345, 6789)
    )
    child = struct.pack(">iQQQ", 3456, 98765, 4, 123456) if trailer else b""
    contents = header + owner + child
    return contents + _checksum(contents)


def test_native_layout_and_fnv_are_decoded_without_claiming_authority(
    helper: Blocker,
) -> None:
    # Standard FNV-1a vector also catches accidentally using CRC32.
    assert _checksum(b"hello") == bytes.fromhex("4f9f2cab")
    result = helper.decode_outcome(_record(), IDENTIFIER, BOOT)
    assert result.state == 3
    assert result.code == 0
    assert result.request_id == IDENTIFIER
    assert result.owner.route == b"r" * 16
    assert result.owner.scope == b"s" * 16
    assert result.owner.scope_cgroup == 9876
    assert result.owner.broker_key == KEY
    assert result.owner.caller_uid == 1000
    assert result.owner.original_uid == 1000
    assert result.owner.original_pid == 2345
    assert result.owner.original_start == 6789
    child = result.child
    assert child is not None
    assert (child.pid, child.start, child.namespace_device, child.namespace_inode) == (
        3456,
        98765,
        4,
        123456,
    )


def test_terminal_has_same_owner_and_no_child(helper: Blocker) -> None:
    running = helper.decode_outcome(_record(), IDENTIFIER, BOOT)
    terminal = helper.decode_outcome(_record(4, 0, trailer=False), IDENTIFIER, BOOT)
    assert terminal.state == 4
    assert terminal.code == 0
    assert terminal.owner == running.owner
    assert terminal.child is None
    signaled = helper.decode_outcome(_record(5, 15, trailer=False), IDENTIFIER, BOOT)
    assert signaled.state == 5
    assert signaled.code == 15


@pytest.mark.parametrize(
    "mutation",
    [
        "version",
        "checksum",
        "crc",
        "id",
        "boot",
        "owner",
        "times",
        "key-length",
        "no-child",
        "terminal-child",
        "child-pid",
        "namespace",
        "extra",
        "too-big",
    ],
)
def test_malformed_or_unbound_evidence_refuses(helper: Blocker, mutation: str) -> None:
    value = bytearray(_record())
    expected_id, boot = IDENTIFIER, BOOT
    if mutation == "version":
        value[4] = 2
    elif mutation == "checksum":
        value[10] ^= 1
    elif mutation == "crc":
        value[-4:] = struct.pack(">I", zlib.crc32(value[:-4]))
    elif mutation == "id":
        expected_id = b"x" * 16
    elif mutation == "boot":
        boot = b"y" * 16
    elif mutation == "owner":
        value[74] = 0
    elif mutation == "times":
        value[50:58] = struct.pack(">Q", 99)
    elif mutation == "key-length":
        value[115:119] = struct.pack(">I", 4097)
    elif mutation == "no-child":
        value = bytearray(_record(trailer=False))
    elif mutation == "terminal-child":
        value = bytearray(_record(4))
    elif mutation == "child-pid":
        value[139 + len(KEY) : 143 + len(KEY)] = struct.pack(">i", -1)
    elif mutation == "namespace":
        value[-20:-12] = b"\0" * 8
    elif mutation == "extra":
        value[-4:-4] = b"extra"
    else:
        value = bytearray(b"x" * 8193)
    if mutation not in {"checksum", "crc"}:
        value[-4:] = _checksum(bytes(value[:-4]))
    with pytest.raises(helper.BlockerError):
        helper.decode_outcome(bytes(value), expected_id, boot)


def _config() -> dict[str, object]:
    return {
        "version": 1,
        "candidate_sha256": "a" * 64,
        "installer_sha256": "b" * 64,
        "bootstrap_sha256": "c" * 64,
        "approval_sha256": "d" * 64,
        "source_sha256": "e" * 64,
        "user_release": "fb2b2dd",
        "user_release_manifest_sha256": "0b56a4b9746d10b343442bd3b501517a025a0c2baaa779c5a3612ab93435d4c4",
        "target_generation": 2,
    }


def _canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def test_external_configuration_is_exact_pinned_and_has_no_test_roots(
    helper: Blocker,
) -> None:
    config = _config()
    encoded = _canonical(config)
    assert helper.config_record(encoded, hashlib.sha256(encoded).hexdigest()) == config
    with pytest.raises(helper.BlockerError, match="digest differs"):
        helper.config_record(encoded, "0" * 64)
    for key, value in [
        ("test_root", "/tmp/fake"),
        ("count", 1),
        ("signer", "fake"),
        ("target_generation", True),
        ("user_release", "fake123"),
        ("user_release_manifest_sha256", "f" * 64),
    ]:
        modified = _canonical({**config, key: value})
        with pytest.raises(helper.BlockerError):
            helper.config_record(modified, hashlib.sha256(modified).hexdigest())


@pytest.mark.parametrize("operation", ["prepare", "observe", "window"])
def test_production_cli_refuses_host_before_operations(operation: str) -> None:
    result = subprocess.run(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(HELPER),
            operation,
            "a" * 64,
            "b" * 64,
            "c" * 64,
        ),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=5,
        env={"PATH": "/usr/bin:/bin"},
    )
    assert result.returncode == 65
    assert b"pair blocker:" in result.stderr
    assert result.stdout == b""


def test_real_installer_exposes_required_plan_and_upgrade_grammar() -> None:
    installer = ROOT / "privilege/packaging/install-root.py"
    for operation, flags in [
        (
            "upgrade-plan",
            [
                "--policy-source-sha256",
                "--policy-review-sha256",
                "--policy-image-sha256",
                "--target-user-release",
                "--target-user-release-manifest-sha256",
                "--target-generation",
            ],
        ),
        ("upgrade", ["--plan-sha256", "--candidate-sha256", "--machine"]),
    ]:
        result = subprocess.run(
            ("/usr/bin/python3", "-B", "-I", str(installer), operation, "--help"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin"},
        )
        assert all(flag.encode() in result.stdout for flag in flags)


def test_decoder_never_opens_native_store_or_performs_maintenance(
    helper: Blocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail(
            "read-only byte decoding must not launch a subprocess or acquire a native store"
        )

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "open", forbidden)
    decoded = helper.decode_outcome(_record(), IDENTIFIER, BOOT)
    assert decoded.state == 3


def test_observation_failure_reaps_only_its_owned_hold_child(helper: Blocker) -> None:
    # Ordinary process lifecycle test only. Neither child is a native job or a
    # provider of counts/results, and no production guest guard is bypassed.
    with (
        subprocess.Popen(
            ("/usr/bin/python3", "-I", "-c", "import time; time.sleep(10)")
        ) as hold,
        subprocess.Popen(
            ("/usr/bin/python3", "-I", "-c", "import time; time.sleep(10)")
        ) as separate,
    ):

        def failure() -> None:
            assert hold.poll() is None
            raise ValueError("observation failed honestly")

        try:
            with pytest.raises(ValueError, match="honestly"):
                helper.reap_hold_after_observation(hold, failure)
            assert hold.poll() is not None
            assert separate.poll() is None
        finally:
            separate.terminate()
            separate.wait(timeout=5)


def test_successful_observation_waits_for_its_real_hold_child(helper: Blocker) -> None:
    with subprocess.Popen(
        ("/usr/bin/python3", "-I", "-c", "import time; time.sleep(0.1)")
    ) as hold:
        observed: list[bool] = []

        def observation() -> None:
            observed.append(hold.poll() is None)

        helper.reap_hold_after_observation(hold, observation)
        assert observed == [True]
        assert hold.returncode == 0


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _validator(module: ModuleType) -> TypeGuard[InventoryValidator]:
    return callable(getattr(module, "verify_current_inventory", None))


def _catalogue(module: ModuleType) -> TypeGuard[Catalogue]:
    return isinstance(getattr(module, "RUNTIME_DESTINATIONS", None), dict)


def _load_source(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def current_catalogue() -> tuple[
    bytes, dict[str, object], Mapping[str, str], InventoryValidator
]:
    matrix = (
        ROOT
        / ".privilege-build/root-upgrade-runtime-source-20261103-modern-retire-lock-controlled/matrix-inputs.json"
    )
    if not matrix.is_file():
        if os.environ.get("OMARCHY_PRIVILEGE_LAB") == "1":
            pytest.fail("mandatory actual current candidate catalogue absent")
        pytest.skip("optional private current candidate catalogue absent")
    values: object = json.loads(matrix.read_bytes())
    assert _object(values)
    candidate_path, candidate_pin = values["candidate"], values["candidate_sha256"]
    assert isinstance(candidate_path, str)
    assert isinstance(candidate_pin, str)
    validator = _load_source(
        ROOT / "privilege/lab/upgrade-fixture.py", "blocker_inventory_fixture"
    )
    assert _validator(validator)
    manifest = validator.candidate_artifacts(Path(candidate_path), candidate_pin)
    records = _load_source(
        ROOT / "privilege/packaging/upgrade_records.py", "blocker_inventory_catalogue"
    )
    assert _catalogue(records)
    artifacts = manifest["artifacts"]
    assert _object(artifacts)
    rows: list[str] = ["version=1"]
    for role, destination in sorted(records.RUNTIME_DESTINATIONS.items()):
        artifact = artifacts[role]
        assert _object(artifact)
        mode, sha = artifact["mode"], artifact["sha256"]
        assert type(mode) is int
        assert isinstance(sha, str)
        rows.append(f"artifact={role}|{destination}|present|0|0|{mode:04o}|{sha}")
    # Canonical catalogue-derived bytes exercise classification only. They are
    # never claimed as an actual host/guest capture or passed to native authority.
    return (
        ("\n".join(rows) + "\n").encode(),
        manifest,
        records.RUNTIME_DESTINATIONS,
        validator,
    )


def test_modern_classification_requires_all_exact_current_runtime_roles(
    helper: Blocker,
    current_catalogue: tuple[
        bytes, dict[str, object], Mapping[str, str], InventoryValidator
    ],
) -> None:
    contents, manifest, destinations, validator = current_catalogue
    result = helper.classify_inventory(contents, manifest, destinations, validator)
    assert result == {
        "kind": "exact-current-37-role-catalogue",
        "inventory_sha256": hashlib.sha256(contents).hexdigest(),
        "roles": 37,
        "compatibility_approval": "verified-unused-non-authorizing",
    }


@pytest.mark.parametrize(
    "mutation", ["role", "hash", "missing", "path", "owner", "mode"]
)
def test_modern_classification_refuses_wrong_role_hash_and_metadata(
    helper: Blocker,
    current_catalogue: tuple[
        bytes, dict[str, object], Mapping[str, str], InventoryValidator
    ],
    mutation: str,
) -> None:
    contents, manifest, destinations, validator = current_catalogue
    lines = contents.decode().splitlines()
    fields = lines[1].split("|")
    if mutation == "role":
        fields[0] = "artifact=wrong_role"
    elif mutation == "hash":
        fields[-1] = "0" * 64
    elif mutation == "missing":
        lines.pop()
    elif mutation == "path":
        fields[1] = "/usr/bin/wrong-runtime"
    elif mutation == "owner":
        fields[3] = "1000"
    else:
        fields[-2] = "0777"
    lines[1] = "|".join(fields)
    with pytest.raises(ValueError):
        helper.classify_inventory(
            ("\n".join(lines) + "\n").encode(), manifest, destinations, validator
        )


def test_review_reuse_requires_exact_fresh_review_bytes(helper: Blocker) -> None:
    reviewed = b"canonical fresh review bytes\n"
    pin = hashlib.sha256(reviewed).hexdigest()
    assert helper.review_reuse(None, reviewed, pin) == "new"
    assert helper.review_reuse(reviewed, reviewed, pin) == "reused-byte-identical"
    with pytest.raises(helper.BlockerError, match="byte-identical"):
        helper.review_reuse(b"changed existing review", reviewed, pin)
    with pytest.raises(helper.BlockerError, match="byte-identical"):
        helper.review_reuse(reviewed, reviewed, "0" * 64)


def test_existing_profile_reuse_checks_source_review_image_and_candidate_recovery(
    helper: Blocker,
) -> None:
    source, review = "a" * 64, "b" * 64
    image, recovery = b"unit image bytes only", b"exact candidate recovery bytes"
    manifest = {
        "state": "pending-activation",
        "source_tree_sha256": source,
        "review_sha256": review,
        "profile": {
            "source_tree_sha256": source,
            "profile": "inspected",
            "image_sha256": hashlib.sha256(image).hexdigest(),
        },
    }
    encoded = _canonical(manifest)
    assert (
        helper.verify_reused_profile(encoded, source, review, image, recovery, recovery)
        == manifest
    )
    for supplied_source, supplied_review, supplied_image, supplied_recovery in [
        ("c" * 64, review, image, recovery),
        (source, "c" * 64, image, recovery),
        (source, review, b"changed-image", recovery),
        (source, review, image, b"wrong-candidate-recovery"),
    ]:
        with pytest.raises(helper.BlockerError):
            helper.verify_reused_profile(
                encoded,
                supplied_source,
                supplied_review,
                supplied_image,
                recovery,
                supplied_recovery,
            )

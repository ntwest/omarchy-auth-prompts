"""Contracts for the opt-in Main target-role enrollment fixture."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import pytest

if TYPE_CHECKING:
    from types import ModuleType
    from typing import TypeGuard

    from _pytest.monkeypatch import MonkeyPatch


_REPO = Path(__file__).resolve().parents[1]
_FIXTURE = _REPO / "privilege/lab/install-activate-fixture.py"
_CANDIDATE_SHA256 = "a" * 64
_PROFILE_SOURCE_SHA256 = "b" * 64
_PROFILE_REVIEW_SHA256 = "c" * 64


@runtime_checkable
class _FixtureModule(Protocol):
    def materialize(
        self,
        *,
        candidate_sha256: str,
        profile_directory: Path,
        signable_owner_keys: bool = False,
        target_role_proof: bool = False,
    ) -> str: ...


class _TargetRoleFreezer(Protocol):
    def __call__(
        self,
        *,
        plan_directory: Path,
        plan_sha256: str,
        main_public: bytes,
        laptop_private: Path,
        laptop_public: bytes,
    ) -> None: ...


def _is_target_role_freezer(value: object) -> TypeGuard[_TargetRoleFreezer]:
    return callable(value)


def _target_role_freezer(module: object) -> _TargetRoleFreezer:
    value: object = object.__getattribute__(module, "_freeze_target_role_proof_assets")
    if not _is_target_role_freezer(value):
        raise AssertionError("target-role proof freezer is unavailable")
    return value


def _load_module(monkeypatch: MonkeyPatch) -> _FixtureModule:
    enrollment_spec = importlib.util.spec_from_file_location(
        "install_enroll_fixture", _REPO / "privilege/lab/install-enroll-fixture.py"
    )
    if enrollment_spec is None or enrollment_spec.loader is None:
        raise RuntimeError("cannot load enrollment fixture")
    enrollment_module = importlib.util.module_from_spec(enrollment_spec)
    monkeypatch.setitem(sys.modules, "install_enroll_fixture", enrollment_module)
    enrollment_spec.loader.exec_module(enrollment_module)

    activation_spec = importlib.util.spec_from_file_location(
        "target_role_fixture", _FIXTURE
    )
    if activation_spec is None or activation_spec.loader is None:
        raise RuntimeError("cannot load activation fixture")
    activation_module: ModuleType = importlib.util.module_from_spec(activation_spec)
    activation_spec.loader.exec_module(activation_module)
    if not isinstance(activation_module, _FixtureModule):
        raise RuntimeError(
            "activation fixture does not expose its target-role contract"
        )
    return activation_module


def _json_object(path: Path) -> dict[str, object]:
    value: object = json.loads(path.read_text(encoding="utf-8"))
    if not _is_object(value):
        raise AssertionError(f"{path} must contain a JSON object")
    return value


def _array(value: object, *, label: str) -> list[object]:
    if not _is_array(value):
        raise AssertionError(f"{label} must be an array")
    return value


def _object(value: object, *, label: str) -> dict[str, object]:
    if not _is_object(value):
        raise AssertionError(f"{label} must be an object")
    return value


def _is_array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _string(value: object, *, label: str) -> str:
    if not isinstance(value, str):
        raise AssertionError(f"{label} must be a string")
    return value


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _derived_public(path: Path) -> str:
    completed = subprocess.run(
        ("/usr/bin/ssh-keygen", "-y", "-f", str(path)),
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    assert completed.returncode == 0
    return completed.stdout.decode("ascii").strip()


def _prepare_materialize(
    module: _FixtureModule, monkeypatch: MonkeyPatch, tmp_path: Path
) -> Path:
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    (staging / ".nobackup").touch()

    def allow_test_guest() -> None:
        return None

    def profile_facts(_path: Path) -> tuple[bytes, str, str]:
        return bytes(range(64)), _PROFILE_SOURCE_SHA256, _PROFILE_REVIEW_SHA256

    monkeypatch.setattr(module, "_STAGING", staging)
    monkeypatch.setattr(module, "_require_lab_guest", allow_test_guest)
    monkeypatch.setattr(module, "_profile_facts", profile_facts)
    return staging


def _route(document: dict[str, object]) -> dict[str, object]:
    routes = _array(document.get("routes"), label="public enrollment routes")
    assert len(routes) == 1
    return _object(routes[0], label="public enrollment route")


def _machine_pin(document: dict[str, object], machine_id: str) -> str:
    machines = _array(document.get("machines"), label="public enrollment machines")
    for item in machines:
        machine = _object(item, label="public enrollment machine")
        if machine.get("id") == machine_id:
            return _string(
                machine.get("broker_public_key"), label=f"{machine_id} broker pin"
            )
    raise AssertionError(f"missing {machine_id} broker pin")


def test_target_role_proof_is_an_explicit_opt_in_that_requires_signable_keys_first(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """The proof mode must not create a fixture or a key without signable owner keys."""
    module = _load_module(monkeypatch)
    staging = _prepare_materialize(module, monkeypatch, tmp_path)
    before = tuple(staging.iterdir())
    key_paths: list[Path] = []

    def refuse_key(path: Path) -> bytes:
        key_paths.append(path)
        raise AssertionError("target-role precondition must run before key generation")

    monkeypatch.setattr(module, "_software_key", refuse_key)

    with pytest.raises(ValueError, match=r"signable.*owner.*keys"):
        module.materialize(
            candidate_sha256=_CANDIDATE_SHA256,
            profile_directory=tmp_path / "profile",
            target_role_proof=True,
        )

    assert key_paths == []
    assert tuple(staging.iterdir()) == before
    assert not (staging / "activation-fixture").exists()
    assert not (staging / "proof-assets").exists()


def test_default_materialization_keeps_the_legacy_laptop_route_and_plan_schema(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """The new proof mode must leave the existing default fixture byte schema unchanged."""
    module = _load_module(monkeypatch)
    staging = _prepare_materialize(module, monkeypatch, tmp_path)

    plan_sha256 = module.materialize(
        candidate_sha256=_CANDIDATE_SHA256, profile_directory=tmp_path / "profile"
    )

    plan_directory = staging / "enrollment/main" / plan_sha256
    plan = _json_object(plan_directory / "plan.json")
    assert set(plan) == {
        "version",
        "operation",
        "candidate_sha256",
        "profile_source_sha256",
        "profile_review_sha256",
        "public_enrollment_sha256",
        "administrator_enrollment_sha256",
        "root_policy_sha256",
        "seat_inbox_configuration_sha256",
        "bootstrap_private_key_sha256",
        "owner_handles",
    }
    assert plan["candidate_sha256"] == _CANDIDATE_SHA256
    assert plan["profile_source_sha256"] == _PROFILE_SOURCE_SHA256
    assert plan["profile_review_sha256"] == _PROFILE_REVIEW_SHA256

    public_enrollment = _json_object(plan_directory / "public-enrollment-v2.json")
    route = _route(public_enrollment)
    assert (
        route.get("requester"),
        route.get("target"),
        route.get("seat"),
    ) == ("laptop", "laptop", "main")
    assert (staging / "activation-fixture" / "laptop-broker").is_file()
    assert (staging / "bootstrap/main/broker_ed25519").is_file()
    assert not (staging / "proof-assets").exists()


def test_target_role_proof_materializes_a_separate_frozen_main_target_asset_bundle(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """A target-role run binds Main's route and the frozen Laptop seat key outside its plan."""
    module = _load_module(monkeypatch)
    staging = _prepare_materialize(module, monkeypatch, tmp_path)

    plan_sha256 = module.materialize(
        candidate_sha256=_CANDIDATE_SHA256,
        profile_directory=tmp_path / "profile",
        signable_owner_keys=True,
        target_role_proof=True,
    )

    plan_directory = staging / "enrollment/main" / plan_sha256
    plan = _json_object(plan_directory / "plan.json")
    assert set(plan) == {
        "version",
        "operation",
        "candidate_sha256",
        "profile_source_sha256",
        "profile_review_sha256",
        "public_enrollment_sha256",
        "administrator_enrollment_sha256",
        "root_policy_sha256",
        "seat_inbox_configuration_sha256",
        "bootstrap_private_key_sha256",
        "owner_handles",
    }
    public_path = plan_directory / "public-enrollment-v2.json"
    public_enrollment = _json_object(public_path)
    route = _route(public_enrollment)
    assert (
        route.get("requester"),
        route.get("target"),
        route.get("seat"),
    ) == ("main", "main", "laptop")

    manifests = list(staging.rglob("proof-assets.json"))
    assert len(manifests) == 1
    manifest_path = manifests[0]
    proof_root = manifest_path.parent
    assert not (staging / "activation-fixture" / "laptop-broker").exists()
    proof_root_details = proof_root.lstat()
    assert stat.S_ISDIR(proof_root_details.st_mode)
    assert stat.S_IMODE(proof_root_details.st_mode) == 0o700
    assert proof_root_details.st_uid == os.geteuid()
    assert proof_root_details.st_gid == os.getegid()
    manifest_bytes = manifest_path.read_bytes()
    manifest = _json_object(manifest_path)
    assert manifest_bytes == (
        json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("ascii")
        + b"\n"
    )

    owner_handles = _object(plan.get("owner_handles"), label="owner handles")
    root_policy = _json_object(plan_directory / "root-policy-v1.json")
    expected_manifest = {
        "version": 1,
        "enrollment_plan_sha256": plan_sha256,
        "public_enrollment_sha256": _sha256(public_path),
        "route_id": _string(route.get("route_id"), label="public route ID"),
        "target_broker_pin": _machine_pin(public_enrollment, "main"),
        "seat_broker_pin": _machine_pin(public_enrollment, "laptop"),
        "profile_source_sha256": _PROFILE_SOURCE_SHA256,
        "profile_review_sha256": _PROFILE_REVIEW_SHA256,
        "profile_boot_sha256": _string(
            root_policy.get("boot_identity"), label="profile boot SHA-256"
        ),
        "profile_generation": 1,
        "owner_handles_sha256": owner_handles,
    }
    for key, value in expected_manifest.items():
        assert manifest.get(key) == value
    seat_private_key_sha256 = _string(
        manifest.get("seat_private_key_sha256"), label="seat private-key SHA-256"
    )
    assert set(manifest) == {*expected_manifest, "seat_private_key_sha256"}
    manifest_hash = proof_root / "proof-assets.sha256"
    assert manifest_hash.read_bytes() == (
        _sha256(manifest_path) + "  proof-assets.json\n"
    ).encode("ascii")
    for artifact in (manifest_path, manifest_hash):
        details = artifact.lstat()
        assert stat.S_ISREG(details.st_mode)
        assert stat.S_IMODE(details.st_mode) == 0o600
        assert details.st_nlink == 1
        assert details.st_uid == os.geteuid()
        assert details.st_gid == os.getegid()

    matching_private_keys = [
        path
        for path in proof_root.iterdir()
        if stat.S_ISREG(path.lstat().st_mode)
        and _sha256(path) == seat_private_key_sha256
    ]
    assert len(matching_private_keys) == 1
    seat_private_key = matching_private_keys[0]
    details = seat_private_key.lstat()
    assert stat.S_ISREG(details.st_mode)
    assert stat.S_IMODE(details.st_mode) == 0o600
    assert details.st_nlink == 1
    assert details.st_uid == os.geteuid()
    assert details.st_gid == os.getegid()
    assert _derived_public(seat_private_key) == "ssh-ed25519 " + _machine_pin(
        public_enrollment, "laptop"
    )


@pytest.mark.parametrize(
    ("name", "contents", "message"),
    [
        pytest.param(
            "public-enrollment-v2.json",
            b"{}\n",
            "public enrollment differs after write",
            id="public-enrollment",
        ),
        pytest.param(
            "root-policy-v1.json",
            b"{}\n",
            "root policy differs after write",
            id="root-policy",
        ),
    ],
)
def test_target_role_proof_refuses_a_production_artifact_changed_before_freeze(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
    name: str,
    contents: bytes,
    message: str,
) -> None:
    """The proof manifest must bind the already-written production bytes, not replacements."""
    module = _load_module(monkeypatch)
    staging = _prepare_materialize(module, monkeypatch, tmp_path)
    original_freeze = _target_role_freezer(module)

    def tamper_then_freeze(
        *,
        plan_directory: Path,
        plan_sha256: str,
        main_public: bytes,
        laptop_private: Path,
        laptop_public: bytes,
    ) -> None:
        (plan_directory / name).write_bytes(contents)
        original_freeze(
            plan_directory=plan_directory,
            plan_sha256=plan_sha256,
            main_public=main_public,
            laptop_private=laptop_private,
            laptop_public=laptop_public,
        )

    monkeypatch.setattr(module, "_freeze_target_role_proof_assets", tamper_then_freeze)

    with pytest.raises(ValueError, match=message):
        module.materialize(
            candidate_sha256=_CANDIDATE_SHA256,
            profile_directory=tmp_path / "profile",
            signable_owner_keys=True,
            target_role_proof=True,
        )

    assert not (staging / "proof-assets").exists()

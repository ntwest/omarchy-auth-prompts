"""Initial root enrollment writes only verified, fixed destinations."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import stat
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from types import ModuleType


class _Module(Protocol):
    RootPreparationError: type[Exception]

    def runtime_roles(self) -> tuple[str, ...]: ...

    def enroll(
        self,
        candidate_sha256: str,
        plan_sha256: str,
        *,
        staging_root: Path,
        destination_root: Path,
        required_uid: int,
        effective_uid: int,
        ssh_public_key: object,
        machine: Literal["main", "laptop", "basement", "asus"] = "main",
        hostname: str | None = None,
    ) -> None: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return callable(getattr(value, "enroll", None)) and callable(
        getattr(value, "RootPreparationError", None)
    )


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/install-root.py"
    )
    loader = SourceFileLoader("privilege_initial_enrollment", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("initial enrollment module has an invalid interface")
    return module


def _sha(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _write(path: Path, contents: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(contents)
    path.chmod(mode)


def _broker_pin(seed: int) -> str:
    raw = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes((seed,)) * 32
    return base64.b64encode(raw).decode("ascii")


def _owner_key(label: str) -> tuple[str, str]:
    raw = b"owner-public-" + label.encode("ascii")
    return "SHA256:" + _sha(raw)[:43], "sk-ssh-ed25519@openssh.com " + base64.b64encode(
        raw
    ).decode("ascii")


type _EnrollmentMachine = Literal["main", "laptop", "basement", "asus"]


def _staging(
    tmp_path: Path,
    machine: _EnrollmentMachine = "main",
    *,
    public_version: object = 2,
    approval: object = None,
    public_generation: object = 1,
    policy_generation: int = 1,
    third_owner_key: bool = False,
) -> tuple[Path, str, str, dict[Path, str], Path]:
    root = tmp_path / "root-staging"
    root.mkdir(mode=0o700)
    source = "1" * 64
    review_bytes = b'{"review":"evidence"}\n'
    review = _sha(review_bytes)
    profile_id = "3" * 128
    pins = {
        "main": _broker_pin(1),
        "laptop": _broker_pin(2),
        "basement": _broker_pin(3),
        "asus": _broker_pin(4),
    }
    fingerprint_0406, public_0406 = _owner_key("0406")
    fingerprint_0407, public_0407 = _owner_key("0407")
    fingerprint_0408, public_0408 = _owner_key("0408")
    route_id = "4" * 32
    public_keys: list[dict[str, str]] = [
        {"label": "0406", "fingerprint": fingerprint_0406, "public_key": public_0406},
        {"label": "0407", "fingerprint": fingerprint_0407, "public_key": public_0407},
    ]
    selected_keys = [fingerprint_0406, fingerprint_0407]
    if third_owner_key:
        public_keys.append(
            {"label": "0408", "fingerprint": fingerprint_0408, "public_key": public_0408}
        )
        selected_keys.append(fingerprint_0408)
    public: dict[str, object] = {
        "version": public_version,
        "local_machine": machine,
        "machines": [
            {"id": identifier, "label": identifier, "broker_public_key": pin}
            for identifier, pin in pins.items()
        ],
        "keys": public_keys,
        "routes": [
            {
                "route_id": route_id,
                "requester": machine,
                "target": machine,
                "seat": "main",
                "selected_keys": selected_keys,
                "host": {"ignored": "by cross-document binding"},
            }
        ],
    }
    if public_version == 3:
        public["policy_generation"] = public_generation
    boot = _sha(Path("/proc/sys/kernel/random/boot_id").read_bytes())
    displayed_keys: list[dict[str, object]] = [dict(key) for key in public_keys]
    if approval is not None:
        displayed_keys[1]["approval"] = approval
    allowed_keys = list(selected_keys)
    policy = {
        "version": 1,
        "boot_identity": boot,
        "profile": profile_id,
        "policy_generation": policy_generation,
        "limits": {
            "maximum_route_seconds": 600,
            "maximum_approval_seconds": 120,
            "maximum_pending_jobs_per_uid": 16,
            "maximum_active_routes_per_uid": 8,
        },
        "routes": [
            {
                "id": route_id,
                "requester": machine,
                "target": machine,
                "seat": "main",
                "requester_broker": "ssh-ed25519 " + pins[machine],
                "target_broker": "ssh-ed25519 " + pins[machine],
                "seat_broker": "ssh-ed25519 " + pins["main"],
                "selected_key": fingerprint_0407,
                "allowed_keys": allowed_keys,
                "caller_uids": [1000],
                "administrator_uids": [1000],
                "route_seconds": 600,
            }
        ],
        "displayed_keys": displayed_keys,
    }
    public_bytes = (
        json.dumps(public, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    policy_bytes = (
        json.dumps(policy, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    admin_bytes = b"version=1\nuid=1000\n"
    inbox_configuration_bytes = b'{"version":1,"runtime_base":"/run/user/1000/omarchy-auth-prompts/privilege-connection","routes":[]}'
    image_bytes = b"immutable-policy-image"
    profile = {
        "state": "pending-activation",
        "inventory_sha256": "5" * 64,
        "source_tree_sha256": source,
        "review_sha256": review,
        "profile": {
            "profile": "verified",
            "profile_id": profile_id,
            "source_tree_sha256": source,
            "image_sha256": _sha(image_bytes),
            "verity_sha256": "7" * 64,
        },
    }
    profile_bytes = (
        json.dumps(profile, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    profile_directory = root / "profiles" / machine / f"{source}-{review}"
    _write(profile_directory / "manifest.json", profile_bytes)
    image = profile_directory / "policy.squashfs"
    _write(image, image_bytes)
    _write(
        profile_directory / "policy.enrollment",
        (
            "version=1\n"
            + "source_tree_sha256="
            + source
            + "\nreview_evidence_sha256="
            + review
            + "\nmapping=/usr/bin/true|org.freedesktop.policykit.exec|/usr/bin/true\n"
        ).encode(),
    )
    _write(profile_directory / "policy.review", review_bytes)
    bootstrap = root / "bootstrap" / machine / "broker_ed25519"
    _write(bootstrap, b"software-key")
    plan_inputs = {
        "public-enrollment-v2.json": public_bytes,
        "administrator-enrollment-v1": admin_bytes,
        "root-policy-v1.json": policy_bytes,
        "seat-inbox-v1.json": inbox_configuration_bytes,
        "owner-0406": b"owner-handle-0406",
        "owner-0407": b"owner-handle-0407",
    }
    if third_owner_key:
        plan_inputs["owner-0408"] = b"owner-handle-0408"
    plan = {
        "version": 1,
        "operation": "initial-enrollment",
        "candidate_sha256": "",
        "profile_source_sha256": source,
        "profile_review_sha256": review,
        "public_enrollment_sha256": _sha(public_bytes),
        "administrator_enrollment_sha256": _sha(admin_bytes),
        "root_policy_sha256": _sha(policy_bytes),
        "seat_inbox_configuration_sha256": _sha(inbox_configuration_bytes),
        "bootstrap_private_key_sha256": _sha(b"software-key"),
        "owner_handles": {
            "0406": _sha(plan_inputs["owner-0406"]),
            "0407": _sha(plan_inputs["owner-0407"]),
            **(
                {"0408": _sha(plan_inputs["owner-0408"])}
                if third_owner_key
                else {}
            ),
        },
    }
    candidate = root / "candidate-source"
    candidate.mkdir(mode=0o700)
    module = _module()
    artifacts: dict[str, dict[str, object]] = {}
    for role in module.runtime_roles():
        executable = role in {"native_policy_checker", "root_broker_relay"}
        path = f"native/{role}"
        contents = (
            b"#!/bin/sh\nprintf 'policy=verified\\n'\n"
            if role == "native_policy_checker"
            else role.encode()
        )
        _write(
            candidate / path,
            contents,
            0o755 if executable else 0o600,
        )
        artifacts[role] = {
            "path": path,
            "sha256": _sha(contents),
            "payload": "/fixed",
            "owner": "root",
            "mode": 0o755 if executable else 0o644,
        }
    manifest = {
        "version": 1,
        "state": "inactive-unavailable",
        "proof_provider": False,
        "artifacts": artifacts,
        "unavailable_roles": [
            "policy_image_manifest",
            "policy_image_snapshot",
            "root_policy",
            "root_seat_inbox_configuration",
        ],
        "required_local_inputs": ["input"],
    }
    manifest_bytes = (
        json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    candidate_sha = _sha(manifest_bytes)
    plan["candidate_sha256"] = candidate_sha
    plan_bytes = (
        json.dumps(plan, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    )
    plan_sha = _sha(plan_bytes)
    candidate.rename(root / candidate_sha)
    _write(root / candidate_sha / "manifest.json", manifest_bytes)
    plan_directory = root / "enrollment" / machine / plan_sha
    for name, contents in plan_inputs.items():
        _write(plan_directory / name, contents)
    _write(plan_directory / "plan.json", plan_bytes)
    return (
        root,
        candidate_sha,
        plan_sha,
        {
            bootstrap: "ssh-ed25519 " + pins[machine],
            plan_directory / "owner-0406": public_0406,
            plan_directory / "owner-0407": public_0407,
            **(
                {plan_directory / "owner-0408": public_0408}
                if third_owner_key
                else {}
            ),
        },
        profile_directory,
    )


def test_initial_enrollment_publishes_only_bound_fixed_artifacts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, profile_directory = _staging(tmp_path)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    def unexpected_recovery_socket_wiring() -> None:
        raise AssertionError("temporary enrollment must not start the recovery socket")

    monkeypatch.setattr(
        module,
        "_enable_recovery_socket",
        unexpected_recovery_socket_wiring,
        raising=False,
    )

    module.enroll(
        candidate_sha,
        plan_sha,
        staging_root=root,
        destination_root=destination,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
        ssh_public_key=keys.__getitem__,
    )

    state = destination / "var/lib/omarchy-privilege"
    assert (
        destination / "etc/omarchy-privilege/installed"
    ).read_bytes() == b"installed\n"
    assert (state / "mode").read_bytes() == b"maintenance\n"
    assert stat.S_IMODE((state / "mode").stat().st_mode) == 0o644
    assert (state / "profile-epoch").read_bytes() == b"1\n"
    authentication_lock = destination / "run/omarchy-privilege/authentication.lock"
    assert authentication_lock.read_bytes() == b""
    assert stat.S_IMODE(authentication_lock.stat().st_mode) == 0o600
    assert stat.S_IMODE((state / "identity").stat().st_mode) == 0o700
    for name in ("outcomes", "requester-submissions", "scopes"):
        assert stat.S_IMODE((state / name).stat().st_mode) == 0o700
    assert (
        stat.S_IMODE((destination / "etc/omarchy-privilege/handles").stat().st_mode)
        == 0o700
    )
    assert (destination / "etc/omarchy-privilege/handles/0406").is_file()
    assert (destination / "etc/omarchy-privilege/handles/0407").is_file()
    inbox_configuration = destination / "etc/omarchy-privilege/seat-inbox-v1.json"
    assert inbox_configuration.read_bytes() == (
        b'{"version":1,"runtime_base":"/run/user/1000/omarchy-auth-prompts/privilege-connection","routes":[]}'
    )
    assert stat.S_IMODE(inbox_configuration.stat().st_mode) == 0o600
    staged = profile_directory / "policy.squashfs"
    installed = state / "policy/profile.squashfs"
    assert installed.stat().st_ino == staged.stat().st_ino
    broker_relay = destination / "usr/libexec/omarchy-privilege/privilege-broker-relay"
    assert stat.S_IMODE(broker_relay.stat().st_mode) == 0o755


def test_initial_enrollment_publishes_the_optional_third_owner_handle(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path, public_version=3, third_owner_key=True
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    module.enroll(
        candidate_sha,
        plan_sha,
        staging_root=root,
        destination_root=destination,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
        ssh_public_key=keys.__getitem__,
    )

    assert (destination / "etc/omarchy-privilege/handles/0408").is_file()
    public = json.loads(
        (destination / "etc/omarchy-privilege/public-enrollment-v2.json").read_bytes()
    )
    assert public["keys"][-1]["label"] == "0408"


@pytest.mark.parametrize("approval", [None, "pin", "touch"])
def test_initial_enrollment_accepts_v3_public_enrollment_bound_to_root_policy(
    tmp_path: Path,
    approval: object,
) -> None:
    """Removing v3 support must prevent installation of renderer output."""
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path, public_version=3, approval=approval
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    module.enroll(
        candidate_sha,
        plan_sha,
        staging_root=root,
        destination_root=destination,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
        ssh_public_key=keys.__getitem__,
    )

    assert (destination / "etc/omarchy-privilege/installed").exists()


@pytest.mark.parametrize("approval", ["other", True, []])
def test_initial_enrollment_refuses_unknown_approval(
    tmp_path: Path, approval: object
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path, public_version=3, approval=approval
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError, match="key approval is invalid"):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert not tuple(destination.iterdir())


def test_initial_enrollment_accepts_a_fresh_matching_generation_two_policy(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path,
        public_version=3,
        public_generation=2,
        policy_generation=2,
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    module.enroll(
        candidate_sha,
        plan_sha,
        staging_root=root,
        destination_root=destination,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
        ssh_public_key=keys.__getitem__,
    )

    assert (
        destination / "var/lib/omarchy-privilege/profile-epoch"
    ).read_bytes() == b"2\n"


def test_initial_enrollment_refuses_generation_two_without_v3_public_binding(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path, policy_generation=2
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError, match="initial generation"):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert not tuple(destination.iterdir())


@pytest.mark.parametrize("generation", [True, 0, 1 << 64, 2])
def test_initial_enrollment_refuses_unbound_v3_public_enrollment_generation(
    tmp_path: Path, generation: object
) -> None:
    """Omitting v3 generation validation would install a detached public policy."""
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path, public_version=3, public_generation=generation
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert not (destination / "etc/omarchy-privilege/installed").exists()


@pytest.mark.parametrize("version", [2.0, 3.0, True])
def test_initial_enrollment_refuses_noninteger_public_enrollment_versions(
    tmp_path: Path, version: object
) -> None:
    """Numeric equality must not turn float versions into accepted wire formats."""
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(
        tmp_path, public_version=version
    )
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError, match="public enrollment"):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert not (destination / "etc/omarchy-privilege/installed").exists()


def test_initial_enrollment_failure_leaves_only_maintenance_state(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(tmp_path)
    plan_path = root / "enrollment/main" / plan_sha / "root-policy-v1.json"
    plan_path.write_bytes(b"{}\n")
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert not (destination / "etc/omarchy-privilege/installed").exists()
    assert not (destination / "var/lib/omarchy-privilege/mode").exists()


def test_initial_enrollment_refuses_a_changed_pinned_seat_inbox_configuration(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile_directory = _staging(tmp_path)
    configuration = root / "enrollment/main" / plan_sha / "seat-inbox-v1.json"
    configuration.write_bytes(b'{"version":1,"runtime_base":"changed","routes":[]}')
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert not (destination / "etc/omarchy-privilege/installed").exists()


def test_initial_enrollment_refuses_a_profile_image_that_differs_from_manifest(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, profile_directory = _staging(tmp_path)
    image = profile_directory / "policy.squashfs"
    image.write_bytes(b"changed-policy-image")
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(module.RootPreparationError, match="policy image differs"):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )

    assert (
        destination / "var/lib/omarchy-privilege/mode"
    ).read_bytes() == b"maintenance\n"


def test_enrollment_refuses_symlink_ancestors_without_changing_them(
    tmp_path: Path,
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (destination / "var").symlink_to(outside, target_is_directory=True)
    with pytest.raises(module.RootPreparationError):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )
    assert stat.S_IMODE(outside.stat().st_mode) == 0o700
    assert not tuple(outside.iterdir())


def test_private_files_are_private_before_their_first_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)
    expected = {"target-broker-ed25519", "seat-broker-ed25519", "0406", "0407"}
    observed: set[str] = set()
    original_fsync = os.fsync

    def check_fsync(descriptor: int) -> None:
        details = os.fstat(descriptor)
        if stat.S_ISREG(details.st_mode):
            name = Path(f"/proc/self/fd/{descriptor}").readlink().name
            if name in expected:
                assert stat.S_IMODE(details.st_mode) == 0o600
                observed.add(name)
        original_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", check_fsync)
    previous_umask = os.umask(0)
    try:
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )
    finally:
        os.umask(previous_umask)
    assert observed == expected


def test_enrollment_rejects_a_pinned_different_administrator(tmp_path: Path) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path)
    directory = root / "enrollment/main" / plan_sha
    wrong = b"version=1\nuid=1001\n"
    (directory / "administrator-enrollment-v1").write_bytes(wrong)
    plan = json.loads((directory / "plan.json").read_text())
    plan["administrator_enrollment_sha256"] = _sha(wrong)
    contents = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    (directory / "plan.json").write_bytes(contents)
    new_sha = _sha(contents)
    directory.rename(directory.parent / new_sha)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)
    with pytest.raises(
        module.RootPreparationError, match="administrator enrollment differs"
    ):
        module.enroll(
            candidate_sha,
            new_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
        )
    assert not (destination / "var/lib/omarchy-privilege/mode").exists()


def test_laptop_enrollment_uses_only_laptop_preparation(tmp_path: Path) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path, "laptop")
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)
    module.enroll(
        candidate_sha,
        plan_sha,
        staging_root=root,
        destination_root=destination,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
        ssh_public_key=keys.__getitem__,
        machine="laptop",
        hostname="omarchy-legion-laptop",
    )
    document: object = json.loads(
        (destination / "etc/omarchy-privilege/public-enrollment-v2.json").read_text()
    )
    assert isinstance(document, dict)
    assert document["local_machine"] == "laptop"
    assert (destination / "etc/omarchy-privilege/installed").exists()


@pytest.mark.parametrize(
    ("machine", "hostname"),
    [
        ("basement", "omarchy-basement"),
        ("asus", "omarchy-asus-l203m"),
    ],
)
def test_new_machine_enrollment_uses_its_own_bound_identity(
    tmp_path: Path, machine: _EnrollmentMachine, hostname: str
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path, machine)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    module.enroll(
        candidate_sha,
        plan_sha,
        staging_root=root,
        destination_root=destination,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
        ssh_public_key=keys.__getitem__,
        machine=machine,
        hostname=hostname,
    )

    document: object = json.loads(
        (destination / "etc/omarchy-privilege/public-enrollment-v2.json").read_text()
    )
    assert isinstance(document, dict)
    assert document["local_machine"] == machine
    assert (destination / "etc/omarchy-privilege/installed").exists()


@pytest.mark.parametrize(
    ("machine", "hostname"),
    [
        ("basement", "omarchy-asus-l203m"),
        ("asus", "omarchy-basement"),
    ],
)
def test_new_machine_enrollment_refuses_a_mismatched_hostname(
    tmp_path: Path, machine: _EnrollmentMachine, hostname: str
) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path, machine)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)

    with pytest.raises(
        module.RootPreparationError, match="machine does not match hostname"
    ):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
            machine=machine,
            hostname=hostname,
        )

    assert not tuple(destination.iterdir())


def test_enrollment_refuses_the_other_machine_hostname(tmp_path: Path) -> None:
    module = _module()
    root, candidate_sha, plan_sha, keys, _profile = _staging(tmp_path)
    destination = tmp_path / "destination"
    destination.mkdir(mode=0o700)
    with pytest.raises(
        module.RootPreparationError, match="machine does not match hostname"
    ):
        module.enroll(
            candidate_sha,
            plan_sha,
            staging_root=root,
            destination_root=destination,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
            ssh_public_key=keys.__getitem__,
            machine="main",
            hostname="omarchy-legion-laptop",
        )
    assert not tuple(destination.iterdir())

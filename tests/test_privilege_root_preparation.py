"""Inactive root candidate validation and isolated staging contracts."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest
from privilege_candidate_builder import UNAVAILABLE_ROLES
from privilege_install import (
    PRODUCTION_ARTIFACT_MODES,
    PRODUCTION_ARTIFACT_OWNERS,
    PRODUCTION_ARTIFACT_PATHS,
    PRODUCTION_ARTIFACT_PAYLOADS,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from types import ModuleType


class _RootPreparationModule(Protocol):
    RootPreparationError: type[Exception]

    def execute_upgrade(
        self,
        operation: str,
        candidate_sha256: str,
        plan_sha256: str | None,
        machine: str,
        *,
        staging_root: Path,
        required_uid: int,
        preparation: tuple[str, str, str, str, str, str] | None = None,
    ) -> None: ...

    def require_upgrade_authorization(
        self,
        candidate_sha256: str,
        *,
        staging_root: Path,
        required_uid: int,
        installer_path: Path,
    ) -> None: ...

    def check(self, candidate: Path, manifest_sha256: str) -> None: ...

    def stage(
        self,
        candidate: Path,
        manifest_sha256: str,
        *,
        destination_root: Path,
        required_uid: int,
        effective_uid: int,
    ) -> Path: ...

    def enroll(
        self,
        candidate_sha256: str,
        plan_sha256: str,
        *,
        staging_root: Path,
        destination_root: Path,
        required_uid: int,
        effective_uid: int,
    ) -> None: ...


def _is_root_preparation_module(
    module: ModuleType,
) -> TypeGuard[_RootPreparationModule]:
    return all(
        callable(getattr(module, name, None))
        for name in ("check", "stage", "RootPreparationError")
    )


def _root_preparation() -> _RootPreparationModule:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/install-root.py"
    )
    loader = SourceFileLoader("privilege_root_preparation", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_root_preparation_module(module):
        raise RuntimeError("root preparation helper has an invalid test interface")
    return module


def _root_preparation_path() -> Path:
    return (
        Path(__file__).resolve().parent.parent / "privilege/packaging/install-root.py"
    )


def _manifest(artifacts: Mapping[str, Mapping[str, object]]) -> bytes:
    return (
        json.dumps(
            {
                "version": 1,
                "state": "inactive-unavailable",
                "proof_provider": False,
                "artifacts": artifacts,
                "unavailable_roles": sorted(UNAVAILABLE_ROLES),
                "required_local_inputs": [
                    "root-owned policy/profile snapshot and manifest",
                    "root-owned route enrollment and selected-key review evidence",
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode()


def _candidate(tmp_path: Path) -> tuple[Path, str, dict[str, dict[str, object]]]:
    candidate = (tmp_path / "candidate").resolve()
    candidate.mkdir(mode=0o700)
    artifacts: dict[str, dict[str, object]] = {}
    for role, relative in PRODUCTION_ARTIFACT_PATHS.items():
        if role in UNAVAILABLE_ROLES:
            continue
        contents = f"artifact:{role}\n".encode()
        artifact = candidate / relative
        artifact.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        artifact.write_bytes(contents)
        artifact.chmod(0o600)
        artifacts[role] = {
            "path": relative,
            "sha256": hashlib.sha256(contents).hexdigest(),
            "payload": PRODUCTION_ARTIFACT_PAYLOADS[role],
            "owner": PRODUCTION_ARTIFACT_OWNERS[role],
            "mode": PRODUCTION_ARTIFACT_MODES[role],
        }
    manifest = _manifest(artifacts)
    (candidate / "manifest.json").write_bytes(manifest)
    (candidate / "manifest.json").chmod(0o600)
    return candidate, hashlib.sha256(manifest).hexdigest(), artifacts


def _staging_root(tmp_path: Path) -> Path:
    parent = tmp_path / "staging-parent"
    parent.mkdir(mode=0o700)
    root = parent / "staging"
    root.mkdir(mode=0o700)
    return root


def _derived_ssh_public(module: _RootPreparationModule, path: Path) -> str:
    derive: object = module.__getattribute__("_ssh_public_key")
    if not callable(derive):
        raise RuntimeError("root preparation helper has no SSH public-key derivation")
    public_key = derive(path)
    if not isinstance(public_key, str):
        raise RuntimeError("root preparation helper returned an invalid SSH public key")
    return public_key


def test_ssh_public_key_canonicalizes_ordinary_ssh_keygen_comment(
    tmp_path: Path,
) -> None:
    module = _root_preparation()
    key = tmp_path / "broker"
    generated = subprocess.run(
        (
            "/usr/bin/ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "root@omarchy-legion-laptop",
            "-f",
            str(key),
        ),
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )

    assert generated.returncode == 0, generated.stderr.decode("ascii")
    public_line = key.with_suffix(".pub").read_text(encoding="ascii").strip()
    expected_type, expected_blob, _ = public_line.split(" ", maxsplit=2)
    assert _derived_ssh_public(module, key) == f"{expected_type} {expected_blob}"


def test_ssh_public_key_canonicalizes_sk_fixture_comment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _root_preparation()
    key_type = "sk-ssh-ed25519@openssh.com"
    blob = (
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFeaWb7JplXw887WzS6P6buV"
        "RlvnqoYjpmlWe+eb5yLXAAAAB3NzaDpudHc="
    )

    def _keygen(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        del args, kwargs
        return subprocess.CompletedProcess(
            args=("/usr/bin/ssh-keygen",),
            returncode=0,
            stdout=f"{key_type} {blob} owner-key-0406\n".encode("ascii"),
        )

    monkeypatch.setattr(subprocess, "run", _keygen)

    assert _derived_ssh_public(module, tmp_path / "owner") == f"{key_type} {blob}"


@pytest.mark.parametrize(
    "output",
    [
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLX\n\n",
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLX\n"
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLX\n",
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLX comment\r\n",
    ],
)
def test_ssh_public_key_rejects_noncanonical_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: bytes
) -> None:
    module = _root_preparation()

    def _keygen(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        del args, kwargs
        return subprocess.CompletedProcess(
            args=("/usr/bin/ssh-keygen",), returncode=0, stdout=output
        )

    monkeypatch.setattr(subprocess, "run", _keygen)

    with pytest.raises(module.RootPreparationError, match="root key binding"):
        _derived_ssh_public(module, tmp_path / "bootstrap")


def test_check_is_read_only_and_stage_copies_the_exact_candidate(
    tmp_path: Path,
) -> None:
    module = _root_preparation()
    candidate, manifest_sha256, artifacts = _candidate(tmp_path)
    before = {
        path.relative_to(candidate): path.read_bytes()
        for path in candidate.rglob("*")
        if path.is_file()
    }

    checked = subprocess.run(
        [
            sys.executable,
            "-I",
            str(_root_preparation_path()),
            "check",
            "--candidate",
            str(candidate),
            "--manifest-sha256",
            manifest_sha256,
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    staged = module.stage(
        candidate,
        manifest_sha256,
        destination_root=_staging_root(tmp_path),
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
    )

    after = {
        path.relative_to(candidate): path.read_bytes()
        for path in candidate.rglob("*")
        if path.is_file()
    }
    assert checked.returncode == 0, checked.stderr
    assert after == before
    assert (staged / "manifest.json").read_bytes() == before[Path("manifest.json")]
    for artifact in artifacts.values():
        path = artifact["path"]
        mode = artifact["mode"]
        assert isinstance(path, str)
        assert isinstance(mode, int)
        assert (staged / path).read_bytes() == before[Path(path)]
        assert stat.S_IMODE((staged / path).stat().st_mode) == (
            0o700 if mode == 0o755 else 0o600
        )
    assert (staged / ".nobackup").is_file()
    module.check(staged, manifest_sha256)
    (staged / ".nobackup").write_bytes(b"not a backup marker")
    with pytest.raises(
        module.RootPreparationError, match="backup marker must be empty"
    ):
        module.check(staged, manifest_sha256)


def test_stage_tampered_input_never_publishes_a_partial_directory(
    tmp_path: Path,
) -> None:
    module = _root_preparation()
    candidate, manifest_sha256, artifacts = _candidate(tmp_path)
    first = next(iter(artifacts.values()))
    path = first["path"]
    assert isinstance(path, str)
    (candidate / path).write_bytes(b"tampered\n")
    staging_root = _staging_root(tmp_path)

    with pytest.raises(module.RootPreparationError, match="SHA-256 differs"):
        module.stage(
            candidate,
            manifest_sha256,
            destination_root=staging_root,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
        )

    assert not (staging_root / manifest_sha256).exists()
    assert not list(staging_root.glob(f".{manifest_sha256}.*"))


def test_stage_rejects_a_symlinked_source_artifact(tmp_path: Path) -> None:
    module = _root_preparation()
    candidate, manifest_sha256, artifacts = _candidate(tmp_path)
    first = next(iter(artifacts.values()))
    path = first["path"]
    assert isinstance(path, str)
    source = candidate / path
    outside = tmp_path / "outside"
    outside.write_bytes(source.read_bytes())
    source.unlink()
    source.symlink_to(outside)
    staging_root = _staging_root(tmp_path)

    with pytest.raises(module.RootPreparationError, match="symbolic link"):
        module.stage(
            candidate,
            manifest_sha256,
            destination_root=staging_root,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
        )

    assert not (staging_root / manifest_sha256).exists()


def test_stage_refuses_an_existing_tampered_digest_directory(tmp_path: Path) -> None:
    module = _root_preparation()
    candidate, manifest_sha256, _ = _candidate(tmp_path)
    staging_root = _staging_root(tmp_path)
    staged = module.stage(
        candidate,
        manifest_sha256,
        destination_root=staging_root,
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
    )
    (staged / "manifest.json").write_bytes(b"tampered\n")

    with pytest.raises(module.RootPreparationError, match="already exists"):
        module.stage(
            candidate,
            manifest_sha256,
            destination_root=staging_root,
            required_uid=os.getuid(),
            effective_uid=os.getuid(),
        )


def test_stage_ignores_allowed_payload_metadata_and_restricts_file_modes(
    tmp_path: Path,
) -> None:
    module = _root_preparation()
    candidate, _, artifacts = _candidate(tmp_path)
    escaped = tmp_path / "must-not-be-written"
    record = artifacts["root_lifecycle_executor"]
    record["payload"] = str(escaped)
    source = candidate / "root/install-root.py"
    source.chmod(0o7777)
    manifest = _manifest(artifacts)
    (candidate / "manifest.json").write_bytes(manifest)

    staged = module.stage(
        candidate,
        hashlib.sha256(manifest).hexdigest(),
        destination_root=_staging_root(tmp_path),
        required_uid=os.getuid(),
        effective_uid=os.getuid(),
    )

    assert not escaped.exists()
    assert stat.S_IMODE((staged / "root/install-root.py").stat().st_mode) == 0o700


def test_check_identifies_the_artifact_with_a_mismatched_digest(tmp_path: Path) -> None:
    module = _root_preparation()
    candidate, digest, _ = _candidate(tmp_path)
    manifest = candidate / "manifest.json"
    pinned_manifest = manifest.read_bytes()
    artifact = candidate / "root/install-root.py"
    artifact.write_bytes(b"changed\n")

    with pytest.raises(
        module.RootPreparationError,
        match="candidate artifact SHA-256 differs: root_lifecycle_executor",
    ):
        module.check(candidate, digest)

    assert manifest.read_bytes() == pinned_manifest
    assert artifact.read_bytes() == b"changed\n"


def test_check_refuses_a_noncanonical_artifact_path(tmp_path: Path) -> None:
    module = _root_preparation()
    candidate, _, artifacts = _candidate(tmp_path)
    record = artifacts["root_lifecycle_executor"]
    record["path"] = "root//install-root.py"
    manifest = _manifest(artifacts)
    (candidate / "manifest.json").write_bytes(manifest)

    with pytest.raises(module.RootPreparationError, match="not canonical"):
        module.check(candidate, hashlib.sha256(manifest).hexdigest())


def test_check_refuses_duplicate_json_keys_even_when_the_last_value_is_valid(
    tmp_path: Path,
) -> None:
    module = _root_preparation()
    candidate, _, artifacts = _candidate(tmp_path)
    valid = _manifest(artifacts).decode().removesuffix("\n")
    duplicate = valid.replace(
        '"state":"inactive-unavailable"',
        '"state":"inactive-unavailable","state":"inactive-unavailable"',
    )
    contents = (duplicate + "\n").encode()
    (candidate / "manifest.json").write_bytes(contents)

    with pytest.raises(module.RootPreparationError, match="duplicate keys"):
        module.check(candidate, hashlib.sha256(contents).hexdigest())


def test_check_refuses_a_relative_payload_path(tmp_path: Path) -> None:
    module = _root_preparation()
    candidate, _, artifacts = _candidate(tmp_path)
    artifacts["root_lifecycle_executor"]["payload"] = "relative/unsafe"
    manifest = _manifest(artifacts)
    (candidate / "manifest.json").write_bytes(manifest)

    with pytest.raises(module.RootPreparationError, match="payload"):
        module.check(candidate, hashlib.sha256(manifest).hexdigest())


def test_upgrade_authorization_binds_candidate_and_executing_installer(
    tmp_path: Path,
) -> None:
    module = _root_preparation()
    candidate = "a" * 64
    installer = tmp_path / "installer.py"
    installer.write_bytes(b"reviewed installer bytes")
    authorization = tmp_path / "upgrade-bootstrap" / "authorizations"
    authorization.mkdir(parents=True)
    pins = authorization / (candidate + ".pins")
    pins.write_text(
        "candidate_sha256="
        + candidate
        + "\ninstaller_sha256="
        + hashlib.sha256(installer.read_bytes()).hexdigest()
        + "\n"
    )
    pins.chmod(0o600)
    module.require_upgrade_authorization(
        candidate,
        staging_root=tmp_path,
        required_uid=os.getuid(),
        installer_path=installer,
    )
    installer.write_bytes(b"substituted installer bytes")
    with pytest.raises(module.RootPreparationError, match="authorization"):
        module.require_upgrade_authorization(
            candidate,
            staging_root=tmp_path,
            required_uid=os.getuid(),
            installer_path=installer,
        )


def test_upgrade_authorization_rejects_unsafe_pin_metadata(tmp_path: Path) -> None:
    module = _root_preparation()
    candidate = "a" * 64
    installer = tmp_path / "installer.py"
    installer.write_bytes(b"reviewed installer bytes")
    authorization = tmp_path / "upgrade-bootstrap" / "authorizations"
    authorization.mkdir(parents=True)
    pins = authorization / (candidate + ".pins")
    pins.write_text(
        "candidate_sha256="
        + candidate
        + "\ninstaller_sha256="
        + hashlib.sha256(installer.read_bytes()).hexdigest()
        + "\n"
    )
    pins.chmod(0o644)
    with pytest.raises(module.RootPreparationError, match="unsafe"):
        module.require_upgrade_authorization(
            candidate,
            staging_root=tmp_path,
            required_uid=os.getuid(),
            installer_path=installer,
        )


@pytest.mark.parametrize(
    ("operation", "preparation"),
    [
        ("upgrade-check", None),
        ("upgrade-plan", ("a" * 64, "b" * 64, "c" * 64, "1234567", "d" * 64, "2")),
    ],
)
def test_upgrade_executes_the_verified_private_staged_coordinator(
    tmp_path: Path,
    capfd: pytest.CaptureFixture[str],
    operation: str,
    preparation: tuple[str, str, str, str, str, str] | None,
) -> None:
    module = _root_preparation()
    candidate, _, artifacts = _candidate(tmp_path)
    coordinator = candidate / PRODUCTION_ARTIFACT_PATHS["root_upgrade_coordinator"]
    contents = b"import sys\nprint('verified-coordinator', *sys.argv[1:])\n"
    coordinator.write_bytes(contents)
    artifacts["root_upgrade_coordinator"]["sha256"] = hashlib.sha256(
        contents
    ).hexdigest()
    manifest = _manifest(artifacts)
    (candidate / "manifest.json").write_bytes(manifest)
    digest = hashlib.sha256(manifest).hexdigest()
    staging = _staging_root(tmp_path)
    staged = module.stage(
        candidate,
        digest,
        destination_root=staging,
        required_uid=os.getuid(),
        effective_uid=os.geteuid(),
    )
    assert (
        stat.S_IMODE(
            (staged / PRODUCTION_ARTIFACT_PATHS["root_upgrade_coordinator"])
            .stat()
            .st_mode
        )
        == 0o700
    )
    authorization = staging / "upgrade-bootstrap" / "authorizations"
    authorization.mkdir(parents=True, mode=0o700)
    pins = authorization / (digest + ".pins")
    pins.write_text(
        "candidate_sha256="
        + digest
        + "\ninstaller_sha256="
        + hashlib.sha256(_root_preparation_path().read_bytes()).hexdigest()
        + "\n"
    )
    pins.chmod(0o600)
    module.execute_upgrade(
        operation,
        digest,
        None,
        "main",
        preparation=preparation,
        staging_root=staging,
        required_uid=os.getuid(),
    )
    assert (
        capfd.readouterr().out
        == "verified-coordinator "
        + operation
        + " "
        + digest
        + " main"
        + (" " + " ".join(preparation) if preparation else "")
        + "\n"
    )


@pytest.mark.parametrize(
    "preparation",
    [
        None,
        ("wrong", "b" * 64, "c" * 64, "1234567", "d" * 64, "2"),
        ("a" * 64, "b" * 64, "c" * 64, "../1234567", "d" * 64, "2"),
        ("a" * 64, "b" * 64, "c" * 64, "1234567", "wrong", "2"),
    ],
)
def test_upgrade_plan_rejects_unbound_inputs_before_staging_access(
    tmp_path: Path, preparation: tuple[str, str, str, str, str, str] | None
) -> None:
    module = _root_preparation()
    staging = tmp_path / "absent-staging"
    with pytest.raises(module.RootPreparationError, match="preparation pins"):
        module.execute_upgrade(
            "upgrade-plan",
            "a" * 64,
            None,
            "main",
            preparation=preparation,
            staging_root=staging,
            required_uid=os.getuid(),
        )
    assert not staging.exists()

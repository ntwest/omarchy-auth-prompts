from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_candidate_builder
import pytest
from privilege_candidate_builder import CandidateBuildError, ProductionCandidateBuilder
from privilege_install import PRODUCTION_ARTIFACT_PATHS

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass
class _RelayBuilder:
    unsafe: bool = False

    def build(self, *, source_root: Path, destination: Path) -> Mapping[str, Path]:
        del source_root
        result: dict[str, Path] = {}
        for role in privilege_candidate_builder.RELAY_BUILDERS:
            target = destination / PRODUCTION_ARTIFACT_PATHS[role]
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self.unsafe:
                target.symlink_to(destination / "elsewhere")
            else:
                target.write_bytes(role.encode())
                target.chmod(0o700)
            result[role] = target
        return result


def _write(path: Path, contents: bytes, mode: int = 0o700) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(contents)
    path.chmod(mode)


def _build_inputs(tmp_path: Path, *, proof_provider: bool = False) -> tuple[Path, Path]:
    native = tmp_path / "native"
    crypto = tmp_path / "crypto"
    native.mkdir(mode=0o700, parents=True)
    crypto.mkdir(mode=0o700, parents=True)
    for name in set(privilege_candidate_builder.NATIVE_SOURCES.values()):
        _write(native / name, f"native:{name}".encode())
    for role, name in privilege_candidate_builder.CRYPTO_SOURCES.items():
        contents = b'#!/usr/bin/python3 -I\nprint(\'{"version":1,"proof_provider":false,"offline_verify":true}\')\n'
        if role == "helper_manifest":
            contents = json.dumps(
                {"schema": 1, "mode": "production", "proof_provider": proof_provider}
            ).encode()
        _write(crypto / name, contents)
    return native, crypto


def _builder(
    tmp_path: Path, *, relay: _RelayBuilder | None = None
) -> ProductionCandidateBuilder:
    native, crypto = _build_inputs(tmp_path)
    return ProductionCandidateBuilder(
        source_root=Path(__file__).resolve().parent.parent,
        native_build=native,
        crypto_build=crypto,
        relay_builder=_RelayBuilder() if relay is None else relay,
    )


def test_candidate_is_deterministic_inventory_with_only_local_roles_unavailable(
    tmp_path: Path,
) -> None:
    first = _builder(tmp_path / "first").build(tmp_path / "first-candidate")
    second = _builder(tmp_path / "second").build(tmp_path / "second-candidate")
    first_manifest = (first.destination / "manifest.json").read_bytes()
    second_manifest = (second.destination / "manifest.json").read_bytes()
    assert first_manifest == second_manifest
    manifest = json.loads(first_manifest)
    assert manifest["state"] == "inactive-unavailable"
    assert manifest["proof_provider"] is False
    source_root = Path(__file__).resolve().parent.parent
    for role, source_name in (
        ("root_identity_preparer", "prepare-identity.py"),
        ("root_policy_preparer", "prepare-policy.py"),
    ):
        assert (first.destination / PRODUCTION_ARTIFACT_PATHS[role]).read_bytes() == (
            source_root / "privilege/packaging" / source_name
        ).read_bytes()
    assert manifest["unavailable_roles"] == sorted(
        privilege_candidate_builder.UNAVAILABLE_ROLES
    )
    assert set(manifest["artifacts"]) == set(PRODUCTION_ARTIFACT_PATHS).difference(
        privilege_candidate_builder.UNAVAILABLE_ROLES
    )
    assert not (first.destination / ".relay").exists()


def test_candidate_stages_fido_locks_for_isolated_cli_runtime_import(
    tmp_path: Path,
) -> None:
    """The staged CLI and SSH adapters import without access to the checkout."""
    candidate = _builder(tmp_path).build(tmp_path / "candidate")
    source_root = Path(__file__).resolve().parent.parent
    library = candidate.destination / "user/lib"
    dialog = candidate.destination / "user/polkit-dialog"

    loaded = subprocess.run(
        (
            "/usr/bin/python3",
            "-I",
            "-c",
            "import sys; sys.path[:0] = sys.argv[1:3]; "
            "import privilege_cli_runtime, privilege_ssh_client, privilege_ssh_entry; "
            "print('loaded')",
            str(library),
            str(dialog),
        ),
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert loaded.returncode == 0, loaded.stderr
    assert loaded.stdout == "loaded\n"
    assert (dialog / "fido_locks.py").read_bytes() == (
        source_root / "polkit-dialog/fido_locks.py"
    ).read_bytes()


def test_candidate_catalogue_requires_the_inbox_native_and_root_artifacts() -> None:
    assert privilege_candidate_builder.NATIVE_SOURCES == {
        **privilege_candidate_builder.NATIVE_SOURCES,
        "native_seat_inbox_controller": (
            "omarchy_privilege_seat_inbox_controller_process"
        ),
        "native_seat_inbox_relay": "omarchy_privilege_seat_inbox_relay",
    }
    assert privilege_candidate_builder.RELAY_BUILDERS["root_inbox_approval_helper"] == (
        "build-inbox-approval.py"
    )
    assert (
        "root_seat_inbox_configuration" in privilege_candidate_builder.UNAVAILABLE_ROLES
    )


def test_candidate_refuses_missing_required_native_artifact(tmp_path: Path) -> None:
    native, crypto = _build_inputs(tmp_path)
    (native / "privilege-admission-handoff").unlink(missing_ok=True)
    builder = ProductionCandidateBuilder(
        source_root=Path(__file__).resolve().parent.parent,
        native_build=native,
        crypto_build=crypto,
        relay_builder=_RelayBuilder(),
    )
    with pytest.raises(
        CandidateBuildError, match="missing candidate source: native_admission_handoff"
    ):
        builder.build(tmp_path / "candidate")


def test_candidate_refuses_proof_provider_crypto_before_copying(tmp_path: Path) -> None:
    native, crypto = _build_inputs(tmp_path, proof_provider=True)
    builder = ProductionCandidateBuilder(
        source_root=Path(__file__).resolve().parent.parent,
        native_build=native,
        crypto_build=crypto,
        relay_builder=_RelayBuilder(),
    )
    with pytest.raises(CandidateBuildError, match="proof provider"):
        builder.build(tmp_path / "candidate")
    assert not (tmp_path / "candidate").exists()


def test_candidate_refuses_unsafe_relay_artifact(tmp_path: Path) -> None:
    builder = _builder(tmp_path, relay=_RelayBuilder(unsafe=True))
    with pytest.raises(CandidateBuildError, match="unsafe candidate source"):
        builder.build(tmp_path / "candidate")


@pytest.mark.parametrize("role", ["helper_verify", "helper_sign", "helper_broker_sign"])
def test_candidate_checks_each_copied_binary_even_when_manifest_claims_production(
    tmp_path: Path,
    role: str,
) -> None:
    native, crypto = _build_inputs(tmp_path)
    helper = crypto / privilege_candidate_builder.CRYPTO_SOURCES[role]
    _write(
        helper,
        b'#!/usr/bin/python3 -I\nprint(\'{"version":1,"proof_provider":true,"offline_verify":true}\')\n',
    )
    builder = ProductionCandidateBuilder(
        source_root=Path(__file__).resolve().parent.parent,
        native_build=native,
        crypto_build=crypto,
        relay_builder=_RelayBuilder(),
    )
    destination = tmp_path / "candidate"
    with pytest.raises(CandidateBuildError, match="crypto binary"):
        builder.build(destination)
    assert not destination.exists()


@pytest.mark.parametrize(
    "manifest",
    [
        {"proof_provider": False},
        {"schema": 1, "mode": "proof", "proof_provider": False},
        {"schema": True, "mode": "production", "proof_provider": False},
        {"schema": 2, "mode": "production", "proof_provider": False},
    ],
)
def test_candidate_refuses_nonproduction_crypto_even_without_proof_provider(
    tmp_path: Path,
    manifest: dict[str, object],
) -> None:
    native, crypto = _build_inputs(tmp_path)
    (crypto / "manifest.json").write_text(json.dumps(manifest))
    builder = ProductionCandidateBuilder(
        source_root=Path(__file__).resolve().parent.parent,
        native_build=native,
        crypto_build=crypto,
        relay_builder=_RelayBuilder(),
    )
    destination = tmp_path / "candidate"
    with pytest.raises(CandidateBuildError, match="schema or mode"):
        builder.build(destination)
    assert not destination.exists()

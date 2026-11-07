"""Build a factual but inactive inventory of production privilege payloads."""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, final

from privilege_install import (
    PRODUCTION_ARTIFACT_MODES,
    PRODUCTION_ARTIFACT_OWNERS,
    PRODUCTION_ARTIFACT_PATHS,
    PRODUCTION_ARTIFACT_PAYLOADS,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from typing import TypeIs


UNAVAILABLE_ROLES = frozenset(
    {
        "policy_image_manifest",
        "policy_image_snapshot",
        "root_policy",
        "root_seat_inbox_configuration",
    }
)
RELAY_BUILDERS = {
    "root_upgrade_coordinator": "build-upgrade.py",
    "root_scoped_relay": "build-scoped-relay.py",
    "root_scoped_relay_launch": "build-scoped-relay-launch.py",
    "root_broker_relay": "build-broker-relay.py",
    "privilege_popup_verify": "build-popup-verifier.py",
    "privilege_popup_reply": "build-popup-reply.py",
    "root_inbox_approval_helper": "build-inbox-approval.py",
}
NATIVE_SOURCES = {
    "native_upgrade_guard": "privilege-upgrade-guard",
    "native_maintenance_settle": "privilege-maintenance-settle",
    "native_reactivation_quiesce": "privilege-reactivation-quiesce",
    "native_broker": "omarchy_privilege_broker_service",
    "native_seat_inbox_controller": "omarchy_privilege_seat_inbox_controller_process",
    "native_seat_inbox_relay": "omarchy_privilege_seat_inbox_relay",
    "native_recovery_service": "privilege-recovery-service",
    "native_recovery_client": "privilege-recover",
    "native_activation_begin": "omarchy_privilege_activation_transaction_begin",
    "native_admission_handoff": "privilege-admission-handoff",
    "root_seat_popup_service": "omarchy_privilege_seat_service",
    "policy_image_preparer": "policy-image-preparer",
    "native_invocation_inspector": "privilege-invocation-inspect",
    "native_policy_checker": "privilege-policy-check",
}
CRYPTO_SOURCES = {
    "helper_verify": "privilege-verify",
    "helper_manifest": "manifest.json",
    "helper_sign": "privilege-sign",
    "helper_broker_sign": "privilege-broker-sign",
}


class CandidateBuildError(ValueError):
    """The inactive candidate cannot inventory one safe concrete artifact."""


class RelayBuilder(Protocol):
    def build(self, *, source_root: Path, destination: Path) -> Mapping[str, Path]:
        """Build every fixed root relay bundle into the supplied private directory."""
        ...


@final
class SubprocessRelayBuilder:
    """Run only repository-fixed deterministic relay builders."""

    def build(self, *, source_root: Path, destination: Path) -> Mapping[str, Path]:
        destination.mkdir(mode=0o700)
        packaging = source_root / "privilege/packaging"
        result: dict[str, Path] = {}
        for role, script_name in RELAY_BUILDERS.items():
            script = packaging / script_name
            target = destination / PRODUCTION_ARTIFACT_PATHS[role]
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                completed = subprocess.run(
                    [sys.executable, "-I", str(script), str(target)],
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise CandidateBuildError(
                    f"cannot build relay artifact: {role}"
                ) from error
            if completed.returncode != 0:
                raise CandidateBuildError(f"relay builder refused artifact: {role}")
            result[role] = target
        return result


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65_536), b""):
                digest.update(chunk)
    except OSError as error:
        raise CandidateBuildError(f"cannot hash candidate source: {path}") from error
    return digest.hexdigest()


def _safe_regular(path: Path, *, label: str) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise CandidateBuildError(f"missing candidate source: {label}") from error
    if (
        not stat.S_ISREG(details.st_mode)
        or path.is_symlink()
        or details.st_size == 0
        or stat.S_IMODE(details.st_mode) & 0o022
    ):
        raise CandidateBuildError(f"unsafe candidate source: {label}")


def _source_path(
    *, source_root: Path, native_build: Path, crypto_build: Path, role: str
) -> Path:
    if role in NATIVE_SOURCES:
        return native_build / NATIVE_SOURCES[role]
    if role in CRYPTO_SOURCES:
        return crypto_build / CRYPTO_SOURCES[role]
    path = PRODUCTION_ARTIFACT_PATHS[role]
    if path == "native/protocol-v2.json":
        return source_root / "privilege/protocol-v2.json"
    if path == "root/install-root.py":
        return source_root / "privilege/packaging/install-root.py"
    if path == "root/prepare-identity.py":
        return source_root / "privilege/packaging/prepare-identity.py"
    if path == "root/prepare-policy.py":
        return source_root / "privilege/packaging/prepare-policy.py"
    if path == "root/build-policy-image.py":
        return source_root / "privilege/packaging/build-policy-image.py"
    if path == "root/broker-control.py":
        return source_root / "privilege/packaging/broker-control.py"
    if path == "root/lifecycle.py":
        return source_root / "privilege/packaging/lifecycle.py"
    if path == "packaging/policy-transition":
        return source_root / "privilege/packaging/policy-transition"
    if path == "packaging/privilege-policy-maintenance.hook":
        return source_root / "privilege/packaging/privilege-policy-maintenance.hook"
    if role in {
        "root_broker_unit",
        "root_seat_unit",
        "root_boot_guard_unit",
        "root_recovery_socket",
        "root_recovery_unit",
        "root_recovery_policy",
    }:
        return source_root / "privilege/packaging" / Path(path).name
    if role in {"privilege_card", "privilege_card_model"}:
        return source_root / "ssh-askpass/plugin" / Path(path).name
    if not path.startswith("user/"):
        raise CandidateBuildError(f"candidate source mapping is absent: {role}")
    return source_root / path.removeprefix("user/")


def _is_json_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _require_production_crypto(crypto_build: Path) -> None:
    manifest = crypto_build / CRYPTO_SOURCES["helper_manifest"]
    _safe_regular(manifest, label="helper_manifest")
    try:
        decoded: object = json.loads(manifest.read_text())
    except (OSError, ValueError) as error:
        raise CandidateBuildError("production crypto manifest is invalid") from error
    if not _is_json_object(decoded):
        raise CandidateBuildError("production crypto manifest is invalid")
    if decoded.get("proof_provider") is not False:
        raise CandidateBuildError(
            "production crypto manifest declares a proof provider"
        )
    if (
        type(decoded.get("schema")) is not int
        or decoded.get("schema") != 1
        or decoded.get("mode") != "production"
    ):
        raise CandidateBuildError("production crypto manifest schema or mode differs")


def _verify_copied_crypto(directory: Path) -> None:
    for role in ("helper_verify", "helper_sign", "helper_broker_sign"):
        helper = directory / PRODUCTION_ARTIFACT_PATHS[role]
        try:
            helper.chmod(0o700)
            result = subprocess.run(
                (str(helper), "--capabilities"),
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
                check=False,
            )
            if result.returncode != 0 or result.stderr or len(result.stdout) > 4_096:
                raise CandidateBuildError(f"crypto capability query failed: {role}")
            decoded: object = json.loads(result.stdout)
            if (
                not _is_json_object(decoded)
                or set(decoded) != {"version", "proof_provider", "offline_verify"}
                or type(decoded.get("version")) is not int
                or decoded.get("version") != 1
                or decoded.get("proof_provider") is not False
                or decoded.get("offline_verify") is not True
            ):
                raise CandidateBuildError(f"crypto binary is not production: {role}")
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            raise CandidateBuildError(
                f"crypto binary capability refused: {role}"
            ) from error
        finally:
            helper.chmod(0o600)


@dataclass(frozen=True, slots=True)
class CandidateInventory:
    """The output location and exact roles deliberately unavailable on this machine."""

    destination: Path
    unavailable_roles: frozenset[str]


@final
class ProductionCandidateBuilder:
    """Copy only concrete artifacts into an inactive, factual candidate directory."""

    def __init__(
        self,
        *,
        source_root: Path,
        native_build: Path,
        crypto_build: Path,
        relay_builder: RelayBuilder | None = None,
    ) -> None:
        self._source_root = source_root
        self._native_build = native_build
        self._crypto_build = crypto_build
        self._relay_builder = (
            SubprocessRelayBuilder() if relay_builder is None else relay_builder
        )

    def build(self, destination: Path) -> CandidateInventory:
        """Write a new inactive inventory; no service or installed path is touched."""
        if destination.exists() or destination.is_symlink():
            raise CandidateBuildError("candidate destination already exists")
        parent = destination.parent
        if not parent.is_dir() or parent.is_symlink():
            raise CandidateBuildError("candidate destination parent is unsafe")
        _require_production_crypto(self._crypto_build)
        temporary: Path | None = None
        try:
            temporary = Path(
                tempfile.mkdtemp(prefix=f".{destination.name}.", dir=parent)
            )
            temporary.chmod(0o700)
            relay_directory = temporary / ".relay"
            relay_sources = self._relay_builder.build(
                source_root=self._source_root, destination=relay_directory
            )
            artifacts: dict[str, dict[str, object]] = {}
            available_roles = set(PRODUCTION_ARTIFACT_PATHS).difference(
                UNAVAILABLE_ROLES
            )
            if set(relay_sources) != set(RELAY_BUILDERS):
                raise CandidateBuildError(
                    "relay builder did not return the exact relay closure"
                )
            for role in sorted(available_roles):
                source = (
                    relay_sources[role]
                    if role in relay_sources
                    else _source_path(
                        source_root=self._source_root,
                        native_build=self._native_build,
                        crypto_build=self._crypto_build,
                        role=role,
                    )
                )
                _safe_regular(source, label=role)
                relative = PRODUCTION_ARTIFACT_PATHS[role]
                target = temporary / relative
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                target.chmod(0o600)
                artifacts[role] = {
                    "path": relative,
                    "sha256": _sha256(target),
                    "payload": PRODUCTION_ARTIFACT_PAYLOADS[role],
                    "owner": PRODUCTION_ARTIFACT_OWNERS[role],
                    "mode": PRODUCTION_ARTIFACT_MODES[role],
                }
            _verify_copied_crypto(temporary)
            shutil.rmtree(relay_directory)
            manifest = {
                "version": 1,
                "state": "inactive-unavailable",
                "proof_provider": False,
                "artifacts": artifacts,
                "unavailable_roles": sorted(UNAVAILABLE_ROLES),
                "required_local_inputs": [
                    "root-owned policy/profile snapshot and manifest",
                    "root-owned route enrollment and selected-key review evidence",
                ],
            }
            manifest_path = temporary / "manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
            )
            manifest_path.chmod(0o600)
            temporary.replace(destination)
            temporary = None
        except OSError as error:
            raise CandidateBuildError("candidate cannot be written") from error
        finally:
            if temporary is not None:
                shutil.rmtree(temporary, ignore_errors=True)
        return CandidateInventory(
            destination=destination, unavailable_roles=UNAVAILABLE_ROLES
        )

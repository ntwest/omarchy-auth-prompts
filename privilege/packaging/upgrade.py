"""Journaled root-upgrade coordination over native, content-addressed evidence."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol, TypeIs, runtime_checkable

from privilege.packaging.upgrade_journal import (
    PublicationEvent,
    ReceiptEvent,
    UpgradeJournal,
    UpgradeJournalError,
    UpgradeJournalStore,
    UpgradePhase,
    append_publication,
    append_receipt,
    transition_journal,
)
from privilege.packaging.upgrade_plan import (
    ReviewedPolicyInputs,
    TargetUserRelease,
    UpgradePlanError,
    prepare_upgrade_plan,
)
from privilege.packaging.upgrade_records import (
    MAX_EPOCH,
    RUNTIME_DESTINATIONS,
    ArtifactInventoryEntry,
    GuardReceipt,
    NativeReceiptStore,
    TargetManifest,
    UpgradePlan,
    UpgradeRecordError,
    decode_inventory,
    decode_plan,
    decode_target_manifest,
    parse_decimal,
    read_regular,
    require_digest,
    verify_receipt_binding,
)
from privilege.packaging.upgrade_records import (
    capture_inventory as _capture_inventory,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


STAGING_PLAN_ROOT: Final = Path("/var/lib/omarchy-privilege-staging/upgrades")
STAGING_CANDIDATE_ROOT: Final = Path("/var/lib/omarchy-privilege-staging")
UPGRADE_STATE_ROOT: Final = Path("/var/lib/omarchy-privilege/upgrades")
LIFECYCLE: Final = Path("/usr/libexec/omarchy-privilege/lifecycle.py")
_TARGET_DESTINATIONS: Final = {
    "administrator_enrollment": Path(
        "/etc/omarchy-privilege/administrator-enrollment-v1"
    ),
    "policy_enrollment": Path("/var/lib/omarchy-privilege/policy/policy.enrollment"),
    "policy_image": Path("/var/lib/omarchy-privilege/policy/profile.squashfs"),
    "policy_manifest": Path("/var/lib/omarchy-privilege/policy/profile-manifest.json"),
    "policy_review": Path("/var/lib/omarchy-privilege/policy/policy.review"),
    "public_enrollment": Path("/etc/omarchy-privilege/public-enrollment-v2.json"),
    "root_policy": Path("/etc/omarchy-privilege/root-policy-v1.json"),
    "seat_inbox_configuration": Path("/etc/omarchy-privilege/seat-inbox-v1.json"),
}
_OPERATIONS: Final = frozenset({"upgrade", "resume", "rollback"})
_MAX_DOCUMENT_BYTES: Final = 1_000_000
_MAX_POLICY_IMAGE_BYTES: Final = 64 * 1024 * 1024
_MAX_POLICY_IMAGE_LINKS: Final = 64
_FS_IOC_MEASURE_VERITY: Final = 0xC0046686


@dataclass(frozen=True, slots=True)
class UpgradeFilesystem:
    """Fixed production paths, with an explicit test-only rooted context."""

    root: Path
    plan_root: Path
    candidate_root: Path
    upgrade_root: Path
    profile_epoch: Path
    user_current: Path
    user_releases: Path
    required_uid: int

    @classmethod
    def for_test(cls, root: Path, *, uid: int) -> UpgradeFilesystem:
        """Create an explicitly non-production filesystem context for IO tests."""
        return cls(
            root=root,
            plan_root=root / "var/lib/omarchy-privilege-staging/upgrades",
            candidate_root=root / "var/lib/omarchy-privilege-staging",
            upgrade_root=root / "var/lib/omarchy-privilege/upgrades",
            profile_epoch=root / "var/lib/omarchy-privilege/profile-epoch",
            user_current=root / "home/ntw/.local/share/omarchy-auth-prompts/current",
            user_releases=root / "home/ntw/.local/share/omarchy-auth-prompts/releases",
            required_uid=uid,
        )

    def path(self, absolute: str | Path) -> Path:
        """Resolve one catalogue-owned absolute path below this context's root."""
        path = Path(absolute)
        if not path.is_absolute():
            raise UpgradeError("upgrade filesystem path is not absolute")
        return self.root / path.relative_to("/")

    def path_for_target(self, role: str) -> Path:
        """Resolve one fixed target-document role without caller path input."""
        try:
            return self.path(_TARGET_DESTINATIONS[role])
        except KeyError as error:
            raise UpgradeError("target document role is invalid") from error


PRODUCTION_FILESYSTEM: Final = UpgradeFilesystem(
    root=Path("/"),
    plan_root=STAGING_PLAN_ROOT,
    candidate_root=STAGING_CANDIDATE_ROOT,
    upgrade_root=UPGRADE_STATE_ROOT,
    profile_epoch=Path("/var/lib/omarchy-privilege/profile-epoch"),
    user_current=Path("/home/ntw/.local/share/omarchy-auth-prompts/current"),
    user_releases=Path("/home/ntw/.local/share/omarchy-auth-prompts/releases"),
    required_uid=0,
)


class UpgradeError(RuntimeError):
    """The coordinator cannot safely continue this root upgrade."""


@dataclass(frozen=True, slots=True)
class VerifiedReceipt:
    """A receipt whose source bytes have already matched its content-addressed name."""

    receipt: GuardReceipt
    sha256: str


@dataclass(frozen=True, slots=True)
class _CandidateArtifact:
    role: str
    source: Path
    destination: Path
    sha256: str
    mode: int


@runtime_checkable
class UpgradeBackend(Protocol):
    """The narrow native operation boundary used by the coordinator."""

    def reconcile(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...

    def inspect(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...

    def close(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...

    def advance(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...

    def cold(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...

    def retire(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...


@runtime_checkable
class UpgradeWorkBackend(UpgradeBackend, Protocol):
    """Installer-owned publication hooks; production wiring must provide real work here."""

    def backup(self, plan: UpgradePlan, plan_sha256: str) -> None: ...

    def install_artifacts(self, plan: UpgradePlan, plan_sha256: str) -> None: ...

    def prepare_profile(self, plan: UpgradePlan, plan_sha256: str) -> None: ...

    def align_user(self, plan: UpgradePlan, plan_sha256: str) -> None: ...

    def acknowledge(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt: ...

    def rollback_artifacts(self, plan: UpgradePlan, plan_sha256: str) -> None: ...


def _private_directory(path: Path, *, required_uid: int) -> None:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata = path.lstat()
    except OSError as error:
        raise UpgradeError("upgrade private directory is unavailable") from error
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or stat.S_IMODE(metadata.st_mode) != 0o700
        or metadata.st_uid != required_uid
    ):
        raise UpgradeError("upgrade private directory is unsafe")


def _publish_private(path: Path, contents: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        try:
            offset = 0
            while offset < len(contents):
                offset += os.write(descriptor, contents[offset:])
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        temporary.replace(path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    except OSError as error:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise UpgradeError("private upgrade record publication failed") from error


def _read_runtime_artifact(
    path: Path,
    expected_sha256: str,
    *,
    required_uid: int,
    expected_mode: int | None = None,
) -> bytes:
    try:
        before = path.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise UpgradeError("runtime artifact is unavailable") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != required_uid
            or (
                expected_mode is not None
                and stat.S_IMODE(opened.st_mode) != expected_mode
            )
            or (opened.st_dev, opened.st_ino, opened.st_size)
            != (before.st_dev, before.st_ino, before.st_size)
        ):
            raise UpgradeError("runtime artifact is unsafe")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 65_536):
            chunks.append(chunk)
        contents = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_size,
    ) != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_size):
        raise UpgradeError("runtime artifact changed while reading")
    if hashlib.sha256(contents).hexdigest() != expected_sha256:
        raise UpgradeError("runtime artifact digest changed")
    return contents


def _decode_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            raise UpgradeError("staged candidate manifest has duplicate keys")
        result[key] = item
    return result


def _is_json_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_json_array(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _json_object(value: object) -> dict[str, object]:
    if not _is_json_object(value):
        raise UpgradeError("staged candidate manifest is invalid")
    return value


def _read_root_document(path: Path, *, required_uid: int) -> bytes:
    try:
        metadata = path.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise UpgradeError("root document is unavailable") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != required_uid
            or (opened.st_dev, opened.st_ino, opened.st_size)
            != (metadata.st_dev, metadata.st_ino, metadata.st_size)
        ):
            raise UpgradeError("root document is unsafe")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(descriptor, 65_536):
            total += len(chunk)
            if total > _MAX_DOCUMENT_BYTES:
                raise UpgradeError("root document exceeds its bound")
            chunks.append(chunk)
        contents = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_size,
    ) != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_size):
        raise UpgradeError("root document changed while reading")
    return contents


def _read_optional_root_document(path: Path, *, required_uid: int) -> bytes | None:
    try:
        return _read_root_document(path, required_uid=required_uid)
    except UpgradeError as error:
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        except OSError as inspection_error:
            raise UpgradeError(
                "root document cannot be inspected"
            ) from inspection_error
        raise error


def _measure_profile_image(path: Path, *, required_uid: int) -> str:
    """Rehash a kernel-verified immutable image, including retained root aliases."""
    try:
        before = path.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise UpgradeError("policy image is unavailable") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or not 1 <= opened.st_nlink <= _MAX_POLICY_IMAGE_LINKS
            or opened.st_uid != required_uid
            or opened.st_size <= 0
            or opened.st_size > _MAX_POLICY_IMAGE_BYTES
            or (opened.st_dev, opened.st_ino, opened.st_size)
            != (before.st_dev, before.st_ino, before.st_size)
        ):
            raise UpgradeError("policy image is unsafe")
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(descriptor, 65_536):
            total += len(chunk)
            if total > _MAX_POLICY_IMAGE_BYTES:
                raise UpgradeError("policy image exceeds its bound")
            digest.update(chunk)
        measurement = bytearray(68)
        struct.pack_into("=HH", measurement, 0, 0, 64)
        try:
            fcntl.ioctl(descriptor, _FS_IOC_MEASURE_VERITY, measurement, True)
        except OSError as error:
            raise UpgradeError("policy image has no fs-verity measurement") from error
        _algorithm, digest_size = struct.unpack_from("=HH", measurement)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if digest_size != 32 or (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_size,
    ) != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_size):
        raise UpgradeError("policy image changed while measuring")
    return digest.hexdigest()


def _link_profile_image(
    source: Path,
    destination: Path,
    *,
    required_uid: int,
    image_measurement: Callable[[Path], str],
) -> None:
    """Publish the verity-enabled staged inode by hard link, never by byte copy."""
    source_digest = image_measurement(source)
    parent_metadata = destination.parent.lstat()
    if (
        not stat.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != required_uid
        or parent_metadata.st_mode & 0o022
    ):
        raise UpgradeError("policy image destination parent is unsafe")
    try:
        source_metadata = source.lstat()
    except OSError as error:
        raise UpgradeError("staged policy image cannot be inspected") from error
    try:
        destination_metadata = destination.lstat()
    except FileNotFoundError:
        destination_metadata = None
    except OSError as error:
        raise UpgradeError("policy image cannot be inspected") from error
    else:
        if (
            source_metadata.st_dev == destination_metadata.st_dev
            and source_metadata.st_ino == destination_metadata.st_ino
            and source_metadata.st_nlink >= 1
            and destination_metadata.st_nlink == source_metadata.st_nlink
            and destination_metadata.st_uid == required_uid
        ):
            if image_measurement(destination) != source_digest:
                raise UpgradeError("resumed policy image digest changed")
            return
    if not 1 <= source_metadata.st_nlink < _MAX_POLICY_IMAGE_LINKS:
        raise UpgradeError("staged policy image cannot add another retained alias")
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}")
    try:
        os.link(source, temporary, follow_symlinks=False)
        temporary.replace(destination)
        linked_source = source.lstat()
        linked_destination = destination.lstat()
        if (
            linked_source.st_uid != required_uid
            or linked_source.st_nlink != source_metadata.st_nlink + 1
            or linked_destination.st_nlink != linked_source.st_nlink
            or linked_destination.st_uid != required_uid
            or (linked_source.st_dev, linked_source.st_ino)
            != (linked_destination.st_dev, linked_destination.st_ino)
        ):
            raise UpgradeError("policy image hard-link publication is unsafe")
        if image_measurement(destination) != source_digest:
            raise UpgradeError("published policy image digest changed")
        directory = os.open(
            destination.parent, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
        )
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise UpgradeError("policy image hard-link publication failed") from error


def _json_document(contents: bytes, label: str) -> dict[str, object]:
    try:
        decoded: object = json.loads(contents, object_pairs_hook=_decode_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpgradeError(f"{label} is not valid JSON") from error
    return _json_object(decoded)


def _authority_projection(value: object) -> object:
    if _is_json_object(value):
        result: dict[str, object] = {}
        for key, item in value.items():
            lowered = key.lower()
            if any(
                token in lowered
                for token in (
                    "route",
                    "grant",
                    "key",
                    "identity",
                    "uid",
                    "limit",
                    "administrator",
                    "caller",
                )
            ):
                result[key] = item
            else:
                nested = _authority_projection(item)
                if nested not in ({}, []):
                    result[key] = nested
        return result
    if _is_json_array(value):
        return [_authority_projection(item) for item in value]
    return value


def _preserved_document(document: dict[str, object]) -> dict[str, object]:
    """Remove only generation-fence facts before comparing preserved authority inputs."""
    return {
        key: value
        for key, value in document.items()
        if key not in {"version", "policy_generation", "profile", "boot_identity"}
    }


def _route_objects(
    document: dict[str, object], label: str
) -> dict[str, dict[str, object]]:
    routes = document.get("routes")
    if not _is_json_array(routes):
        raise UpgradeError(f"{label} routes are invalid")
    result: dict[str, dict[str, object]] = {}
    for route in routes:
        route_object = _json_object(route)
        route_id = route_object.get("route_id", route_object.get("id"))
        if not isinstance(route_id, str) or not route_id or route_id in result:
            raise UpgradeError(f"{label} routes are invalid")
        result[route_id] = route_object
    return result


def _verify_inbox_bindings(
    root_policy: dict[str, object],
    public_enrollment: dict[str, object],
    inbox: dict[str, object],
    generation: int,
) -> None:
    """Require every new inbox route to be derivable from preserved public/root routes."""
    if inbox.get("version") != 1:
        raise UpgradeError("target inbox version is invalid")
    public_routes = _route_objects(public_enrollment, "target public enrollment")
    root_routes = _route_objects(root_policy, "target root policy")
    routes = inbox.get("routes")
    if not _is_json_array(routes):
        raise UpgradeError("target inbox routes are invalid")
    local_machine = public_enrollment.get("local_machine")
    if not isinstance(local_machine, str):
        raise UpgradeError("target public enrollment local machine is invalid")
    expected_ids = {
        route_id
        for route_id, route in public_routes.items()
        if route.get("seat") == local_machine
    }
    observed_ids: set[str] = set()
    for item in routes:
        route = _json_object(item)
        route_id = route.get("route_id")
        selected_key = route.get("selected_key")
        route_generation = route.get("generation")
        if (
            not isinstance(route_id, str)
            or route_id in observed_ids
            or not isinstance(selected_key, str)
            or type(route_generation) is not int
            or route_generation != generation
            or route_id not in public_routes
            or route_id not in root_routes
        ):
            raise UpgradeError("target inbox route is not bound to preserved policy")
        public_route = public_routes[route_id]
        root_route = root_routes[route_id]
        selected_keys = public_route.get("selected_keys")
        allowed_keys = root_route.get("allowed_keys")
        host = _json_object(route.get("host"))
        public_host = _json_object(public_route.get("host"))
        identity_files = _json_object(public_host.get("identity_files"))
        if (
            not _is_json_array(selected_keys)
            or not _is_json_array(allowed_keys)
            or selected_key not in selected_keys
            or selected_key not in allowed_keys
            or identity_files.get(selected_key) != host.get("identity_file")
            or public_route.get("target") != host.get("id")
            or public_host.get("address") != host.get("address")
            or public_host.get("port") != host.get("port")
            or public_host.get("public_key") != host.get("public_key")
        ):
            raise UpgradeError("target inbox route changes preserved public binding")
        observed_ids.add(route_id)
    if observed_ids != expected_ids:
        raise UpgradeError("target inbox routes do not cover preserved public routes")


def _verify_target_semantics(
    plan: UpgradePlan,
    plan_sha256: str,
    target: TargetManifest,
    *,
    filesystem: UpgradeFilesystem,
    image_measurement: Callable[[Path], str],
) -> None:
    directory = filesystem.plan_root / plan.machine / plan_sha256 / "target"
    sources = {
        role: _read_root_document(
            directory / role, required_uid=filesystem.required_uid
        )
        for role, _ in target.artifacts
        if role != "policy_image"
    }
    root_policy = _json_document(sources["root_policy"], "target root policy")
    public = _json_document(sources["public_enrollment"], "target public enrollment")
    inbox = _json_document(
        sources["seat_inbox_configuration"], "target inbox configuration"
    )
    for label, document in (
        ("root policy", root_policy),
        ("public enrollment", public),
    ):
        generation = document.get("policy_generation")
        if type(generation) is not int or generation != plan.target_generation:
            raise UpgradeError(f"target {label} generation does not match the plan")
    if root_policy.get("version") != 1 or public.get("version") != 3:
        raise UpgradeError("target policy/public document version is invalid")
    old_documents = {
        "root_policy": _read_root_document(
            filesystem.path_for_target("root_policy"),
            required_uid=filesystem.required_uid,
        ),
        "public_enrollment": _read_root_document(
            filesystem.path_for_target("public_enrollment"),
            required_uid=filesystem.required_uid,
        ),
    }
    for role, old_contents in old_documents.items():
        old = _json_document(old_contents, f"old {role}")
        new = _json_document(sources[role], f"target {role}")
        if _preserved_document(old) != _preserved_document(new):
            raise UpgradeError(
                "target policy changes preserved routes, grants, keys, identities, or limits"
            )
    _verify_inbox_bindings(root_policy, public, inbox, plan.target_generation)
    enrollment = sources["policy_enrollment"]
    review = sources["policy_review"]
    enrollment_lines = enrollment.decode("utf-8").splitlines()
    if (
        len(enrollment_lines) < 3
        or enrollment_lines[0] != "version=1"
        or enrollment_lines[2]
        != "review_evidence_sha256=" + hashlib.sha256(review).hexdigest()
    ):
        raise UpgradeError("target policy enrollment does not bind review evidence")
    manifest = _json_document(sources["policy_manifest"], "target profile manifest")
    profile = manifest.get("profile")
    if (
        not _is_json_object(profile)
        or profile.get("image_sha256") != dict(target.artifacts)["policy_image"]
        or image_measurement(directory / "policy_image")
        != dict(target.artifacts)["policy_image"]
    ):
        raise UpgradeError("target profile manifest does not bind the target image")


def _verify_release_manifest(release: Path, manifest_sha256: str) -> None:
    manifest_path = release / "RELEASE.json"
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as error:
        raise UpgradeError("current user release manifest is unavailable") from error
    if hashlib.sha256(manifest_bytes).hexdigest() != manifest_sha256:
        raise UpgradeError("current user release manifest digest changed")
    try:
        recorded = _json_object(
            json.loads(manifest_bytes, object_pairs_hook=_decode_json_object)
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpgradeError("current user release manifest is invalid") from error
    observed: dict[str, str] = {}
    for path in release.rglob("*"):
        relative = path.relative_to(release)
        if path.is_symlink():
            raise UpgradeError("current user release contains a symbolic link")
        if path.is_dir():
            continue
        if not path.is_file():
            raise UpgradeError("current user release contains an unsafe entry")
        if relative == Path("RELEASE.json"):
            continue
        observed[str(relative)] = hashlib.sha256(path.read_bytes()).hexdigest()
    if recorded != observed:
        raise UpgradeError("current user release files differ from RELEASE.json")


def _candidate_artifacts(
    plan: UpgradePlan, *, filesystem: UpgradeFilesystem
) -> tuple[_CandidateArtifact, ...]:
    candidate = filesystem.candidate_root / plan.candidate_sha256
    try:
        manifest = read_regular(
            candidate / "manifest.json",
            maximum=1_000_000,
            required_uid=filesystem.required_uid,
        )
    except UpgradeRecordError as error:
        raise UpgradeError("staged candidate manifest is unsafe") from error
    if hashlib.sha256(manifest).hexdigest() != plan.candidate_sha256:
        raise UpgradeError("staged candidate manifest digest changed")
    try:
        decoded: object = json.loads(manifest, object_pairs_hook=_decode_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpgradeError("staged candidate manifest is invalid") from error
    manifest_object = _json_object(decoded)
    artifacts_value = _json_object(manifest_object.get("artifacts"))
    result: list[_CandidateArtifact] = []
    for role, destination in RUNTIME_DESTINATIONS.items():
        record = _json_object(artifacts_value.get(role))
        source_value = record.get("path")
        digest_value = record.get("sha256")
        payload_value = record.get("payload")
        mode_value = record.get("mode")
        if (
            not isinstance(source_value, str)
            or not source_value
            or source_value.startswith("/")
            or ".." in Path(source_value).parts
            or not isinstance(digest_value, str)
            or not isinstance(payload_value, str)
            or payload_value != destination
            or type(mode_value) is not int
            or mode_value not in {0o644, 0o755}
        ):
            raise UpgradeError("staged candidate artifact metadata is invalid")
        try:
            require_digest(digest_value, "candidate artifact sha256")
        except UpgradeRecordError as error:
            raise UpgradeError("staged candidate artifact digest is invalid") from error
        result.append(
            _CandidateArtifact(
                role=role,
                source=candidate / source_value,
                destination=filesystem.path(destination),
                sha256=digest_value,
                mode=mode_value,
            )
        )
    return tuple(result)


def _load_target_manifest(
    plan: UpgradePlan,
    plan_sha256: str,
    *,
    filesystem: UpgradeFilesystem,
    image_measurement: Callable[[Path], str],
) -> TargetManifest:
    directory = filesystem.plan_root / plan.machine / plan_sha256 / "target"
    try:
        contents = read_regular(
            directory / "target-manifest.json",
            maximum=16 * 1024,
            required_uid=filesystem.required_uid,
        )
    except UpgradeRecordError as error:
        raise UpgradeError("target manifest is unavailable or unsafe") from error
    if hashlib.sha256(contents).hexdigest() != plan.target_manifest_sha256:
        raise UpgradeError("target manifest digest changed")
    try:
        target = decode_target_manifest(contents)
    except UpgradeRecordError as error:
        raise UpgradeError("target manifest is invalid") from error
    if (
        target.machine != plan.machine
        or target.target_generation != plan.target_generation
    ):
        raise UpgradeError(
            "target manifest does not bind the plan machine and generation"
        )
    for role, digest in target.artifacts:
        try:
            observed = (
                image_measurement(directory / role)
                if role == "policy_image"
                else hashlib.sha256(
                    read_regular(
                        directory / role,
                        maximum=1_000_000,
                        required_uid=filesystem.required_uid,
                    )
                ).hexdigest()
            )
        except UpgradeRecordError as error:
            raise UpgradeError("target source is unavailable or unsafe") from error
        if observed != digest:
            raise UpgradeError("target source digest changed")
    return target


def _replace_runtime_artifact(
    destination: Path, contents: bytes, mode: int, *, required_uid: int
) -> None:
    parent_metadata = destination.parent.lstat()
    if (
        not stat.S_ISDIR(parent_metadata.st_mode)
        or stat.S_ISLNK(parent_metadata.st_mode)
        or parent_metadata.st_uid != required_uid
        or stat.S_IMODE(parent_metadata.st_mode) & 0o022
    ):
        raise UpgradeError("runtime artifact parent is unsafe")
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}")
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            mode,
        )
        try:
            offset = 0
            while offset < len(contents):
                offset += os.write(descriptor, contents[offset:])
            os.fchmod(descriptor, mode)
            os.fchown(descriptor, required_uid, parent_metadata.st_gid)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        temporary.replace(destination)
        parent = os.open(
            destination.parent, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
        )
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    except OSError as error:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise UpgradeError("runtime artifact installation failed") from error


def _load_backup_inventory(
    filesystem: UpgradeFilesystem, plan: UpgradePlan, plan_sha256: str
) -> tuple[ArtifactInventoryEntry, ...]:
    try:
        inventory = read_regular(
            filesystem.upgrade_root / plan_sha256 / "backups" / "inventory",
            maximum=1_000_000,
            required_uid=filesystem.required_uid,
        )
        entries = decode_inventory(inventory)
    except UpgradeRecordError as error:
        raise UpgradeError("backup inventory is unavailable or unsafe") from error
    if hashlib.sha256(inventory).hexdigest() != plan.backup_manifest_sha256:
        raise UpgradeError("backup inventory differs from the approved plan")
    return entries


def _hash_backup_file(
    path: Path, *, required_uid: int, allowed_links: frozenset[int] | None
) -> str:
    try:
        before = path.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise UpgradeError("backup record is unavailable") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink < 1
            or (allowed_links is None and opened.st_nlink > _MAX_POLICY_IMAGE_LINKS)
            or (allowed_links is not None and opened.st_nlink not in allowed_links)
            or opened.st_uid != required_uid
            or (opened.st_dev, opened.st_ino, opened.st_size)
            != (before.st_dev, before.st_ino, before.st_size)
        ):
            raise UpgradeError("backup record is unsafe")
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 65_536):
            digest.update(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_size,
    ) != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_size):
        raise UpgradeError("backup record changed while reading")
    return digest.hexdigest()


class ProductionBackend:
    """Execute only the fixed native guard and consume its real immutable receipt files."""

    def __init__(
        self,
        filesystem: UpgradeFilesystem = PRODUCTION_FILESYSTEM,
        *,
        image_measurement: Callable[[Path], str] | None = None,
    ) -> None:
        self._filesystem: UpgradeFilesystem = filesystem
        self._receipts: NativeReceiptStore = NativeReceiptStore(
            filesystem.upgrade_root, required_uid=filesystem.required_uid
        )
        self._image_measurement: Callable[[Path], str] = (
            (
                lambda path: _measure_profile_image(
                    path, required_uid=filesystem.required_uid
                )
            )
            if image_measurement is None
            else image_measurement
        )

    def _run_guard(
        self, operation: str, plan: UpgradePlan, plan_sha256: str
    ) -> VerifiedReceipt:
        if operation not in {
            "inspect",
            "close",
            "advance",
            "cold",
            "retire",
            "reconcile",
        }:
            raise UpgradeError("native guard operation is invalid")
        guard = next(
            (
                artifact
                for artifact in _candidate_artifacts(plan, filesystem=self._filesystem)
                if artifact.role == "native_upgrade_guard"
            ),
            None,
        )
        if guard is None:
            raise UpgradeError("staged candidate omits the native upgrade guard")
        try:
            descriptor = os.open(
                guard.source,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
        except OSError as error:
            raise UpgradeError("staged native guard is unavailable") from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != 0
            ):
                raise UpgradeError("staged native guard is unsafe")
            digest = hashlib.sha256()
            while chunk := os.read(descriptor, 65_536):
                digest.update(chunk)
            if digest.hexdigest() != guard.sha256:
                raise UpgradeError("staged native guard digest changed")
            os.lseek(descriptor, 0, os.SEEK_SET)
            completed = subprocess.run(
                [
                    f"/proc/self/fd/{descriptor}",
                    operation,
                    plan.candidate_sha256,
                    plan_sha256,
                    plan.machine,
                ],
                check=False,
                capture_output=True,
                pass_fds=(descriptor,),
                stdin=subprocess.DEVNULL,
                env={},
                timeout=480.0,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UpgradeError(
                "fixed native guard did not produce a receipt"
            ) from error
        finally:
            os.close(descriptor)
        if completed.returncode != 0:
            raise UpgradeError("native guard refused the requested operation")
        output = completed.stdout
        prefix = b"receipt_sha256="
        if (
            not output.startswith(prefix)
            or not output.endswith(b"\n")
            or len(output) != len(prefix) + 64 + 1
        ):
            raise UpgradeError("native guard output is not a canonical receipt digest")
        try:
            receipt_sha256 = output[len(prefix) : -1].decode("ascii", "strict")
            require_digest(receipt_sha256, "receipt_sha256")
            receipt = self._receipts.read_receipt(plan, plan_sha256, receipt_sha256)
        except (UnicodeDecodeError, UpgradeRecordError) as error:
            raise UpgradeError("native guard receipt is untrusted") from error
        if receipt.operation != operation:
            raise UpgradeError("native guard receipt names another operation")
        return VerifiedReceipt(receipt, receipt_sha256)

    def reconcile(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._run_guard("reconcile", plan, plan_sha256)

    def inspect(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._run_guard("inspect", plan, plan_sha256)

    def close(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._run_guard("close", plan, plan_sha256)

    def advance(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._run_guard("advance", plan, plan_sha256)

    def cold(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._run_guard("cold", plan, plan_sha256)

    def retire(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        return self._run_guard("retire", plan, plan_sha256)

    def backup(self, plan: UpgradePlan, plan_sha256: str) -> None:
        """Copy only the plan-bound observed runtime bytes into private durable backups."""
        inventory = _capture_inventory(
            plan.candidate_sha256,
            plan.machine,
            root=self._filesystem.root,
            required_uid=self._filesystem.required_uid,
        )
        if hashlib.sha256(inventory).hexdigest() != plan.backup_manifest_sha256:
            raise UpgradeError(
                "current runtime inventory differs from the approved backup manifest"
            )
        try:
            entries = decode_inventory(inventory)
        except UpgradeRecordError as error:
            raise UpgradeError("current runtime inventory is invalid") from error
        _private_directory(
            self._filesystem.upgrade_root, required_uid=self._filesystem.required_uid
        )
        transaction = self._filesystem.upgrade_root / plan_sha256
        _private_directory(transaction, required_uid=self._filesystem.required_uid)
        directory = transaction / "backups"
        _private_directory(directory, required_uid=self._filesystem.required_uid)
        _publish_private(directory / "inventory", inventory)
        for entry in entries:
            if entry.presence == "present" and entry.sha256 is not None:
                _publish_private(
                    directory / entry.role,
                    _read_runtime_artifact(
                        self._filesystem.path(entry.path),
                        entry.sha256,
                        required_uid=self._filesystem.required_uid,
                    ),
                )
        fence = directory / "fence"
        _private_directory(fence, required_uid=self._filesystem.required_uid)
        for role in _TARGET_DESTINATIONS:
            source = self._filesystem.path_for_target(role)
            if role == "policy_image":
                try:
                    self._image_measurement(source)
                except UpgradeError as error:
                    try:
                        source.lstat()
                    except FileNotFoundError:
                        continue
                    except OSError as inspection_error:
                        raise UpgradeError(
                            "policy image backup cannot be inspected"
                        ) from inspection_error
                    raise error
                backup_path = fence / role
                if (
                    source.lstat().st_nlink >= _MAX_POLICY_IMAGE_LINKS
                    and not backup_path.exists()
                ):
                    raise UpgradeError("policy image cannot add another audit alias")
                try:
                    os.link(source, backup_path, follow_symlinks=False)
                except FileExistsError as error:
                    backup = fence / role
                    source_metadata = source.lstat()
                    backup_metadata = backup.lstat()
                    if (
                        source_metadata.st_nlink < 2
                        or backup_metadata.st_nlink != source_metadata.st_nlink
                        or (source_metadata.st_dev, source_metadata.st_ino)
                        != (backup_metadata.st_dev, backup_metadata.st_ino)
                    ):
                        raise UpgradeError("policy image backup is unsafe") from error
                except OSError as error:
                    raise UpgradeError(
                        "policy image backup cannot preserve fs-verity"
                    ) from error
                else:
                    source_metadata = source.lstat()
                    backup_metadata = (fence / role).lstat()
                    if (
                        source_metadata.st_nlink < 2
                        or backup_metadata.st_nlink != source_metadata.st_nlink
                        or (source_metadata.st_dev, source_metadata.st_ino)
                        != (backup_metadata.st_dev, backup_metadata.st_ino)
                    ):
                        raise UpgradeError("policy image backup is unsafe")
                continue
            contents = _read_optional_root_document(
                source, required_uid=self._filesystem.required_uid
            )
            if contents is not None:
                _publish_private(fence / role, contents)

    def install_artifacts(self, plan: UpgradePlan, plan_sha256: str) -> None:
        """Install every verified staged runtime artifact after a complete backup check."""
        directory = self._filesystem.upgrade_root / plan_sha256 / "backups"
        try:
            inventory = read_regular(
                directory / "inventory",
                maximum=1_000_000,
                required_uid=self._filesystem.required_uid,
            )
            entries = decode_inventory(inventory)
        except UpgradeRecordError as error:
            raise UpgradeError("backup inventory is incomplete or unsafe") from error
        if hashlib.sha256(inventory).hexdigest() != plan.backup_manifest_sha256:
            raise UpgradeError("backup inventory differs from the approved manifest")
        for entry in entries:
            if entry.presence == "present" and entry.sha256 is not None:
                _read_runtime_artifact(
                    directory / entry.role,
                    entry.sha256,
                    required_uid=self._filesystem.required_uid,
                )
        for artifact in _candidate_artifacts(plan, filesystem=self._filesystem):
            contents = _read_runtime_artifact(
                artifact.source,
                artifact.sha256,
                required_uid=self._filesystem.required_uid,
            )
            _replace_runtime_artifact(
                artifact.destination,
                contents,
                artifact.mode,
                required_uid=self._filesystem.required_uid,
            )

    def prepare_profile(self, plan: UpgradePlan, plan_sha256: str) -> None:
        target = _load_target_manifest(
            plan,
            plan_sha256,
            filesystem=self._filesystem,
            image_measurement=self._image_measurement,
        )
        _verify_target_semantics(
            plan,
            plan_sha256,
            target,
            filesystem=self._filesystem,
            image_measurement=self._image_measurement,
        )
        try:
            epoch = parse_decimal(
                read_regular(
                    self._filesystem.profile_epoch,
                    maximum=64,
                    required_uid=self._filesystem.required_uid,
                )
                .decode("ascii")
                .strip(),
                "profile epoch",
                minimum=1,
                maximum=9_223_372_036_854_775_806,
            )
        except (UnicodeDecodeError, UpgradeRecordError) as error:
            raise UpgradeError(
                "current profile epoch is unavailable or invalid"
            ) from error
        if epoch != target.target_generation:
            raise UpgradeError("current profile epoch does not match target generation")
        directory = self._filesystem.plan_root / plan.machine / plan_sha256 / "target"
        for role, digest in target.artifacts:
            if role == "policy_image":
                if self._image_measurement(directory / role) != digest:
                    raise UpgradeError("target policy image changed before publication")
                _link_profile_image(
                    directory / role,
                    self._filesystem.path_for_target(role),
                    required_uid=self._filesystem.required_uid,
                    image_measurement=self._image_measurement,
                )
                continue
            source = read_regular(
                directory / role,
                maximum=1_000_000,
                required_uid=self._filesystem.required_uid,
            )
            if hashlib.sha256(source).hexdigest() != digest:
                raise UpgradeError("target source digest changed before publication")
            destination = self._filesystem.path_for_target(role)
            if role == "administrator_enrollment":
                if (
                    _read_root_document(
                        destination, required_uid=self._filesystem.required_uid
                    )
                    != source
                ):
                    raise UpgradeError("target administrator enrollment changed")
                continue
            _replace_runtime_artifact(
                destination,
                source,
                0o644 if role == "public_enrollment" else 0o600,
                required_uid=self._filesystem.required_uid,
            )

    def align_user(self, plan: UpgradePlan, plan_sha256: str) -> None:
        target = _load_target_manifest(
            plan,
            plan_sha256,
            filesystem=self._filesystem,
            image_measurement=self._image_measurement,
        )
        current = self._filesystem.user_current
        try:
            release = current.read_text(encoding="ascii").strip()
        except OSError as error:
            raise UpgradeError("current user release pointer is unavailable") from error
        if release != target.user_release:
            raise UpgradeError("current user release does not match target pin")
        _verify_release_manifest(
            self._filesystem.user_releases / release,
            target.user_release_manifest_sha256,
        )

    def acknowledge(self, plan: UpgradePlan, plan_sha256: str) -> VerifiedReceipt:
        try:
            completed = subprocess.run(
                [str(LIFECYCLE), "reactivate"],
                check=False,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                env={},
                timeout=900.0,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UpgradeError("fixed lifecycle reactivation is unavailable") from error
        if completed.returncode != 0:
            raise UpgradeError("fixed lifecycle refused reactivation")
        return self.reconcile(plan, plan_sha256)

    def rollback_artifacts(self, plan: UpgradePlan, plan_sha256: str) -> None:
        directory = self._filesystem.upgrade_root / plan_sha256 / "backups"
        try:
            inventory = read_regular(
                directory / "inventory",
                maximum=1_000_000,
                required_uid=self._filesystem.required_uid,
            )
            entries = decode_inventory(inventory)
        except UpgradeRecordError as error:
            raise UpgradeError("rollback backup inventory is unavailable") from error
        if hashlib.sha256(inventory).hexdigest() != plan.backup_manifest_sha256:
            raise UpgradeError("rollback backup inventory differs from the plan")
        candidate = {
            artifact.role: artifact
            for artifact in _candidate_artifacts(plan, filesystem=self._filesystem)
        }
        backups: dict[str, bytes] = {}
        for entry in entries:
            if entry.presence == "present" and entry.sha256 is not None:
                try:
                    backups[entry.role] = _read_runtime_artifact(
                        directory / entry.role,
                        entry.sha256,
                        required_uid=self._filesystem.required_uid,
                        expected_mode=0o600,
                    )
                except UpgradeError as error:
                    raise UpgradeError("rollback backup artifact is invalid") from error
        for artifact in candidate.values():
            _read_runtime_artifact(
                artifact.source,
                artifact.sha256,
                required_uid=self._filesystem.required_uid,
            )
        restore: list[ArtifactInventoryEntry] = []
        remove: list[ArtifactInventoryEntry] = []
        for entry in entries:
            destination = self._filesystem.path(entry.path)
            artifact = candidate[entry.role]
            if entry.presence == "present" and entry.sha256 is not None:
                try:
                    _read_runtime_artifact(
                        destination,
                        entry.sha256,
                        required_uid=self._filesystem.required_uid,
                        expected_mode=entry.mode,
                    )
                except FileNotFoundError, UpgradeError:
                    try:
                        _read_runtime_artifact(
                            destination,
                            artifact.sha256,
                            required_uid=self._filesystem.required_uid,
                            expected_mode=artifact.mode,
                        )
                    except (FileNotFoundError, UpgradeError) as error:
                        raise UpgradeError(
                            "rollback destination bytes are unknown"
                        ) from error
                    restore.append(entry)
            elif entry.presence == "absent":
                try:
                    _read_runtime_artifact(
                        destination,
                        artifact.sha256,
                        required_uid=self._filesystem.required_uid,
                        expected_mode=artifact.mode,
                    )
                except FileNotFoundError:
                    continue
                except UpgradeError as error:
                    raise UpgradeError(
                        "rollback destination bytes are unknown"
                    ) from error
                remove.append(entry)
        for entry in restore:
            contents = backups[entry.role]
            destination = self._filesystem.path(entry.path)
            _replace_runtime_artifact(
                destination,
                contents,
                entry.mode,
                required_uid=self._filesystem.required_uid,
            )
        for entry in remove:
            destination = self._filesystem.path(entry.path)
            try:
                destination.unlink()
            except FileNotFoundError:
                raise UpgradeError(
                    "rollback destination disappeared before removal"
                ) from None
            except OSError as error:
                raise UpgradeError(
                    "rollback cannot remove a recorded new artifact"
                ) from error


class ProductionPlanLoader:
    """Load only the fixed root-owned staged plan path selected by verified identifiers."""

    def __init__(self, filesystem: UpgradeFilesystem = PRODUCTION_FILESYSTEM) -> None:
        self._filesystem: UpgradeFilesystem = filesystem

    def __call__(self, plan_sha256: str, machine: str) -> bytes:
        try:
            require_digest(plan_sha256, "plan_sha256")
        except UpgradeRecordError as error:
            raise UpgradeError("plan digest is invalid") from error
        if machine not in {"main", "laptop"}:
            raise UpgradeError("plan machine is invalid")
        path = self._filesystem.plan_root / machine / plan_sha256 / "plan"
        try:
            return read_regular(
                path, maximum=16 * 1024, required_uid=self._filesystem.required_uid
            )
        except UpgradeRecordError as error:
            raise UpgradeError("fixed staged plan is unavailable or unsafe") from error


class UpgradeCoordinator:
    """Resume-safe transaction coordinator that never fabricates native authority."""

    def __init__(
        self,
        *,
        backend: UpgradeBackend | None = None,
        journal_store: UpgradeJournalStore | None = None,
        plan_loader: Callable[[str, str], bytes] | None = None,
        target_manifest_loader: Callable[[UpgradePlan, str], TargetManifest]
        | None = None,
        filesystem: UpgradeFilesystem = PRODUCTION_FILESYSTEM,
    ) -> None:
        self._filesystem: UpgradeFilesystem = filesystem
        self._backend: UpgradeBackend = (
            ProductionBackend(filesystem) if backend is None else backend
        )
        self._journals: UpgradeJournalStore = (
            UpgradeJournalStore() if journal_store is None else journal_store
        )
        self._plan_loader: Callable[[str, str], bytes] = (
            ProductionPlanLoader(filesystem) if plan_loader is None else plan_loader
        )
        self._target_manifest_loader: Callable[[UpgradePlan, str], TargetManifest] = (
            self._default_target_manifest_loader
            if target_manifest_loader is None
            else target_manifest_loader
        )

    def _default_target_manifest_loader(
        self, plan: UpgradePlan, plan_sha256: str
    ) -> TargetManifest:
        return _load_target_manifest(
            plan,
            plan_sha256,
            filesystem=self._filesystem,
            image_measurement=lambda path: _measure_profile_image(
                path, required_uid=self._filesystem.required_uid
            ),
        )

    def _load_plan(
        self, candidate_sha256: str, plan_sha256: str, machine: str
    ) -> UpgradePlan:
        try:
            require_digest(candidate_sha256, "candidate_sha256")
            require_digest(plan_sha256, "plan_sha256")
            encoded = self._plan_loader(plan_sha256, machine)
            if hashlib.sha256(encoded).hexdigest() != plan_sha256:
                raise UpgradeError("staged plan digest changed")
            plan = decode_plan(encoded)
        except UpgradeRecordError as error:
            raise UpgradeError("staged plan is invalid") from error
        if plan.candidate_sha256 != candidate_sha256:
            raise UpgradeError("candidate does not match the fixed plan")
        if plan.machine != machine:
            raise UpgradeError("machine does not match the fixed plan")
        self._target_manifest_loader(plan, plan_sha256)
        return plan

    def _verify_receipt(
        self,
        verified: VerifiedReceipt,
        plan: UpgradePlan,
        plan_sha256: str,
        *,
        operation: str,
    ) -> GuardReceipt:
        try:
            require_digest(verified.sha256, "receipt_sha256")
            verify_receipt_binding(verified.receipt, plan, plan_sha256)
        except UpgradeRecordError as error:
            raise UpgradeError("native receipt binding changed") from error
        if verified.receipt.operation != operation:
            raise UpgradeError("native receipt operation is wrong")
        return verified.receipt

    def _publish(self, journal: UpgradeJournal) -> UpgradeJournal:
        try:
            self._journals.publish(journal)
        except UpgradeJournalError as error:
            raise UpgradeError("journal publication failed") from error
        return journal

    def _load_or_create(self, plan: UpgradePlan, plan_sha256: str) -> UpgradeJournal:
        if self._journals.has_journal(plan_sha256):
            return self._journals.load(plan_sha256)
        transaction = self._journals.create(plan, plan_sha256)
        try:
            self._journals.publish(transaction)
        except UpgradeJournalError as publish_error:
            raise UpgradeError("journal cannot be created") from publish_error
        return transaction

    def _reconcile(
        self, journal: UpgradeJournal, plan: UpgradePlan, plan_sha256: str
    ) -> UpgradeJournal:
        verified = self._backend.reconcile(plan, plan_sha256)
        receipt = self._verify_receipt(
            verified,
            plan,
            plan_sha256,
            operation="reconcile",
        )
        if receipt.active_committed_jobs > 0:
            raise UpgradeError("live committed jobs block replacement")
        if receipt.reconciliation == "acknowledged":
            acknowledged = transition_journal(
                journal,
                UpgradePhase.ACKNOWLEDGED,
                native_acknowledged=True,
            )
            return self._publish(
                append_receipt(
                    acknowledged,
                    operation="reconcile",
                    after_epoch=receipt.after_epoch,
                    sha256=verified.sha256,
                )
            )
        if (
            receipt.reconciliation == "old_active"
            and journal.phase is UpgradePhase.PREPARED
        ):
            # Only the initial closure may follow a potentially open legacy runtime.
            # _run_forward must obtain fresh native closure before any publication.
            return journal
        if receipt.reconciliation not in {"old_closed", "prepared"}:
            raise UpgradeError("native reconciliation is not closed and unambiguous")
        return journal

    def _require_work_backend(self) -> UpgradeWorkBackend:
        if not isinstance(self._backend, UpgradeWorkBackend):
            raise UpgradeError(
                "artifact publication is not wired to a production installer backend"
            )
        return self._backend

    def _record_native(
        self,
        journal: UpgradeJournal,
        verified: VerifiedReceipt,
        plan: UpgradePlan,
        plan_sha256: str,
        operation: str,
    ) -> tuple[UpgradeJournal, GuardReceipt]:
        receipt = self._verify_receipt(verified, plan, plan_sha256, operation=operation)
        if receipt.active_committed_jobs != 0:
            raise UpgradeError("live committed jobs block replacement")
        return append_receipt(
            journal,
            operation=operation,
            after_epoch=receipt.after_epoch,
            sha256=verified.sha256,
        ), receipt

    def _confirm_closed(
        self, journal: UpgradeJournal, plan: UpgradePlan, plan_sha256: str
    ) -> UpgradeJournal:
        """Revalidate closed admission and select the native settlement branch."""
        journal, close_receipt = self._record_native(
            journal,
            self._backend.close(plan, plan_sha256),
            plan,
            plan_sha256,
            "close",
        )
        if journal.phase is UpgradePhase.PREPARED:
            journal = transition_journal(journal, UpgradePhase.ADMISSION_CLOSED)
        journal = self._publish(journal)
        if close_receipt.proof_kind == "legacy_closure":
            return self._publish(
                transition_journal(journal, UpgradePhase.LEGACY_RETIRED)
            )
        if close_receipt.proof_kind == "modern_settlement":
            return self._publish(
                transition_journal(journal, UpgradePhase.MODERN_SETTLED)
            )
        raise UpgradeError("close receipt lacks a supported native proof")

    def _record_backup_publications(
        self, journal: UpgradeJournal, plan: UpgradePlan, plan_sha256: str
    ) -> UpgradeJournal:
        inventory = _load_backup_inventory(self._filesystem, plan, plan_sha256)
        for entry in inventory:
            journal = append_publication(
                journal,
                role=entry.role,
                before_sha256=entry.sha256,
                after_sha256=entry.sha256,
                state="backed-up",
            )
            self._publish(journal)
        return journal

    def _record_install_publications(
        self, journal: UpgradeJournal, plan: UpgradePlan
    ) -> UpgradeJournal:
        previous: dict[str, PublicationEvent] = {}
        for event in journal.events:
            if isinstance(event, PublicationEvent):
                previous[event.role] = event
        for artifact in _candidate_artifacts(plan, filesystem=self._filesystem):
            prior = previous[artifact.role]
            if prior.state == "installed" and prior.after_sha256 == artifact.sha256:
                continue
            journal = append_publication(
                journal,
                role=artifact.role,
                before_sha256=prior.after_sha256,
                after_sha256=artifact.sha256,
                state="installed",
            )
            self._publish(journal)
        return journal

    def _record_fence_backups(
        self, journal: UpgradeJournal, plan_sha256: str
    ) -> UpgradeJournal:
        directory = self._filesystem.upgrade_root / plan_sha256 / "backups" / "fence"
        for role in _TARGET_DESTINATIONS:
            path = directory / role
            try:
                digest = _hash_backup_file(
                    path,
                    required_uid=self._filesystem.required_uid,
                    allowed_links=None if role == "policy_image" else frozenset({1}),
                )
            except UpgradeError as error:
                try:
                    path.lstat()
                except FileNotFoundError:
                    digest = None
                except OSError as inspection_error:
                    raise UpgradeError(
                        "fence backup cannot be inspected"
                    ) from inspection_error
                else:
                    raise error
            journal = append_publication(
                journal,
                role=role,
                before_sha256=digest,
                after_sha256=digest,
                state="backed-up",
            )
            self._publish(journal)
        return journal

    def _record_fence_regeneration(
        self, journal: UpgradeJournal, plan: UpgradePlan, plan_sha256: str
    ) -> UpgradeJournal:
        target = self._target_manifest_loader(plan, plan_sha256)
        previous: dict[str, str | None] = {}
        for event in journal.events:
            if isinstance(event, PublicationEvent):
                previous[event.role] = event.after_sha256
        for role, digest in target.artifacts:
            journal = append_publication(
                journal,
                role=role,
                before_sha256=previous[role],
                after_sha256=digest,
                state="fence-regenerated",
            )
            self._publish(journal)
        return journal

    def _reconcile_runtime_publications(
        self, journal: UpgradeJournal, plan: UpgradePlan
    ) -> UpgradeJournal:
        latest: dict[str, PublicationEvent] = {}
        for event in journal.events:
            if (
                isinstance(event, PublicationEvent)
                and event.role in RUNTIME_DESTINATIONS
            ):
                latest[event.role] = event
        candidate = {
            artifact.role: artifact
            for artifact in _candidate_artifacts(plan, filesystem=self._filesystem)
        }
        for role, event in latest.items():
            path = self._filesystem.path(RUNTIME_DESTINATIONS[role])
            if event.after_sha256 is None:
                try:
                    _read_runtime_artifact(
                        path,
                        candidate[role].sha256,
                        required_uid=self._filesystem.required_uid,
                    )
                except FileNotFoundError:
                    continue
                except UpgradeError as error:
                    raise UpgradeError(
                        "runtime publication has unknown bytes"
                    ) from error
                journal = append_publication(
                    journal,
                    role=role,
                    before_sha256=None,
                    after_sha256=candidate[role].sha256,
                    state="installed",
                )
                self._publish(journal)
            else:
                try:
                    _read_runtime_artifact(
                        path,
                        event.after_sha256,
                        required_uid=self._filesystem.required_uid,
                    )
                except FileNotFoundError, UpgradeError:
                    try:
                        _read_runtime_artifact(
                            path,
                            candidate[role].sha256,
                            required_uid=self._filesystem.required_uid,
                        )
                    except UpgradeError as error:
                        raise UpgradeError(
                            "runtime publication has unknown bytes"
                        ) from error
                    journal = append_publication(
                        journal,
                        role=role,
                        before_sha256=event.after_sha256,
                        after_sha256=candidate[role].sha256,
                        state="installed",
                    )
                    self._publish(journal)
        return journal

    def _record_rollback_publications(
        self, journal: UpgradeJournal, plan: UpgradePlan, plan_sha256: str
    ) -> UpgradeJournal:
        latest: dict[str, str | None] = {}
        for event in journal.events:
            if isinstance(event, PublicationEvent):
                latest[event.role] = event.after_sha256
        inventory = _load_backup_inventory(self._filesystem, plan, plan_sha256)
        for entry in inventory:
            # The backup inventory is the original state.  It is not recaptured after restore.
            if latest[entry.role] == entry.sha256:
                continue
            state = "restored" if entry.sha256 is not None else "removed"
            journal = append_publication(
                journal,
                role=entry.role,
                before_sha256=latest[entry.role],
                after_sha256=entry.sha256,
                state=state,
            )
            self._publish(journal)
        return journal

    def _durable_advanced_epoch(
        self, journal: UpgradeJournal, plan: UpgradePlan
    ) -> int:
        epoch = plan.old_epoch
        for event in journal.events:
            if isinstance(event, ReceiptEvent) and event.operation == "advance":
                if event.after_epoch != epoch + 1:
                    raise UpgradeError("durable native advance chain is invalid")
                epoch = event.after_epoch
        return epoch

    def _run_forward(
        self, journal: UpgradeJournal, plan: UpgradePlan, plan_sha256: str
    ) -> UpgradeJournal:
        if journal.phase is UpgradePhase.PREPARED:
            journal, _ = self._record_native(
                journal,
                self._backend.inspect(plan, plan_sha256),
                plan,
                plan_sha256,
                "inspect",
            )
            journal = self._publish(journal)
            journal = self._confirm_closed(journal, plan, plan_sha256)
        if journal.phase is UpgradePhase.ADMISSION_CLOSED:
            journal = self._confirm_closed(journal, plan, plan_sha256)
        if journal.phase in {UpgradePhase.LEGACY_RETIRED, UpgradePhase.MODERN_SETTLED}:
            epoch = self._durable_advanced_epoch(journal, plan)
            while epoch < plan.target_generation:
                journal, advanced = self._record_native(
                    journal,
                    self._backend.advance(plan, plan_sha256),
                    plan,
                    plan_sha256,
                    "advance",
                )
                if advanced.before_epoch != epoch or advanced.after_epoch != epoch + 1:
                    raise UpgradeError(
                        "native advance did not increment the expected epoch"
                    )
                epoch = advanced.after_epoch
                journal = self._publish(journal)
            if journal.phase is UpgradePhase.LEGACY_RETIRED:
                journal, _ = self._record_native(
                    journal,
                    self._backend.cold(plan, plan_sha256),
                    plan,
                    plan_sha256,
                    "cold",
                )
            else:
                journal, _ = self._record_native(
                    journal,
                    self._backend.retire(plan, plan_sha256),
                    plan,
                    plan_sha256,
                    "retire",
                )
            journal = self._publish(journal)
            work = self._require_work_backend()
            work.backup(plan, plan_sha256)
            journal = self._record_backup_publications(journal, plan, plan_sha256)
            journal = self._record_fence_backups(journal, plan_sha256)
            journal = self._publish(transition_journal(journal, UpgradePhase.BACKED_UP))
        else:
            work = self._require_work_backend()
        if journal.phase is UpgradePhase.BACKED_UP:
            journal = self._reconcile_runtime_publications(journal, plan)
            work.install_artifacts(plan, plan_sha256)
            journal = self._record_install_publications(journal, plan)
            journal = self._publish(
                transition_journal(journal, UpgradePhase.ARTIFACTS_INSTALLED)
            )
        if journal.phase is UpgradePhase.ARTIFACTS_INSTALLED:
            work.prepare_profile(plan, plan_sha256)
            journal = self._record_fence_regeneration(journal, plan, plan_sha256)
            journal = self._publish(
                transition_journal(journal, UpgradePhase.PROFILE_PREPARED)
            )
        if journal.phase is UpgradePhase.PROFILE_PREPARED:
            work.align_user(plan, plan_sha256)
            journal = self._publish(
                transition_journal(journal, UpgradePhase.USER_ALIGNED)
            )
        if journal.phase is UpgradePhase.USER_ALIGNED:
            journal, acknowledgement = self._record_native(
                journal,
                work.acknowledge(plan, plan_sha256),
                plan,
                plan_sha256,
                "reconcile",
            )
            if acknowledgement.reconciliation != "acknowledged":
                raise UpgradeError("fresh native admission acknowledgement is absent")
            journal = transition_journal(
                journal, UpgradePhase.ACKNOWLEDGED, native_acknowledged=True
            )
            journal = self._publish(journal)
        return journal

    def _require_no_interrupted_recovery(self) -> None:
        journal = self._filesystem.upgrade_root.parent / (
            "interrupted-authentication-recovery-v1"
        )
        try:
            journal.lstat()
        except FileNotFoundError:
            return
        except OSError as error:
            raise UpgradeError("offline recovery journal is unavailable") from error
        raise UpgradeError("offline authentication recovery is pending")

    def run(
        self, operation: str, candidate_sha256: str, plan_sha256: str, machine: str
    ) -> UpgradeJournal:
        """Run, resume, or explicitly rollback one fully bound upgrade transaction."""
        if operation not in _OPERATIONS:
            raise UpgradeError("upgrade operation is invalid")
        self._require_no_interrupted_recovery()
        plan = self._load_plan(candidate_sha256, plan_sha256, machine)
        try:
            with self._journals.lock(plan_sha256):
                self._require_no_interrupted_recovery()
                journal = self._load_or_create(plan, plan_sha256)
                if (
                    journal.machine != plan.machine
                    or journal.candidate_sha256 != plan.candidate_sha256
                    or journal.nonce != plan.nonce
                    or journal.backup_manifest_sha256 != plan.backup_manifest_sha256
                ):
                    raise UpgradeError("journal binding changed")
                journal = self._reconcile(journal, plan, plan_sha256)
                if journal.phase is UpgradePhase.ACKNOWLEDGED:
                    if operation == "rollback":
                        raise UpgradeError(
                            "native admission is acknowledged; automatic rollback is forbidden"
                        )
                    return journal
                if operation == "rollback":
                    work = self._require_work_backend()
                    journal, close_receipt = self._record_native(
                        journal,
                        self._backend.close(plan, plan_sha256),
                        plan,
                        plan_sha256,
                        "close",
                    )
                    if close_receipt.proof_kind not in {
                        "legacy_closure",
                        "modern_settlement",
                    }:
                        raise UpgradeError(
                            "rollback close receipt lacks a settlement proof"
                        )
                    work.rollback_artifacts(plan, plan_sha256)
                    journal = self._record_rollback_publications(
                        journal, plan, plan_sha256
                    )
                    # Fence-bound documents are never byte-restored.  Re-publish the
                    # current-or-higher prepared target while native admission remains closed.
                    work.prepare_profile(plan, plan_sha256)
                    journal = self._record_fence_regeneration(
                        journal, plan, plan_sha256
                    )
                    return self._publish(
                        transition_journal(
                            journal, UpgradePhase.ROLLED_BACK, allow_rollback=True
                        )
                    )
                return self._run_forward(journal, plan, plan_sha256)
        except UpgradeJournalError as error:
            raise UpgradeError("journal is unsafe") from error


def capture_inventory(candidate_sha256: str, machine: str) -> bytes:
    """Run the non-activating inventory capture used by ``upgrade-check``."""
    return _capture_inventory(candidate_sha256, machine)


def main(argv: Sequence[str] | None = None) -> int:
    """Run only the fixed root-upgrade command grammar from the isolated zipapp."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    try:
        if len(arguments) == 9 and arguments[0] == "upgrade-plan":
            prepared = prepare_upgrade_plan(
                arguments[1],
                arguments[2],
                reviewed_policy=ReviewedPolicyInputs(*arguments[3:6]),
                target_release=TargetUserRelease(arguments[6], arguments[7]),
                target_generation=parse_decimal(
                    arguments[8], "target_generation", minimum=1, maximum=MAX_EPOCH
                ),
            )
            print("plan_sha256=" + prepared.plan_sha256)
            return 0
        if len(arguments) == 3 and arguments[0] == "upgrade-check":
            inventory = capture_inventory(arguments[1], arguments[2])
            sys.stdout.buffer.write(inventory)
            return 0
        if len(arguments) == 4 and arguments[0] in _OPERATIONS:
            UpgradeCoordinator().run(
                arguments[0], arguments[1], arguments[2], arguments[3]
            )
            return 0
    except (
        UpgradeError,
        UpgradeRecordError,
        UpgradeJournalError,
        UpgradePlanError,
    ) as error:
        print(f"upgrade: {error}", file=sys.stderr)
        return 2
    print(
        "usage: upgrade.py upgrade-plan CANDIDATE_SHA256 MACHINE SOURCE_SHA256 REVIEW_SHA256 IMAGE_SHA256 USER_RELEASE USER_MANIFEST_SHA256 TARGET_GENERATION | "
        "upgrade.py upgrade-check CANDIDATE_SHA256 MACHINE | "
        "upgrade.py {upgrade,resume,rollback} CANDIDATE_SHA256 PLAN_SHA256 MACHINE",
        file=sys.stderr,
    )
    return 2

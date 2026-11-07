"""Prepare root-owned upgrade plans from fixed reviewed policy staging."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import struct
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol, TypeIs

from privilege.packaging.upgrade_records import (
    MAX_ADVANCES,
    MAX_EPOCH,
    TARGET_ARTIFACT_ROLES,
    UpgradePlan,
    UpgradeRecordError,
    capture_inventory,
    encode_plan,
    parse_decimal,
    require_digest,
    require_machine,
)

if TYPE_CHECKING:
    from collections.abc import Callable


_MAX_DOCUMENT_BYTES: Final = 1_000_000
_MAX_IMAGE_BYTES: Final = 64 * 1024 * 1024
_MAX_IMAGE_LINKS: Final = 64
_FS_IOC_MEASURE_VERITY: Final = 0xC0046686
_RECOVERY_POLICY_NAME: Final = "org.omarchy.privilege.recovery.policy"
_RELEASE_RE: Final = re.compile(r"[0-9a-f]{7,40}\Z")


class UpgradePlanError(RuntimeError):
    """A fixed upgrade plan cannot be prepared safely."""


@dataclass(frozen=True, slots=True)
class ReviewedPolicyInputs:
    """The frozen source, operator review, and fs-verity image to bind."""

    source_sha256: str
    review_sha256: str
    image_sha256: str


@dataclass(frozen=True, slots=True)
class TargetUserRelease:
    """The separately verified inactive user release selected by root."""

    release: str
    release_manifest_sha256: str


@dataclass(frozen=True, slots=True)
class RuntimeSnapshot:
    """Kernel observations which callers cannot construct in production."""

    boot_sha256: str
    old_epoch: int
    broker_pid: int
    broker_start: int
    seat_pid: int
    seat_start: int
    authority_pid: int
    authority_start: int
    authority_bus_owner: str
    authority_namespace_device: int
    authority_namespace_inode: int


@dataclass(frozen=True, slots=True)
class PolicyImageMeasurement:
    """A SHA-256 image digest paired with its kernel fs-verity digest."""

    image_sha256: str
    verity_sha256: str


@dataclass(frozen=True, slots=True)
class UpgradePlanFilesystem:
    """Fixed production paths with an explicit rooted test construction."""

    root: Path
    staging_root: Path
    plan_root: Path
    candidate_root: Path
    root_policy: Path
    public_enrollment: Path
    administrator_enrollment: Path
    seat_inbox_configuration: Path
    policy_image: Path
    profile_epoch: Path
    user_current: Path
    user_releases: Path
    required_uid: int

    @classmethod
    def for_test(cls, root: Path, *, uid: int) -> UpgradePlanFilesystem:
        """Return the test-only isolated filesystem context."""
        staging = root / "var/lib/omarchy-privilege-staging"
        return cls(
            root=root,
            staging_root=staging,
            plan_root=staging / "upgrades",
            candidate_root=staging,
            root_policy=root / "etc/omarchy-privilege/root-policy-v1.json",
            public_enrollment=root / "etc/omarchy-privilege/public-enrollment-v2.json",
            administrator_enrollment=root
            / "etc/omarchy-privilege/administrator-enrollment-v1",
            seat_inbox_configuration=root / "etc/omarchy-privilege/seat-inbox-v1.json",
            policy_image=root / "var/lib/omarchy-privilege/policy/profile.squashfs",
            profile_epoch=root / "var/lib/omarchy-privilege/profile-epoch",
            user_current=root / "home/ntw/.local/share/omarchy-auth-prompts/current",
            user_releases=root / "home/ntw/.local/share/omarchy-auth-prompts/releases",
            required_uid=uid,
        )


PRODUCTION_FILESYSTEM: Final = UpgradePlanFilesystem(
    root=Path("/"),
    staging_root=Path("/var/lib/omarchy-privilege-staging"),
    plan_root=Path("/var/lib/omarchy-privilege-staging/upgrades"),
    candidate_root=Path("/var/lib/omarchy-privilege-staging"),
    root_policy=Path("/etc/omarchy-privilege/root-policy-v1.json"),
    public_enrollment=Path("/etc/omarchy-privilege/public-enrollment-v2.json"),
    administrator_enrollment=Path("/etc/omarchy-privilege/administrator-enrollment-v1"),
    seat_inbox_configuration=Path("/etc/omarchy-privilege/seat-inbox-v1.json"),
    policy_image=Path("/var/lib/omarchy-privilege/policy/profile.squashfs"),
    profile_epoch=Path("/var/lib/omarchy-privilege/profile-epoch"),
    user_current=Path("/home/ntw/.local/share/omarchy-auth-prompts/current"),
    user_releases=Path("/home/ntw/.local/share/omarchy-auth-prompts/releases"),
    required_uid=0,
)


class PlanPreparationBackend(Protocol):
    """Production captures fixed kernel facts; tests inject only this boundary."""

    def observe_old_runtime(
        self, candidate_sha256: str, machine: str, filesystem: UpgradePlanFilesystem
    ) -> RuntimeSnapshot: ...

    def measure_policy_image(
        self, path: Path, *, required_uid: int
    ) -> PolicyImageMeasurement: ...


@dataclass(frozen=True, slots=True)
class PreparedUpgradePlan:
    """The durable plan and the root-owned directory named by its digest."""

    plan: UpgradePlan
    plan_sha256: str
    directory: Path


def _read_regular(path: Path, *, maximum: int, required_uid: int) -> bytes:
    try:
        before = path.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise UpgradePlanError("fixed root-owned input is unavailable") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != required_uid
            or stat.S_IMODE(opened.st_mode) & 0o022
            or (opened.st_dev, opened.st_ino, opened.st_size)
            != (before.st_dev, before.st_ino, before.st_size)
        ):
            raise UpgradePlanError("fixed root-owned input is unsafe")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        contents = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        len(contents) > maximum
        or after.st_size != len(contents)
        or (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size)
        != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_size)
    ):
        raise UpgradePlanError("fixed root-owned input changed while reading")
    return contents


def _json(contents: bytes, *, label: str) -> dict[str, object]:
    try:
        value: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpgradePlanError(f"{label} is invalid") from error
    if not _is_object(value):
        raise UpgradePlanError(f"{label} is invalid")
    return value


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_array(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _canonical_json(value: dict[str, object]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _candidate_recovery_policy(
    candidate_sha256: str, filesystem: UpgradePlanFilesystem
) -> bytes:
    candidate = filesystem.candidate_root / candidate_sha256
    manifest_bytes = _read_regular(
        candidate / "manifest.json",
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    if hashlib.sha256(manifest_bytes).hexdigest() != candidate_sha256:
        raise UpgradePlanError("candidate manifest digest changed")
    manifest = _json(manifest_bytes, label="candidate manifest")
    artifacts = manifest.get("artifacts")
    if not _is_object(artifacts):
        raise UpgradePlanError("candidate recovery policy is unavailable")
    artifact = artifacts.get("root_recovery_policy")
    if not _is_object(artifact):
        raise UpgradePlanError("candidate recovery policy is unavailable")
    relative = artifact.get("path")
    digest = artifact.get("sha256")
    if (
        not isinstance(relative, str)
        or not relative
        or Path(relative).is_absolute()
        or ".." in Path(relative).parts
        or not isinstance(digest, str)
    ):
        raise UpgradePlanError("candidate recovery policy is invalid")
    try:
        require_digest(digest, "candidate recovery policy sha256")
    except UpgradeRecordError as error:
        raise UpgradePlanError("candidate recovery policy is invalid") from error
    contents = _read_regular(
        candidate / relative,
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    if hashlib.sha256(contents).hexdigest() != digest:
        raise UpgradePlanError("candidate recovery policy digest changed")
    return contents


def _profile_directory(
    inputs: ReviewedPolicyInputs, filesystem: UpgradePlanFilesystem, machine: str
) -> Path:
    return (
        filesystem.staging_root
        / "profiles"
        / machine
        / f"{inputs.source_sha256}-{inputs.review_sha256}"
    )


def _validated_policy(
    inputs: ReviewedPolicyInputs,
    *,
    candidate_sha256: str,
    machine: str,
    filesystem: UpgradePlanFilesystem,
    measure_image: Callable[[Path], PolicyImageMeasurement],
) -> tuple[dict[str, object], bytes, bytes, bytes]:
    for label, digest in (
        ("reviewed policy source", inputs.source_sha256),
        ("operator-approved policy review", inputs.review_sha256),
        ("reviewed policy image", inputs.image_sha256),
    ):
        try:
            require_digest(digest, label)
        except UpgradeRecordError as error:
            raise UpgradePlanError(f"{label} is invalid") from error
    recovery = _candidate_recovery_policy(candidate_sha256, filesystem)
    frozen = filesystem.staging_root / "policy" / machine / inputs.source_sha256
    inventory_bytes = _read_regular(
        frozen / "inventory.json",
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    inventory = _json(inventory_bytes, label="reviewed policy source")
    records = inventory.get("files")
    try:
        recovery_text = recovery.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise UpgradePlanError("candidate recovery policy is not UTF-8") from error
    preview_recovery = _read_regular(
        frozen / "tree" / "6" / _RECOVERY_POLICY_NAME,
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    if (
        inventory.get("state") != "pending-review"
        or inventory.get("source_tree_sha256") != inputs.source_sha256
        or preview_recovery != recovery
        or not _is_array(records)
        or not any(
            _is_object(record)
            and record.get("path") == f"6/{_RECOVERY_POLICY_NAME}"
            and record.get("content") == recovery_text
            and record.get("sha256") == hashlib.sha256(recovery).hexdigest()
            for record in records
        )
    ):
        raise UpgradePlanError(
            "reviewed policy source omits the candidate recovery policy"
        )
    try:
        review = _read_regular(
            filesystem.staging_root
            / "policy-reviews"
            / machine
            / f"{inputs.review_sha256}.json",
            maximum=_MAX_DOCUMENT_BYTES,
            required_uid=filesystem.required_uid,
        )
    except UpgradePlanError as error:
        raise UpgradePlanError(
            "operator-approved policy review is unavailable"
        ) from error
    if hashlib.sha256(review).hexdigest() != inputs.review_sha256:
        raise UpgradePlanError("operator-approved policy review digest changed")
    review_object = _json(review, label="operator-approved policy review")
    if (
        set(review_object)
        != {
            "version",
            "inventory_sha256",
            "source_tree_sha256",
            "complete_dependency_review",
            "no_retained_authorization",
            "reviewed_mappings",
        }
        or review_object.get("version") != 1
        or review_object.get("source_tree_sha256") != inputs.source_sha256
        or review_object.get("inventory_sha256")
        != hashlib.sha256(inventory_bytes).hexdigest()
        or review_object.get("complete_dependency_review") is not True
        or review_object.get("no_retained_authorization") is not True
    ):
        raise UpgradePlanError(
            "operator-approved policy review does not bind the source"
        )
    mappings = _reviewed_mappings(review_object)
    profile_root = _profile_directory(inputs, filesystem, machine)
    enrollment = _read_regular(
        profile_root / "policy.enrollment",
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    profile_review = _read_regular(
        profile_root / "policy.review",
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    manifest_bytes = _read_regular(
        profile_root / "manifest.json",
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    manifest = _json(manifest_bytes, label="reviewed policy profile")
    profile = manifest.get("profile")
    profile_id = profile.get("profile_id") if _is_object(profile) else None
    if (
        profile_review != review
        or not _is_object(profile)
        or manifest.get("state") != "pending-activation"
        or manifest.get("source_tree_sha256") != inputs.source_sha256
        or manifest.get("review_sha256") != inputs.review_sha256
        or profile.get("profile") not in {"verified", "inspected"}
        or profile.get("source_tree_sha256") != inputs.source_sha256
        or profile.get("image_sha256") != inputs.image_sha256
        or not isinstance(profile_id, str)
        or len(profile_id) != 128
        or any(character not in "0123456789abcdef" for character in profile_id)
    ):
        raise UpgradePlanError("reviewed policy profile does not bind approved inputs")
    measurement = measure_image(profile_root / "policy.squashfs")
    if measurement.image_sha256 != inputs.image_sha256:
        raise UpgradePlanError(
            "reviewed policy image differs from its verified profile"
        )
    if (
        profile.get("verity_sha256") != measurement.verity_sha256
        or profile.get("profile_id")
        != measurement.image_sha256 + measurement.verity_sha256
    ):
        raise UpgradePlanError(
            "reviewed policy profile differs from kernel measurement"
        )
    expected_enrollment = (
        "version=1\nsource_tree_sha256="
        + inputs.source_sha256
        + "\nreview_evidence_sha256="
        + inputs.review_sha256
        + "\n"
        + "".join("mapping=" + "|".join(mapping) + "\n" for mapping in mappings)
    ).encode("utf-8")
    if enrollment != expected_enrollment:
        raise UpgradePlanError("reviewed policy enrollment does not bind the review")
    return profile, enrollment, review, manifest_bytes


def _reviewed_mappings(review: dict[str, object]) -> tuple[tuple[str, str, str], ...]:
    """Return the exact, canonical mappings approved in the review record."""
    raw_mappings = review.get("reviewed_mappings")
    if not _is_array(raw_mappings) or not raw_mappings:
        raise UpgradePlanError("operator-approved policy review mappings are invalid")
    mappings: list[tuple[str, str, str]] = []
    for mapping in raw_mappings:
        if not _is_object(mapping) or set(mapping) != {
            "executable_path",
            "action_id",
            "argv1",
        }:
            raise UpgradePlanError(
                "operator-approved policy review mappings are invalid"
            )
        executable = mapping.get("executable_path")
        action = mapping.get("action_id")
        argv1 = mapping.get("argv1")
        if (
            not isinstance(executable, str)
            or not Path(executable).is_absolute()
            or not isinstance(action, str)
            or action != "org.freedesktop.policykit.exec"
            or not isinstance(argv1, str)
            or not argv1
            or not executable.isprintable()
            or not argv1.isprintable()
            or "|" in executable
            or "|" in argv1
        ):
            raise UpgradePlanError(
                "operator-approved policy review mappings are invalid"
            )
        mappings.append((executable, action, argv1))
    mappings.sort()
    if len(mappings) != len({(executable, argv1) for executable, _, argv1 in mappings}):
        raise UpgradePlanError("operator-approved policy review mappings are invalid")
    return tuple(mappings)


def _derived_inbox(
    root: dict[str, object], public: dict[str, object], *, target_generation: int
) -> dict[str, object]:
    """Render only existing seat routes from the preserved policy documents."""
    local_machine = public.get("local_machine")
    raw_routes = public.get("routes")
    raw_keys = public.get("keys")
    raw_machines = public.get("machines")
    root_routes = root.get("routes")
    if not (
        isinstance(local_machine, str)
        and _is_array(raw_routes)
        and _is_array(raw_keys)
        and _is_array(raw_machines)
        and _is_array(root_routes)
    ):
        raise UpgradePlanError("legacy policy cannot derive seat inbox bindings")
    keys = {
        item.get("fingerprint"): item.get("public_key")
        for item in raw_keys
        if _is_object(item)
        and isinstance(item.get("fingerprint"), str)
        and isinstance(item.get("public_key"), str)
    }
    brokers = {
        item.get("id"): item.get("broker_public_key")
        for item in raw_machines
        if _is_object(item)
        and isinstance(item.get("id"), str)
        and isinstance(item.get("broker_public_key"), str)
    }
    root_by_id = {
        item.get("id"): item
        for item in root_routes
        if _is_object(item) and isinstance(item.get("id"), str)
    }
    routes: list[dict[str, object]] = []
    for public_route in raw_routes:
        if not _is_object(public_route) or public_route.get("seat") != local_machine:
            continue
        route_id = public_route.get("route_id")
        requester = public_route.get("requester")
        target = public_route.get("target")
        host = public_route.get("host")
        root_route = root_by_id.get(route_id)
        if not (
            isinstance(route_id, str)
            and isinstance(requester, str)
            and isinstance(target, str)
            and _is_object(host)
            and _is_object(root_route)
            and isinstance(root_route.get("selected_key"), str)
        ):
            raise UpgradePlanError("legacy policy cannot derive seat inbox bindings")
        selected = root_route["selected_key"]
        identity_files = host.get("identity_files")
        if (
            not isinstance(selected, str)
            or not _is_object(identity_files)
            or not isinstance(identity_files.get(selected), str)
            or not isinstance(keys.get(selected), str)
            or not isinstance(host.get("address"), str)
            or not isinstance(host.get("port"), int)
            or not isinstance(host.get("public_key"), str)
        ):
            raise UpgradePlanError("legacy policy cannot derive seat inbox bindings")
        try:
            broker_text = brokers.get(target)
            if not isinstance(broker_text, str):
                raise UpgradePlanError(
                    "legacy policy cannot derive seat inbox bindings"
                )
            broker = base64.b64decode(broker_text, validate=True).hex()
        except (KeyError, ValueError) as error:
            raise UpgradePlanError(
                "legacy policy cannot derive seat inbox bindings"
            ) from error
        identity = identity_files[selected]
        public_key = keys[selected]
        record_payload = {
            "route_id": route_id,
            "target": target,
            "fingerprint": selected,
            "host": {
                "id": target,
                "address": host["address"],
                "port": host["port"],
                "public_key": host["public_key"],
                "identity": identity,
                "identity_public_key": public_key,
                "identity_fingerprint": selected,
            },
            "broker": broker,
        }
        routes.append(
            {
                "route_id": route_id,
                "selected_key": selected,
                "generation": target_generation,
                "requester_broker": brokers.get(requester),
                "target_broker": brokers.get(target),
                "seat_broker": brokers.get(local_machine),
                "host": {
                    "id": target,
                    "address": host["address"],
                    "port": host["port"],
                    "public_key": host["public_key"],
                    "identity_file": identity,
                    "security_key_public": public_key,
                },
                "record_key": hashlib.sha256(
                    json.dumps(
                        record_payload, sort_keys=True, separators=(",", ":")
                    ).encode()
                ).hexdigest(),
            }
        )
    return {
        "version": 1,
        "runtime_base": "/run/user/1000/omarchy-auth-prompts/privilege-connection",
        "routes": routes,
    }


def _target_documents(
    *,
    old_root: bytes,
    old_public: bytes,
    old_inbox: bytes | None,
    administrator: bytes,
    profile: dict[str, object],
    enrollment: bytes,
    review: bytes,
    profile_manifest: bytes,
    image_sha256: str,
    boot_sha256: str,
    target_generation: int,
) -> dict[str, bytes]:
    root = _json(old_root, label="old root policy")
    public = _json(old_public, label="old public enrollment")
    inbox = (
        _json(old_inbox, label="old seat inbox configuration")
        if old_inbox is not None
        else _derived_inbox(root, public, target_generation=target_generation)
    )
    if not isinstance(profile.get("profile_id"), str):
        raise UpgradePlanError("reviewed policy profile is invalid")
    root["policy_generation"] = target_generation
    root["profile"] = profile["profile_id"]
    root["boot_identity"] = boot_sha256
    public["version"] = 3
    public["policy_generation"] = target_generation
    routes = inbox.get("routes")
    if not _is_array(routes) or not all(_is_object(route) for route in routes):
        raise UpgradePlanError("old seat inbox configuration is invalid")
    for route in routes:
        if not _is_object(route):
            raise UpgradePlanError("old seat inbox configuration is invalid")
        route["generation"] = target_generation
    return {
        "administrator_enrollment": administrator,
        "policy_enrollment": enrollment,
        "policy_image": image_sha256.encode("ascii"),
        "policy_manifest": profile_manifest,
        "policy_review": review,
        "public_enrollment": _canonical_json(public),
        "root_policy": _canonical_json(root),
        "seat_inbox_configuration": _canonical_json(inbox),
    }


def _target_manifest(
    machine: str,
    target_generation: int,
    artifacts: dict[str, bytes],
    *,
    image_sha256: str,
    user_release: str,
    user_release_manifest_sha256: str,
) -> bytes:
    digests = {
        role: image_sha256
        if role == "policy_image"
        else hashlib.sha256(data).hexdigest()
        for role, data in artifacts.items()
    }
    return (
        f"version=1\nmachine={machine}\ntarget_generation={target_generation}\n"
        + "".join(
            f"artifact={role}|{digests[role]}\n" for role in TARGET_ARTIFACT_ROLES
        )
        + f"user_release={user_release}\nuser_release_manifest_sha256={user_release_manifest_sha256}\n"
    ).encode("ascii")


def _verify_target_release(
    target_release: TargetUserRelease, filesystem: UpgradePlanFilesystem
) -> None:
    if _RELEASE_RE.fullmatch(target_release.release) is None:
        raise UpgradePlanError("target user release identifier is invalid")
    try:
        require_digest(
            target_release.release_manifest_sha256,
            "target user release manifest sha256",
        )
    except UpgradeRecordError as error:
        raise UpgradePlanError(
            "target user release manifest digest is invalid"
        ) from error
    release = filesystem.user_releases / target_release.release
    try:
        directory = release.lstat()
    except OSError as error:
        raise UpgradePlanError("target user release is unavailable") from error
    if release.is_symlink() or not stat.S_ISDIR(directory.st_mode):
        raise UpgradePlanError("target user release is unsafe")
    manifest = _read_untrusted_release_file(release / "RELEASE.json")
    if hashlib.sha256(manifest).hexdigest() != target_release.release_manifest_sha256:
        raise UpgradePlanError("target user release manifest digest changed")
    document = _json(manifest, label="target user release manifest")
    observed: dict[str, str] = {}
    for entry in release.rglob("*"):
        relative = entry.relative_to(release)
        if entry.is_symlink():
            raise UpgradePlanError("target user release contains a symbolic link")
        if entry.is_dir():
            continue
        if relative == Path("RELEASE.json"):
            continue
        if not entry.is_file():
            raise UpgradePlanError("target user release contains an unsafe entry")
        observed[str(relative)] = hashlib.sha256(
            _read_untrusted_release_file(entry)
        ).hexdigest()
    if document != observed:
        raise UpgradePlanError("target user release files differ from RELEASE.json")


def _read_untrusted_release_file(path: Path) -> bytes:
    try:
        before = path.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise UpgradePlanError("target user release file is unavailable") from error
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
        ) != (before.st_dev, before.st_ino, before.st_size):
            raise UpgradePlanError("target user release file is unsafe")
        chunks: list[bytes] = []
        remaining = _MAX_DOCUMENT_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        contents = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        len(contents) > _MAX_DOCUMENT_BYTES
        or after.st_size != len(contents)
        or (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size)
        != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_size)
    ):
        raise UpgradePlanError("target user release file changed while reading")
    return contents


def _synchronize_directory(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as error:
        raise UpgradePlanError(
            "private plan directory cannot be synchronized"
        ) from error
    try:
        os.fsync(descriptor)
    except OSError as error:
        raise UpgradePlanError(
            "private plan directory cannot be synchronized"
        ) from error
    finally:
        os.close(descriptor)


def _ensure_directory(path: Path, *, required_uid: int) -> None:
    created = False
    try:
        path.lstat()
    except FileNotFoundError:
        try:
            path.mkdir(mode=0o700)
        except OSError as error:
            raise UpgradePlanError("private plan directory is unavailable") from error
        created = True
    except OSError as error:
        raise UpgradePlanError("private plan directory is unavailable") from error
    try:
        metadata = path.lstat()
    except OSError as error:
        raise UpgradePlanError("private plan directory is unavailable") from error
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or path.is_symlink()
        or metadata.st_uid != required_uid
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise UpgradePlanError("private plan directory is unsafe")
    if created:
        _synchronize_directory(path.parent)


def _publish(path: Path, contents: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(16)}")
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
        _synchronize_directory(path.parent)
    except OSError as error:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise UpgradePlanError("plan publication failed") from error


def _link_image(source: Path, destination: Path, *, required_uid: int) -> None:
    try:
        metadata = source.lstat()
        if (
            source.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != required_uid
            or metadata.st_nlink >= _MAX_IMAGE_LINKS
        ):
            raise UpgradePlanError("reviewed policy image is unsafe")
        os.link(source, destination, follow_symlinks=False)
        _synchronize_directory(destination.parent)
    except OSError as error:
        raise UpgradePlanError(
            "reviewed policy image cannot preserve fs-verity"
        ) from error


def _proc_start(pid: int) -> int:
    try:
        tail = (
            (Path("/proc") / str(pid) / "stat")
            .read_text(encoding="ascii")
            .rsplit(") ", 1)[1]
        )
        start = int(tail.split()[19])
    except (IndexError, OSError, UnicodeDecodeError, ValueError) as error:
        raise UpgradePlanError("service process identity is unavailable") from error
    if start <= 0:
        raise UpgradePlanError("service process identity is invalid")
    return start


def _service_pid(unit: str) -> int:
    import subprocess

    try:
        completed = subprocess.run(
            ("/usr/bin/systemctl", "show", "--property=MainPID", "--value", unit),
            check=False,
            capture_output=True,
            env={},
            timeout=30,
        )
        value = completed.stdout.decode("ascii", "strict").strip()
    except (OSError, UnicodeDecodeError, subprocess.TimeoutExpired) as error:
        raise UpgradePlanError("fixed service identity is unavailable") from error
    if completed.returncode != 0 or not value.isdecimal() or len(value) > 10:
        raise UpgradePlanError("fixed service identity is invalid")
    pid = int(value)
    if pid < 0 or pid > 2_147_483_647:
        raise UpgradePlanError("fixed service identity is invalid")
    return pid


def _authority_snapshot(
    filesystem: UpgradePlanFilesystem,
) -> tuple[int, int, str, int, int]:
    record = filesystem.root / "run/omarchy-privilege/authority-instance-v1"
    try:
        contents = _read_regular(
            record, maximum=16 * 1024, required_uid=filesystem.required_uid
        )
    except UpgradePlanError:
        if not record.exists():
            return 0, 0, "-", 0, 0
        raise
    try:
        lines = contents.decode("ascii", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise UpgradePlanError("authority instance is invalid") from error
    names = (
        "version",
        "profile",
        "pid",
        "start",
        "mount_namespace",
        "bus_owner",
        "snapshot_sha256",
        "snapshot_verity_sha256",
        "snapshot_device",
        "snapshot_inode",
        "polkit_package",
        "authority_executable",
        "snapshot_image",
        "boot_sha256",
        "generation",
    )
    if len(lines) != len(names) or any(
        not line.startswith(name + "=") for line, name in zip(lines, names, strict=True)
    ):
        raise UpgradePlanError("authority instance is invalid")
    values = {
        name: line.removeprefix(name + "=")
        for name, line in zip(names, lines, strict=True)
    }
    try:
        pid = int(values["pid"])
        start = int(values["start"])
        namespace = int(values["mount_namespace"])
        namespace_stat = (Path("/proc") / str(pid) / "ns/mnt").stat()
    except (KeyError, OSError, ValueError) as error:
        raise UpgradePlanError("authority instance is invalid") from error
    if (
        pid <= 0
        or start <= 0
        or namespace <= 0
        or _proc_start(pid) != start
        or namespace_stat.st_ino != namespace
        or not values["bus_owner"].startswith(":")
    ):
        raise UpgradePlanError("authority instance is invalid")
    return pid, start, values["bus_owner"], namespace_stat.st_dev, namespace


@dataclass(frozen=True, slots=True)
class _ProductionBackend:
    def observe_old_runtime(
        self, candidate_sha256: str, machine: str, filesystem: UpgradePlanFilesystem
    ) -> RuntimeSnapshot:
        del candidate_sha256, machine
        if (
            os.getuid() != filesystem.required_uid
            or os.geteuid() != filesystem.required_uid
        ):
            raise UpgradePlanError(
                "upgrade plan preparation requires real and effective root"
            )
        try:
            boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
            epoch_text = (
                _read_regular(
                    filesystem.profile_epoch,
                    maximum=64,
                    required_uid=filesystem.required_uid,
                )
                .decode("ascii", "strict")
                .strip()
            )
            epoch = parse_decimal(
                epoch_text, "profile epoch", minimum=1, maximum=MAX_EPOCH
            )
        except (OSError, UnicodeDecodeError, UpgradeRecordError) as error:
            raise UpgradePlanError("old runtime fence is invalid") from error
        if len(boot) != 37 or not boot.endswith(b"\n"):
            raise UpgradePlanError("boot identity is invalid")
        broker = _service_pid("omarchy-privilege-broker.service")
        seat = _service_pid("omarchy-privilege-seat.service")
        authority_pid, authority_start, owner, namespace_device, namespace_inode = (
            _authority_snapshot(filesystem)
        )
        return RuntimeSnapshot(
            boot_sha256=hashlib.sha256(boot).hexdigest(),
            old_epoch=epoch,
            broker_pid=broker,
            broker_start=_proc_start(broker),
            seat_pid=seat,
            seat_start=0 if seat == 0 else _proc_start(seat),
            authority_pid=authority_pid,
            authority_start=authority_start,
            authority_bus_owner=owner,
            authority_namespace_device=namespace_device,
            authority_namespace_inode=namespace_inode,
        )

    def measure_policy_image(
        self, path: Path, *, required_uid: int
    ) -> PolicyImageMeasurement:
        try:
            before = path.lstat()
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as error:
            raise UpgradePlanError("policy image is unavailable") from error
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != required_uid
                or not 1 <= opened.st_nlink <= _MAX_IMAGE_LINKS
                or not 0 < opened.st_size <= _MAX_IMAGE_BYTES
                or (opened.st_dev, opened.st_ino, opened.st_size)
                != (before.st_dev, before.st_ino, before.st_size)
            ):
                raise UpgradePlanError("policy image is unsafe")
            digest = hashlib.sha256()
            while chunk := os.read(descriptor, 65_536):
                digest.update(chunk)
            measurement = bytearray(68)
            struct.pack_into("=HH", measurement, 0, 0, 64)
            fcntl.ioctl(descriptor, _FS_IOC_MEASURE_VERITY, measurement, True)
            if struct.unpack_from("=HH", measurement)[1] != 32:
                raise UpgradePlanError("policy fs-verity measurement is invalid")
            after = os.fstat(descriptor)
        except OSError as error:
            raise UpgradePlanError(
                "policy fs-verity measurement is unavailable"
            ) from error
        finally:
            os.close(descriptor)
        if (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size) != (
            opened.st_dev,
            opened.st_ino,
            opened.st_mtime_ns,
            opened.st_size,
        ):
            raise UpgradePlanError("policy image changed while measuring")
        return PolicyImageMeasurement(
            image_sha256=digest.hexdigest(), verity_sha256=measurement[4:36].hex()
        )


PRODUCTION_BACKEND: Final = _ProductionBackend()


def prepare_upgrade_plan(
    candidate_sha256: str,
    machine: str,
    *,
    reviewed_policy: ReviewedPolicyInputs,
    target_release: TargetUserRelease,
    target_generation: int,
    filesystem: UpgradePlanFilesystem = PRODUCTION_FILESYSTEM,
    backend: PlanPreparationBackend = PRODUCTION_BACKEND,
) -> PreparedUpgradePlan:
    """Publish one plan from fixed staged approval inputs without changing live policy."""
    try:
        require_digest(candidate_sha256, "candidate_sha256")
        require_machine(machine)
    except UpgradeRecordError as error:
        raise UpgradePlanError("candidate or machine is invalid") from error
    # The old runtime is observed before even opening the target policy preview.
    snapshot = backend.observe_old_runtime(candidate_sha256, machine, filesystem)
    old_root = _read_regular(
        filesystem.root_policy,
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    old_public = _read_regular(
        filesystem.public_enrollment,
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    administrator = _read_regular(
        filesystem.administrator_enrollment,
        maximum=_MAX_DOCUMENT_BYTES,
        required_uid=filesystem.required_uid,
    )
    try:
        old_inbox = _read_regular(
            filesystem.seat_inbox_configuration,
            maximum=_MAX_DOCUMENT_BYTES,
            required_uid=filesystem.required_uid,
        )
    except UpgradePlanError:
        try:
            filesystem.seat_inbox_configuration.lstat()
        except FileNotFoundError:
            old_inbox = None
        except OSError as error:
            raise UpgradePlanError(
                "old seat inbox configuration is unavailable"
            ) from error
        else:
            raise
    old_image_sha256 = backend.measure_policy_image(
        filesystem.policy_image, required_uid=filesystem.required_uid
    ).image_sha256
    inventory = capture_inventory(
        candidate_sha256,
        machine,
        root=filesystem.root,
        required_uid=filesystem.required_uid,
    )
    profile, enrollment, review, profile_manifest = _validated_policy(
        reviewed_policy,
        candidate_sha256=candidate_sha256,
        machine=machine,
        filesystem=filesystem,
        measure_image=lambda path: backend.measure_policy_image(
            path, required_uid=filesystem.required_uid
        ),
    )
    if (
        type(target_generation) is not int
        or target_generation <= snapshot.old_epoch
        or target_generation > min(MAX_EPOCH, snapshot.old_epoch + MAX_ADVANCES)
    ):
        raise UpgradePlanError("profile epoch cannot advance")
    target_artifacts = _target_documents(
        old_root=old_root,
        old_public=old_public,
        old_inbox=old_inbox,
        administrator=administrator,
        profile=profile,
        enrollment=enrollment,
        review=review,
        profile_manifest=profile_manifest,
        image_sha256=reviewed_policy.image_sha256,
        boot_sha256=snapshot.boot_sha256,
        target_generation=target_generation,
    )
    _verify_target_release(target_release, filesystem)
    target_manifest = _target_manifest(
        machine,
        target_generation,
        target_artifacts,
        image_sha256=reviewed_policy.image_sha256,
        user_release=target_release.release,
        user_release_manifest_sha256=target_release.release_manifest_sha256,
    )
    identity_manifest = (
        b"version=1\n"
        + b"administrator_enrollment_sha256="
        + hashlib.sha256(administrator).hexdigest().encode()
        + b"\nroot_policy_sha256="
        + hashlib.sha256(old_root).hexdigest().encode()
        + b"\npublic_enrollment_sha256="
        + hashlib.sha256(old_public).hexdigest().encode()
        + b"\nseat_inbox_configuration_sha256="
        + (
            hashlib.sha256(old_inbox).hexdigest().encode()
            if old_inbox is not None
            else b"-"
        )
        + b"\n"
    )
    inventory_sha256 = hashlib.sha256(inventory).hexdigest()
    plan = UpgradePlan(
        machine=machine,
        candidate_sha256=candidate_sha256,
        legacy_inventory_sha256=inventory_sha256,
        boot_sha256=snapshot.boot_sha256,
        nonce=secrets.token_hex(32),
        old_policy_sha256=hashlib.sha256(old_root).hexdigest(),
        old_public_sha256=hashlib.sha256(old_public).hexdigest(),
        old_profile_sha256=old_image_sha256,
        old_epoch=snapshot.old_epoch,
        target_generation=target_generation,
        identity_manifest_sha256=hashlib.sha256(identity_manifest).hexdigest(),
        backup_manifest_sha256=inventory_sha256,
        target_manifest_sha256=hashlib.sha256(target_manifest).hexdigest(),
        old_broker_pid=snapshot.broker_pid,
        old_broker_start=snapshot.broker_start,
        old_seat_pid=snapshot.seat_pid,
        old_seat_start=snapshot.seat_start,
        old_authority_pid=snapshot.authority_pid,
        old_authority_start=snapshot.authority_start,
        old_authority_bus_owner=snapshot.authority_bus_owner,
        old_authority_namespace_device=snapshot.authority_namespace_device,
        old_authority_namespace_inode=snapshot.authority_namespace_inode,
    )
    try:
        plan_bytes = encode_plan(plan)
    except UpgradeRecordError as error:
        raise UpgradePlanError("runtime observation is invalid") from error
    plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()
    _ensure_directory(filesystem.plan_root, required_uid=filesystem.required_uid)
    machine_directory = filesystem.plan_root / machine
    _ensure_directory(machine_directory, required_uid=filesystem.required_uid)
    directory = machine_directory / plan_sha256
    _ensure_directory(directory, required_uid=filesystem.required_uid)
    target = directory / "target"
    _ensure_directory(target, required_uid=filesystem.required_uid)
    _publish(directory / "plan", plan_bytes)
    _publish(directory / "inventory", inventory)
    _publish(directory / "identity-manifest", identity_manifest)
    _publish(target / "target-manifest.json", target_manifest)
    profile_root = _profile_directory(reviewed_policy, filesystem, machine)
    for role in TARGET_ARTIFACT_ROLES:
        if role == "policy_image":
            _link_image(
                profile_root / "policy.squashfs",
                target / role,
                required_uid=filesystem.required_uid,
            )
        else:
            _publish(target / role, target_artifacts[role])
    return PreparedUpgradePlan(plan, plan_sha256, directory)

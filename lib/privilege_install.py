"""Strict, inactive staging for the incomplete remote-privilege release bundle.

This module accepts only a self-consistent production bundle.  It deliberately
records the broker as unavailable: the staged files cannot enable privilege
routing, start a service, alter SSH, or change polkit.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, cast

if TYPE_CHECKING:
    from collections.abc import Mapping


_SHA256: Final = re.compile(r"[0-9a-f]{64}\Z")
_PUBLIC_KEY: Final = re.compile(r"(?:sk-)?ssh-ed25519(?:@openssh\.com)? [A-Za-z0-9+/]+={0,2}\Z")
_ARTIFACT_ROLES: Final = frozenset(
    {
        "helper_sign",
        "helper_verify",
        "helper_broker_sign",
        "helper_manifest",
        "protocol",
        "ui_manifest",
        "ui_shell",
        "ui_transport",
    }
)


class PrivilegeBundleError(ValueError):
    """A privilege bundle is incomplete, unsafe, or cannot remain inactive."""


@dataclass(frozen=True, slots=True)
class Artifact:
    """One closed-role file copied into an inactive release."""

    role: str
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class StagedPrivilegeBundle:
    """The copied bundle and its explicit unavailable state."""

    destination: Path
    selected_keys: Mapping[str, str]
    protocol_version: int


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise PrivilegeBundleError(f"duplicate JSON field: {key}")
        value[key] = item
    return value


def _json(path: Path) -> dict[str, object]:
    try:
        decoded: object = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PrivilegeBundleError(f"invalid bundle JSON: {path.name}") from error
    return _mapping(decoded, f"bundle JSON is not an object: {path.name}")


def _mapping(value: object, message: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise PrivilegeBundleError(message)
    untyped = cast("dict[object, object]", value)
    if any(not isinstance(key, str) for key in untyped):
        raise PrivilegeBundleError(message)
    return {key: item for key, item in untyped.items() if isinstance(key, str)}


def _safe_relative(value: object) -> str:
    if not isinstance(value, str) or not value or value.startswith("/") or "\0" in value:
        raise PrivilegeBundleError("bundle artifact path is invalid")
    path = Path(value)
    if path == Path() or ".." in path.parts:
        raise PrivilegeBundleError("bundle artifact path escapes its bundle")
    return value


def _safe_regular(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise PrivilegeBundleError(f"missing bundle artifact: {path}") from error
    if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) & 0o022:
        raise PrivilegeBundleError(f"unsafe bundle artifact: {path}")


def _safe_directory(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise PrivilegeBundleError(f"missing bundle directory: {path}") from error
    if not stat.S_ISDIR(details.st_mode) or stat.S_IMODE(details.st_mode) & 0o022:
        raise PrivilegeBundleError(f"unsafe bundle directory: {path}")


def _artifacts(value: object) -> tuple[Artifact, ...]:
    mapping = _mapping(value, "bundle does not have the exact required artifacts")
    if frozenset(mapping) != _ARTIFACT_ROLES:
        raise PrivilegeBundleError("bundle does not have the exact required artifacts")
    result: list[Artifact] = []
    seen_paths: set[str] = set()
    for role in sorted(_ARTIFACT_ROLES):
        entry = _mapping(mapping[role], f"invalid bundle artifact: {role}")
        if frozenset(entry) != frozenset({"path", "sha256"}):
            raise PrivilegeBundleError(f"invalid bundle artifact: {role}")
        path = _safe_relative(entry["path"])
        digest = entry["sha256"]
        if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None or path in seen_paths:
            raise PrivilegeBundleError(f"invalid bundle artifact: {role}")
        seen_paths.add(path)
        result.append(Artifact(role=role, path=path, sha256=digest))
    return tuple(result)


def _keys(value: object) -> dict[str, str]:
    mapping = _mapping(value, "bundle must bind exactly keys 0406 and 0407")
    if frozenset(mapping) != frozenset({"0406", "0407"}):
        raise PrivilegeBundleError("bundle must bind exactly keys 0406 and 0407")
    keys: dict[str, str] = {}
    for label in ("0406", "0407"):
        entry = _mapping(mapping[label], f"invalid selected key record: {label}")
        if frozenset(entry) != frozenset({"public_key", "sha256"}):
            raise PrivilegeBundleError(f"invalid selected key record: {label}")
        public_key, digest = entry["public_key"], entry["sha256"]
        if (
            not isinstance(public_key, str)
            or _PUBLIC_KEY.fullmatch(public_key) is None
            or not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
            or hashlib.sha256(public_key.encode()).hexdigest() != digest
        ):
            raise PrivilegeBundleError(f"selected key binding differs: {label}")
        keys[label] = public_key
    if keys["0406"] == keys["0407"]:
        raise PrivilegeBundleError("selected privilege keys must be distinct")
    return keys


def _check_semantic_artifacts(bundle: Path, artifacts: Mapping[str, Artifact]) -> None:
    helper = _json(bundle / artifacts["helper_manifest"].path)
    required_helper = {
        "schema": 1,
        "mode": "production",
        "proof_provider": False,
    }
    if any(helper.get(key) != expected for key, expected in required_helper.items()):
        raise PrivilegeBundleError("bundle contains a proof or non-production helper")
    protocol = _json(bundle / artifacts["protocol"].path)
    if protocol.get("version") != 1:
        raise PrivilegeBundleError("bundle protocol version differs")
    ui = _json(bundle / artifacts["ui_manifest"].path)
    if ui.get("schemaVersion") != 1 or ui.get("id") != "ntw.privilege-seat":
        raise PrivilegeBundleError("bundle UI manifest differs")


def _exact_bundle_files(bundle: Path, artifacts: tuple[Artifact, ...]) -> None:
    expected = {"manifest.json", *(artifact.path for artifact in artifacts)}
    observed: set[str] = set()
    for path in bundle.rglob("*"):
        relative = str(path.relative_to(bundle))
        if path.is_symlink():
            raise PrivilegeBundleError(f"unsafe bundle link: {relative}")
        if path.is_dir():
            _safe_directory(path)
            continue
        if not path.is_file():
            raise PrivilegeBundleError(f"unsafe bundle entry: {relative}")
        observed.add(relative)
    if observed != expected:
        raise PrivilegeBundleError("bundle has missing or extra files")


def stage_privilege_bundle(destination: Path, bundle: Path) -> StagedPrivilegeBundle:
    """Copy an exact, production-only bundle to a new inactive release directory.

    The source must explicitly declare the broker unavailable.  A future root
    installer may consume this staged record only after it supplies a reviewed
    root broker and its separate authority checks.
    """
    _safe_directory(bundle)
    manifest_path = bundle / "manifest.json"
    _safe_regular(manifest_path)
    manifest = _json(manifest_path)
    expected_fields = frozenset({
        "version", "state", "protocol_version", "proof_provider", "artifacts", "selected_keys",
    })
    if (
        frozenset(manifest) != expected_fields
        or manifest.get("version") != 1
        or manifest.get("state") != "inactive-unavailable"
        or manifest.get("protocol_version") != 1
        or manifest.get("proof_provider") is not False
    ):
        raise PrivilegeBundleError("bundle is not an inactive unavailable version-one bundle")
    artifact_list = _artifacts(manifest["artifacts"])
    artifacts = {artifact.role: artifact for artifact in artifact_list}
    keys = _keys(manifest["selected_keys"])
    _exact_bundle_files(bundle, artifact_list)
    for artifact in artifact_list:
        source = bundle / artifact.path
        _safe_regular(source)
        if _sha256(source) != artifact.sha256:
            raise PrivilegeBundleError(f"bundle artifact differs: {artifact.role}")
    _check_semantic_artifacts(bundle, artifacts)
    if destination.exists() or destination.is_symlink():
        raise PrivilegeBundleError("inactive privilege bundle destination already exists")
    destination.mkdir(mode=0o700, parents=True)
    try:
        for artifact in artifact_list:
            source = bundle / artifact.path
            target = destination / artifact.path
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(0o600)
            if _sha256(target) != artifact.sha256:
                raise PrivilegeBundleError(f"staged privilege artifact changed: {artifact.role}")
        copied_manifest = destination / "manifest.json"
        shutil.copyfile(manifest_path, copied_manifest)
        copied_manifest.chmod(0o600)
        if _sha256(copied_manifest) != _sha256(manifest_path):
            raise PrivilegeBundleError("staged privilege manifest changed")
    except BaseException:
        # Destination is created by this call and sits under an inactive release stage.
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return StagedPrivilegeBundle(destination=destination, selected_keys=keys, protocol_version=1)

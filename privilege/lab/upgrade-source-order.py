#!/usr/bin/env python3
"""Prove the recovery-policy source-order refusal inside the disposable guest."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, TypeIs

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


_STAGING = Path("/var/lib/omarchy-privilege-staging")
_RECOVERY_POLICY = Path(
    "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy"
)
_POLICY_NAME = _RECOVERY_POLICY.name
_PROFILE_EPOCH = Path("/var/lib/omarchy-privilege/profile-epoch")
_REPORT = Path("/run/upgrade-report.json")
_DMI_PRODUCT_NAME = Path("/sys/devices/virtual/dmi/id/product_name")
_DMI_PRODUCT_SERIAL = Path("/sys/devices/virtual/dmi/id/product_serial")
_HEX = frozenset("0123456789abcdef")
_MAX_FILE_BYTES = 1_000_000
_MAX_OUTPUT_BYTES = 1_000_000
_MAX_DMI_BYTES = 128
_GUEST_MARKER = b"omarchy-privilege-lab-v1"


class SourceOrderError(ValueError):
    """The disposable source-order proof could not establish its refusal."""


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in _HEX for character in value)


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SourceOrderError("JSON document has duplicate fields")
        result[key] = value
    return result


def _read_regular(path: Path, *, maximum: int = _MAX_FILE_BYTES) -> bytes:
    """Read bounded regular bytes without following the final path component."""
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_size > maximum:
            raise SourceOrderError("required regular file is unsafe")
        result = bytearray()
        while len(result) <= maximum:
            chunk = os.read(descriptor, min(65_536, maximum + 1 - len(result)))
            if not chunk:
                return bytes(result)
            result.extend(chunk)
        raise SourceOrderError("required regular file is oversized")
    finally:
        os.close(descriptor)


def _read_dmi_regular(path: Path, *, required_uid: int = 0) -> bytes:
    """Read a bounded DMI pseudo-file through one no-follow descriptor."""
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_uid != required_uid:
            raise SourceOrderError("required DMI file is unsafe")
        result = bytearray()
        while len(result) <= _MAX_DMI_BYTES:
            chunk = os.read(
                descriptor,
                min(65_536, _MAX_DMI_BYTES + 1 - len(result)),
            )
            if not chunk:
                return bytes(result)
            result.extend(chunk)
        raise SourceOrderError("required DMI file is oversized")
    finally:
        os.close(descriptor)


def _require_root_directory(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise SourceOrderError("required directory is unavailable") from error
    if (
        path.is_symlink()
        or not stat.S_ISDIR(details.st_mode)
        or details.st_uid != 0
        or stat.S_IMODE(details.st_mode) & 0o022
    ):
        raise SourceOrderError("required directory is unsafe")


def _guard_failure(stage: str) -> SourceOrderError:
    return SourceOrderError("source-order guard stage=" + stage)


def _guard_read(path: Path, stage: str) -> bytes:
    try:
        return _read_regular(path, maximum=128)
    except OSError, SourceOrderError:
        raise _guard_failure(stage) from None


def _guard_dmi_read(path: Path, stage: str) -> bytes:
    try:
        return _read_dmi_regular(path)
    except OSError, SourceOrderError:
        raise _guard_failure(stage) from None


def _is_guest_marker(value: bytes) -> bool:
    return value in {_GUEST_MARKER, _GUEST_MARKER + b"\n"}


def _require_guest_identity(reader: Callable[[Path, int], bytes]) -> None:
    try:
        product_name = reader(_DMI_PRODUCT_NAME, 128)
    except OSError, SourceOrderError:
        raise _guard_failure("dmi-product-name") from None
    if product_name != b"PrivilegeLab\n":
        raise _guard_failure("dmi-product-name")
    try:
        product_serial = reader(_DMI_PRODUCT_SERIAL, 128)
    except OSError, SourceOrderError:
        raise _guard_failure("dmi-product-serial") from None
    if product_serial != b"omarchy-privilege-lab-v1\n":
        raise _guard_failure("dmi-product-serial")


def _require_guest() -> None:
    if os.getuid() != 0 or os.geteuid() != 0:
        raise _guard_failure("uid")
    if not _is_guest_marker(
        _guard_read(Path("/etc/omarchy-privilege-lab-guest"), "guest-marker")
    ):
        raise _guard_failure("guest-marker")
    _require_guest_identity(
        lambda path, _maximum: _guard_dmi_read(
            path,
            "dmi-product-name" if path == _DMI_PRODUCT_NAME else "dmi-product-serial",
        )
    )
    prepared = Path("/var/lib/omarchy-privilege-lab-prepared")
    try:
        details = prepared.lstat()
    except OSError:
        raise _guard_failure("prepared-marker") from None
    if prepared.is_symlink() or not stat.S_ISREG(details.st_mode):
        raise _guard_failure("prepared-marker")
    try:
        if any(entry.name != "lo" for entry in Path("/sys/class/net").iterdir()):
            raise _guard_failure("network")
    except OSError:
        raise _guard_failure("network") from None
    try:
        if any(
            entry.name.startswith("usb")
            for entry in Path("/sys/bus/usb/devices").iterdir()
        ):
            raise _guard_failure("usb")
    except OSError:
        raise _guard_failure("usb") from None


def _document(contents: bytes) -> dict[str, object]:
    try:
        value: object = json.loads(contents, object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, SourceOrderError) as error:
        raise SourceOrderError("JSON document is invalid") from error
    if not _is_object(value):
        raise SourceOrderError("JSON document is invalid")
    return value


def _candidate_recovery_policy(candidate: str) -> bytes:
    root = _STAGING / candidate
    _require_root_directory(_STAGING)
    _require_root_directory(root)
    manifest = _read_regular(root / "manifest.json")
    if hashlib.sha256(manifest).hexdigest() != candidate:
        raise SourceOrderError("staged candidate manifest digest differs")
    artifacts = _document(manifest).get("artifacts")
    if not _is_object(artifacts):
        raise SourceOrderError("staged candidate artifacts are invalid")
    artifact = artifacts.get("root_recovery_policy")
    if not _is_object(artifact):
        raise SourceOrderError("staged candidate recovery policy is absent")
    path = artifact.get("path")
    digest = artifact.get("sha256")
    if (
        not isinstance(path, str)
        or path != "packaging/" + _POLICY_NAME
        or artifact.get("payload") != str(_RECOVERY_POLICY)
        or artifact.get("owner") != "root"
        or artifact.get("mode") != 0o644
        or not isinstance(digest, str)
        or not _is_sha256(digest)
    ):
        raise SourceOrderError("staged candidate recovery policy is invalid")
    contents = _read_regular(root / path)
    if hashlib.sha256(contents).hexdigest() != digest:
        raise SourceOrderError("staged candidate recovery policy digest differs")
    return contents


def _remove_matching_recovery_policy(expected: bytes) -> None:
    _require_root_directory(_RECOVERY_POLICY.parent)
    try:
        details = _RECOVERY_POLICY.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise SourceOrderError("installed recovery policy is unavailable") from error
    if (
        _RECOVERY_POLICY.is_symlink()
        or not stat.S_ISREG(details.st_mode)
        or details.st_uid != 0
        or stat.S_IMODE(details.st_mode) != 0o644
        or _read_regular(_RECOVERY_POLICY) != expected
    ):
        raise SourceOrderError("installed recovery policy does not match the candidate")
    try:
        _RECOVERY_POLICY.unlink()
        _fsync_directory(_RECOVERY_POLICY.parent)
    except OSError as error:
        raise SourceOrderError("installed recovery policy cannot be removed") from error


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _publish_recovery_policy(expected: bytes) -> None:
    _require_root_directory(_RECOVERY_POLICY.parent)
    descriptor = -1
    try:
        descriptor = os.open(
            _RECOVERY_POLICY,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o644,
        )
        offset = 0
        while offset < len(expected):
            offset += os.write(descriptor, expected[offset:])
        os.fchmod(descriptor, 0o644)
        os.fsync(descriptor)
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != 0
            or stat.S_IMODE(details.st_mode) != 0o644
        ):
            raise SourceOrderError("published recovery policy is unsafe")
    except OSError as error:
        raise SourceOrderError("recovery policy cannot be published") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    try:
        _fsync_directory(_RECOVERY_POLICY.parent)
    except OSError as error:
        raise SourceOrderError("recovery policy cannot be synchronized") from error


def _run(arguments: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = subprocess.run(
            arguments,
            check=False,
            env={},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SourceOrderError(
            "production source-order command is unavailable"
        ) from error
    if (
        len(completed.stdout) > _MAX_OUTPUT_BYTES
        or len(completed.stderr) > _MAX_OUTPUT_BYTES
    ):
        raise SourceOrderError(
            "production source-order command exceeded its output bound"
        )
    return completed


def _checked(arguments: Sequence[str], *, label: str) -> bytes:
    completed = _run(arguments)
    if completed.returncode != 0:
        raise SourceOrderError(label + " refused")
    return completed.stdout


def _inventory_source(contents: bytes) -> str:
    inventory = _document(contents)
    source = inventory.get("source_tree_sha256")
    if (
        set(inventory) != {"files", "source_tree_sha256", "state"}
        or inventory.get("state") != "pending-review"
        or not isinstance(source, str)
        or not _is_sha256(source)
    ):
        raise SourceOrderError("production policy inventory is invalid")
    return source


def _measure_sources(preparer: Path) -> str:
    output = _checked(
        (str(preparer), "measure-sources"), label="production source measurement"
    )
    prefix = b"source_tree_sha256="
    if (
        not output.startswith(prefix)
        or not output.endswith(b"\n")
        or len(output) != len(prefix) + 65
    ):
        raise SourceOrderError("production source measurement is invalid")
    source = output[len(prefix) : -1].decode("ascii", errors="strict")
    if not _is_sha256(source):
        raise SourceOrderError("production source measurement is invalid")
    return source


def _preservation_snapshot(fixture: Path) -> bytes:
    return _checked(
        ("/usr/bin/python3", "-B", "-I", str(fixture), "preservation-snapshot"),
        label="preservation snapshot",
    )


def _epoch() -> str:
    try:
        value = _read_regular(_PROFILE_EPOCH, maximum=128).decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise SourceOrderError("profile epoch is invalid") from error
    if re.fullmatch(r"[1-9][0-9]{0,18}", value) is None:
        raise SourceOrderError("profile epoch is invalid")
    return value


def _seed_sha256(seed: Path) -> str:
    digest = hashlib.sha256(
        _read_regular(seed / "direct-queued-seed.sha256")
    ).hexdigest()
    if not _is_sha256(digest):
        raise SourceOrderError("seed manifest digest is invalid")
    return digest


def _seed_pin(seed: Path, name: str) -> str:
    try:
        value = _read_regular(seed / name, maximum=128).decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise SourceOrderError("seed provenance pin is invalid") from error
    if not _is_sha256(value):
        raise SourceOrderError("seed provenance pin is invalid")
    return value


def _write_report(report: dict[str, object]) -> None:
    if _REPORT.exists() or _REPORT.is_symlink():
        raise SourceOrderError("source-order report destination exists")
    contents = (
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode("ascii")
        + b"\n"
    )
    descriptor = -1
    try:
        descriptor = os.open(
            _REPORT,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        offset = 0
        while offset < len(contents):
            offset += os.write(descriptor, contents[offset:])
        os.fsync(descriptor)
    except OSError as error:
        raise SourceOrderError("source-order report cannot be written") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    try:
        _fsync_directory(_REPORT.parent)
    except OSError as error:
        raise SourceOrderError("source-order report cannot be synchronized") from error


def run(candidate: str, seed: Path) -> None:
    """Run the refusal case after legacy enrollment in one disposable guest."""
    _require_guest()
    if not _is_sha256(candidate) or not seed.is_dir() or seed.is_symlink():
        raise SourceOrderError("source-order inputs are invalid")
    staged = _STAGING / candidate / "root"
    _require_root_directory(staged)
    fixture = seed / "upgrade-fixture.py"
    expected = _candidate_recovery_policy(candidate)
    _remove_matching_recovery_policy(expected)

    collector = staged / "prepare-policy.py"
    preview = _inventory_source(
        _checked(
            (
                "/usr/bin/python3",
                "-B",
                "-I",
                str(collector),
                "collect-preview",
                "--candidate-sha256",
                candidate,
                "--machine",
                "main",
            ),
            label="source preview collection",
        )
    )
    preview_policy = (
        _STAGING / "policy" / "main" / preview / "tree" / "6" / _POLICY_NAME
    )
    if _read_regular(preview_policy) != expected:
        raise SourceOrderError("source preview did not capture the recovery policy")

    captured = _inventory_source(
        _checked(
            (
                "/usr/bin/python3",
                "-B",
                "-I",
                str(collector),
                "collect",
                "--candidate-sha256",
                candidate,
                "--machine",
                "main",
            ),
            label="pre-publication source collection",
        )
    )
    review = _checked(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(fixture),
            "review-target",
            str(seed),
            captured,
        ),
        label="review target preparation",
    ).decode("ascii", errors="strict")
    match = re.fullmatch(r"([0-9a-f]{64})\n", review)
    if match is None:
        raise SourceOrderError("review target preparation returned an invalid digest")
    review_sha256 = match[1]
    _checked(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(staged / "build-policy-image.py"),
            "--candidate-sha256",
            candidate,
            "--source-sha256",
            captured,
            "--review-sha256",
            review_sha256,
            "--machine",
            "main",
        ),
        label="pre-publication policy profile build",
    )
    profile = _STAGING / "profiles" / "main" / (captured + "-" + review_sha256)
    image = profile / "policy.squashfs"
    enrollment = profile / "policy.enrollment"
    review_path = profile / "policy.review"
    before_epoch = _epoch()
    before_state = _preservation_snapshot(fixture)
    _publish_recovery_policy(expected)
    preparer = _STAGING / candidate / "native" / "policy-image-preparer"
    published = _measure_sources(preparer)
    if preview == captured or published != preview or published == captured:
        raise SourceOrderError(
            "source-order measurements do not establish the required drift"
        )
    prepared = _run(
        (str(preparer), "prepare", str(image), str(enrollment), str(review_path))
    )
    if (
        prepared.returncode == 0
        or prepared.stderr != b"refused: profile capture did not verify\n"
    ):
        raise SourceOrderError("changed source unexpectedly prepared a profile")
    after_epoch = _epoch()
    after_state = _preservation_snapshot(fixture)
    if after_epoch != before_epoch or after_state != before_state:
        raise SourceOrderError(
            "source-order refusal changed epoch, grants, or outcomes"
        )
    _write_report(
        {
            "version": 1,
            "case": "full-upgrade",
            "scenario": "source-order",
            "accepted": False,
            "source_manifest_sha256": _seed_pin(seed, "source-manifest-sha256"),
            "seed_manifest_sha256": _seed_sha256(seed),
            "candidate_sha256": candidate,
            "compatibility_profile_sha256": _seed_pin(seed, "approval-profile-sha256"),
            "preview_source_tree_sha256": preview,
            "captured_source_tree_sha256": captured,
            "published_source_tree_sha256": published,
            "preparer_refused": True,
            "profile_epoch_before": before_epoch,
            "profile_epoch_after": after_epoch,
            "preserved_state_sha256_before": hashlib.sha256(before_state).hexdigest(),
            "preserved_state_sha256_after": hashlib.sha256(after_state).hexdigest(),
        }
    )


def validate_report(
    path: Path, source: str, seed: str, candidate: str, approval: str
) -> None:
    """Validate only bounded report evidence before the host accepts collection."""
    if not all(_is_sha256(value) for value in (source, seed, candidate, approval)):
        raise SourceOrderError("expected report provenance is invalid")
    report = _document(_read_regular(path, maximum=256 * 1024))
    fixed: dict[str, object] = {
        "version": 1,
        "case": "full-upgrade",
        "scenario": "source-order",
        "accepted": False,
        "source_manifest_sha256": source,
        "seed_manifest_sha256": seed,
        "candidate_sha256": candidate,
        "compatibility_profile_sha256": approval,
        "preparer_refused": True,
    }
    expected = set(fixed) | {
        "preview_source_tree_sha256",
        "captured_source_tree_sha256",
        "published_source_tree_sha256",
        "profile_epoch_before",
        "profile_epoch_after",
        "preserved_state_sha256_before",
        "preserved_state_sha256_after",
    }
    if set(report) != expected or any(
        report.get(key) != value for key, value in fixed.items()
    ):
        raise SourceOrderError("source-order report binding differs")
    preview = report["preview_source_tree_sha256"]
    captured = report["captured_source_tree_sha256"]
    published = report["published_source_tree_sha256"]
    if (
        not isinstance(preview, str)
        or not isinstance(captured, str)
        or not isinstance(published, str)
        or not all(_is_sha256(value) for value in (preview, captured, published))
        or preview != published
        or preview == captured
    ):
        raise SourceOrderError("source-order report does not prove the changed source")
    before_epoch = report["profile_epoch_before"]
    after_epoch = report["profile_epoch_after"]
    if (
        not isinstance(before_epoch, str)
        or not isinstance(after_epoch, str)
        or re.fullmatch(r"[1-9][0-9]{0,18}", before_epoch) is None
        or before_epoch != after_epoch
    ):
        raise SourceOrderError("source-order report epoch changed")
    before_state = report["preserved_state_sha256_before"]
    after_state = report["preserved_state_sha256_after"]
    if (
        not isinstance(before_state, str)
        or not isinstance(after_state, str)
        or not _is_sha256(before_state)
        or before_state != after_state
    ):
        raise SourceOrderError("source-order report preserved state changed")


def main(arguments: Sequence[str] | None = None) -> int:
    """Dispatch the guest proof or host-side bounded report validator."""
    parser = argparse.ArgumentParser(prog="upgrade-source-order")
    commands = parser.add_subparsers(dest="command", required=True)
    guest = commands.add_parser("run")
    guest.add_argument("--candidate-sha256", required=True)
    guest.add_argument("--seed", type=Path, required=True)
    validator = commands.add_parser("validate-report")
    validator.add_argument("report", type=Path)
    validator.add_argument("source_manifest_sha256")
    validator.add_argument("seed_manifest_sha256")
    validator.add_argument("candidate_sha256")
    validator.add_argument("compatibility_profile_sha256")
    parsed = parser.parse_args(arguments)
    try:
        if parsed.command == "run":
            run(parsed.candidate_sha256, parsed.seed)
        else:
            validate_report(
                parsed.report,
                parsed.source_manifest_sha256,
                parsed.seed_manifest_sha256,
                parsed.candidate_sha256,
                parsed.compatibility_profile_sha256,
            )
    except (OSError, SourceOrderError) as error:
        print("upgrade-source-order: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

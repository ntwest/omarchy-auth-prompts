#!/usr/bin/env python3
"""Guest-only, DMI-guarded initial-enrollment fixture construction.

The fixture has no host-side entrypoint.  It creates only disposable software
broker keys and opaque nonresident SK handles after proving it runs as root in
the dedicated QEMU guest.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    from privilege_enrollment_builder import EnrollmentBundle


_STAGING = Path("/var/lib/omarchy-privilege-staging")
_KEY_APPLICATION = b"ssh:ntw"
_SK_TYPE = b"sk-ssh-ed25519@openssh.com"
_ED25519_TYPE = b"ssh-ed25519"


def _require_lab_guest() -> None:
    if (
        os.getuid() != 0
        or os.geteuid() != 0
        or Path("/etc/omarchy-privilege-lab-guest").read_text(encoding="ascii").strip()
        != "omarchy-privilege-lab-v1"
        or Path("/sys/class/dmi/id/product_name").read_text(encoding="ascii").strip()
        != "PrivilegeLab"
        or Path("/sys/class/dmi/id/product_serial").read_text(encoding="ascii").strip()
        != "omarchy-privilege-lab-v1"
    ):
        raise SystemExit("guest fixture refuses outside the guarded disposable guest")


def _sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _string(contents: bytes) -> bytes:
    return len(contents).to_bytes(4, "big") + contents


def _public_key_blob(path: Path) -> bytes:
    fields = path.read_text(encoding="ascii").split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("software broker public key is invalid")
    return base64.b64decode(fields[1], validate=True)


def _software_key(path: Path) -> bytes:
    completed = subprocess.run(
        (
            "/usr/bin/ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "",
            "-f",
            str(path),
        ),
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
    )
    if completed.returncode != 0:
        raise ValueError("software broker key generation failed")
    path.chmod(0o600)
    return _public_key_blob(path.with_suffix(path.suffix + ".pub"))


def _derived_public(path: Path) -> str:
    completed = subprocess.run(
        ("/usr/bin/ssh-keygen", "-y", "-f", str(path)),
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={},
    )
    if completed.returncode != 0 or not completed.stdout.endswith(b"\n"):
        raise ValueError("fixture key cannot derive a public key")
    try:
        return completed.stdout.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as error:
        raise ValueError("fixture key public output is not ASCII") from error


def _owner_public(seed: int) -> tuple[str, str, bytes]:
    raw = _string(_SK_TYPE) + _string(bytes((seed,)) * 32) + _string(_KEY_APPLICATION)
    public = f"{_SK_TYPE.decode('ascii')} {base64.b64encode(raw).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public, fingerprint, raw


def _owner_handle(path: Path, *, seed: int, public: bytes) -> None:
    """Write an unencrypted SK key whose stored public part needs no authenticator."""
    check = secrets.token_bytes(4)
    private = b"".join(
        (
            check,
            check,
            _string(_SK_TYPE),
            _string(bytes((seed,)) * 32),
            _string(_KEY_APPLICATION),
            b"\x00",
            _string(b"omarchy-lab-nonresident-handle-" + bytes((seed,)) * 16),
            _string(b""),
            _string(b""),
        )
    )
    padding = bytes(range(1, 1 + (-len(private) % 8)))
    contents = b"".join(
        (
            b"openssh-key-v1\0",
            _string(b"none"),
            _string(b"none"),
            _string(b""),
            (1).to_bytes(4, "big"),
            _string(public),
            _string(private + padding),
        )
    )
    path.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + base64.b64encode(contents).decode("ascii")
        + "\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="ascii",
    )
    path.chmod(0o600)


def _is_document_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _document_object(value: object) -> dict[str, object]:
    if not _is_document_object(value):
        raise ValueError("pending profile manifest is invalid")
    return value


def _profile_facts(path: Path) -> tuple[bytes, str, str]:
    document: object = json.loads(path.read_text(encoding="utf-8"))
    outer = _document_object(document)
    profile = _document_object(outer.get("profile"))
    profile_id = profile.get("profile_id")
    source = outer.get("source_tree_sha256")
    review = outer.get("review_sha256")
    if (
        not isinstance(profile_id, str)
        or len(profile_id) != 128
        or not isinstance(source, str)
        or len(source) != 64
        or not isinstance(review, str)
        or len(review) != 64
    ):
        raise ValueError("pending profile facts are invalid")
    return bytes.fromhex(profile_id), source, review


def materialize(*, candidate_sha256: str, profile_directory: Path) -> str:
    """Write one pinned main enrollment plan beneath the private guest staging root."""
    _require_lab_guest()
    sys.path.insert(0, str(_STAGING / candidate_sha256 / "user/lib"))
    from privilege_enrollment_builder import (
        EnrollmentRenderRequest,
        MachinePublicFacts,
        OwnerSecurityKey,
        RouteDefinition,
        VerifiedProfile,
        render_enrollment,
    )

    profile_id, source, review = _profile_facts(profile_directory / "manifest.json")
    fixture = _STAGING / "enrollment-fixture"
    fixture.mkdir(mode=0o700, exist_ok=False)
    main_private = fixture / "main-broker"
    laptop_private = fixture / "laptop-broker"
    main_public = _software_key(main_private)
    laptop_public = _software_key(laptop_private)
    public_0406, fingerprint_0406, raw_0406 = _owner_public(6)
    public_0407, fingerprint_0407, raw_0407 = _owner_public(7)
    handle_0406 = fixture / "owner-0406"
    handle_0407 = fixture / "owner-0407"
    _owner_handle(handle_0406, seed=6, public=raw_0406)
    _owner_handle(handle_0407, seed=7, public=raw_0407)
    if _derived_public(main_private) != "ssh-ed25519 " + base64.b64encode(main_public).decode("ascii"):
        raise ValueError("fixture broker key does not match its public pin")
    if _derived_public(handle_0406) != public_0406:
        raise ValueError("fixture 0406 handle does not match its public pin")
    if _derived_public(handle_0407) != public_0407:
        raise ValueError("fixture 0407 handle does not match its public pin")
    boot = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).digest()
    bundle: EnrollmentBundle = render_enrollment(
        EnrollmentRenderRequest(
            local_machine="main",
            machines=(
                MachinePublicFacts("main", "omarchy-main", main_public),
                MachinePublicFacts("laptop", "omarchy-legion-laptop", laptop_public),
            ),
            owner_keys=(
                OwnerSecurityKey("0406", public_0406, fingerprint_0406),
                OwnerSecurityKey("0407", public_0407, fingerprint_0407),
            ),
            routes=(
                RouteDefinition(
                    requester="main",
                    target="main",
                    seat="laptop",
                    address="127.0.0.1",
                    port=22,
                    server_host_public_key="ssh-ed25519 "
                    + base64.b64encode(
                        _string(_ED25519_TYPE) + _string(bytes((91,)) * 32)
                    ).decode("ascii"),
                    identity_file_0406="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
                    identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
                ),
            ),
            profile=VerifiedProfile(profile_id=profile_id, boot_sha256=boot, generation=1),
        )
    )
    inputs = {
        "public-enrollment-v2.json": bundle.public_enrollment.contents,
        "administrator-enrollment-v1": bundle.administrator_enrollment.contents,
        "root-policy-v1.json": bundle.root_policy.contents,
        "seat-inbox-v1.json": bundle.seat_inbox_configuration.contents,
        "owner-0406": handle_0406.read_bytes(),
        "owner-0407": handle_0407.read_bytes(),
    }
    bootstrap = _STAGING / "bootstrap/main/broker_ed25519"
    bootstrap.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    main_private.rename(bootstrap)
    bootstrap.chmod(0o600)
    plan = {
        "version": 1,
        "operation": "initial-enrollment",
        "candidate_sha256": candidate_sha256,
        "profile_source_sha256": source,
        "profile_review_sha256": review,
        "public_enrollment_sha256": _sha256(inputs["public-enrollment-v2.json"]),
        "administrator_enrollment_sha256": _sha256(inputs["administrator-enrollment-v1"]),
        "root_policy_sha256": _sha256(inputs["root-policy-v1.json"]),
        "seat_inbox_configuration_sha256": _sha256(inputs["seat-inbox-v1.json"]),
        "bootstrap_private_key_sha256": _sha256(bootstrap.read_bytes()),
        "owner_handles": {
            "0406": _sha256(inputs["owner-0406"]),
            "0407": _sha256(inputs["owner-0407"]),
        },
    }
    plan_bytes = json.dumps(plan, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
    plan_sha256 = _sha256(plan_bytes)
    directory = _STAGING / "enrollment/main" / plan_sha256
    directory.mkdir(mode=0o700, parents=True)
    for name, contents in inputs.items():
        output = directory / name
        output.write_bytes(contents)
        output.chmod(0o600)
    (directory / "plan.json").write_bytes(plan_bytes)
    (directory / "plan.json").chmod(0o600)
    if stat.S_IMODE(bootstrap.stat().st_mode) != 0o600:
        raise ValueError("software broker key is not private")
    return plan_sha256


def main() -> int:
    if len(sys.argv) != 3:
        return 64
    try:
        print(materialize(candidate_sha256=sys.argv[1], profile_directory=Path(sys.argv[2])))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"install-enroll-fixture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Guarded enrollment fixture whose sole route makes the local main host a seat."""

from __future__ import annotations

import base64
import hashlib
import json
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).parent))
import install_enroll_fixture as enroll_fixture

if TYPE_CHECKING:
    from privilege_enrollment_builder import EnrollmentBundle


_STAGING = Path("/var/lib/omarchy-privilege-staging")


def materialize(*, candidate_sha256: str, profile_directory: Path) -> str:
    """Render an initial-enrollment plan with only laptop/laptop/main local route."""
    enroll_fixture._require_lab_guest()
    sys.path.insert(0, str(_STAGING / candidate_sha256 / "user/lib"))
    from privilege_enrollment_builder import (
        EnrollmentRenderRequest,
        MachinePublicFacts,
        OwnerSecurityKey,
        RouteDefinition,
        VerifiedProfile,
        render_enrollment,
    )

    profile_id, source, review = enroll_fixture._profile_facts(
        profile_directory / "manifest.json"
    )
    fixture = _STAGING / "activation-fixture"
    fixture.mkdir(mode=0o700, exist_ok=False)
    main_private = fixture / "main-broker"
    laptop_private = fixture / "laptop-broker"
    main_public = enroll_fixture._software_key(main_private)
    laptop_public = enroll_fixture._software_key(laptop_private)
    public_0406, fingerprint_0406, raw_0406 = enroll_fixture._owner_public(6)
    public_0407, fingerprint_0407, raw_0407 = enroll_fixture._owner_public(7)
    handle_0406 = fixture / "owner-0406"
    handle_0407 = fixture / "owner-0407"
    enroll_fixture._owner_handle(handle_0406, seed=6, public=raw_0406)
    enroll_fixture._owner_handle(handle_0407, seed=7, public=raw_0407)
    if enroll_fixture._derived_public(main_private) != "ssh-ed25519 " + base64.b64encode(main_public).decode("ascii"):
        raise ValueError("fixture broker key does not match its public pin")
    if enroll_fixture._derived_public(handle_0406) != public_0406:
        raise ValueError("fixture 0406 handle does not match its public pin")
    if enroll_fixture._derived_public(handle_0407) != public_0407:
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
                    requester="laptop",
                    target="laptop",
                    seat="main",
                    address="127.0.0.1",
                    port=22,
                    server_host_public_key="ssh-ed25519 "
                    + base64.b64encode(
                        enroll_fixture._string(enroll_fixture._ED25519_TYPE)
                        + enroll_fixture._string(bytes((91,)) * 32)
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
        "public_enrollment_sha256": enroll_fixture._sha256(inputs["public-enrollment-v2.json"]),
        "administrator_enrollment_sha256": enroll_fixture._sha256(inputs["administrator-enrollment-v1"]),
        "root_policy_sha256": enroll_fixture._sha256(inputs["root-policy-v1.json"]),
        "bootstrap_private_key_sha256": enroll_fixture._sha256(bootstrap.read_bytes()),
        "owner_handles": {
            "0406": enroll_fixture._sha256(inputs["owner-0406"]),
            "0407": enroll_fixture._sha256(inputs["owner-0407"]),
        },
    }
    plan_bytes = json.dumps(plan, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
    plan_sha256 = enroll_fixture._sha256(plan_bytes)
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
    """Materialize one guarded plan from the command-line candidate and profile."""
    if len(sys.argv) != 3:
        return 64
    try:
        print(materialize(candidate_sha256=sys.argv[1], profile_directory=Path(sys.argv[2])))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"install-activate-fixture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

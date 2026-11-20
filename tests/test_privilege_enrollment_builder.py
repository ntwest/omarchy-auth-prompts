"""Pure rendering contracts for public and root privilege enrollment inputs."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path

import privilege_enrollment as enrollment
import pytest
from privilege_enrollment_builder import (
    EnrollmentRenderError,
    EnrollmentRenderRequest,
    MachinePublicFacts,
    OwnerSecurityKey,
    RouteDefinition,
    VerifiedProfile,
    render_enrollment,
)

_PUBLIC_0406 = (
    "sk-ssh-ed25519@openssh.com "
    "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLXAAAAB3NzaDpudHc="
)
_PUBLIC_0407 = (
    "sk-ssh-ed25519@openssh.com "
    "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICOLfb8sDuYqE/H0ERmDpaRCLkGql1pgt1OEtSS/LEV9AAAAB3NzaDpudHc="
)
_FINGERPRINT_0406 = "SHA256:v+/v9gjS6ojgZdvD/fMO6HsSeo0zeiCJMvLKPseVetA"
_FINGERPRINT_0407 = "SHA256:Zu4xqFPW8D4nZh+bDX30Jvh7zZHDeGxiX3E9EQwRScw"


def _ed25519_wire(seed: int) -> bytes:
    return b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes((seed,)) * 32


def _ed25519_public(seed: int) -> str:
    return "ssh-ed25519 " + base64.b64encode(_ed25519_wire(seed)).decode("ascii")


def _security_key(seed: int) -> tuple[str, str]:
    key_type = b"sk-ssh-ed25519@openssh.com"
    raw = b"".join(
        (
            len(key_type).to_bytes(4, "big"),
            key_type,
            (32).to_bytes(4, "big"),
            bytes((seed,)) * 32,
            (7).to_bytes(4, "big"),
            b"ssh:ntw",
        )
    )
    public_key = f"{key_type.decode('ascii')} {base64.b64encode(raw).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public_key, fingerprint


def enrollment_request() -> EnrollmentRenderRequest:
    return EnrollmentRenderRequest(
        local_machine="laptop",
        machines=(
            MachinePublicFacts("main", "omarchy-main", _ed25519_wire(1)),
            MachinePublicFacts("laptop", "omarchy-legion-laptop", _ed25519_wire(2)),
        ),
        owner_keys=(
            OwnerSecurityKey("0406", _PUBLIC_0406, _FINGERPRINT_0406),
            OwnerSecurityKey("0407", _PUBLIC_0407, _FINGERPRINT_0407),
        ),
        routes=(
            RouteDefinition(
                requester="main",
                target="main",
                seat="laptop",
                address="100.64.0.10",
                port=22,
                server_host_public_key=_ed25519_public(91),
                identity_file_0406="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
                identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
            ),
        ),
        profile=VerifiedProfile(
            profile_id=bytes(range(64)),
            boot_sha256=bytes(range(32)),
            generation=7,
        ),
    )


def _write_root_fixture(path: Path, contents: bytes) -> None:
    path.write_bytes(contents)
    path.chmod(0o600)


def test_root_inbox_mapping_matches_checked_connection_record_keys(
    tmp_path: Path,
) -> None:
    from privilege_connection import connection_record_key
    from privilege_transport import PrivateRoutePlan

    request = enrollment_request()
    bundle = render_enrollment(request)
    path = tmp_path / "enrollment.json"
    _write_root_fixture(path, bundle.public_enrollment.contents)
    loaded = enrollment.load_root_owned(path, owner_uid=os.getuid())
    mapping = json.loads(bundle.seat_inbox_configuration.contents)

    assert list(mapping) == ["version", "runtime_base", "routes"]
    assert mapping["version"] == 1
    assert (
        mapping["runtime_base"]
        == "/run/user/1000/omarchy-auth-prompts/privilege-connection"
    )
    assert len(mapping["routes"]) == 2
    for entry, key_label in zip(mapping["routes"], ("0406", "0407"), strict=True):
        selected = loaded.select_by_key_label(
            requester="main", target="main", seat="laptop", key_label=key_label
        )
        assert entry["route_id"] == selected.route_id.hex()
        assert entry["selected_key"] == selected.key.fingerprint
        assert entry["generation"] == request.profile.generation
        assert entry["record_key"] == connection_record_key(
            PrivateRoutePlan.from_selected_route(selected)
        )
        assert entry["host"]["public_key"] == selected.host.public_key
        assert entry["host"]["id"] == selected.host.host_id
        assert entry["host"]["identity_file"] == str(selected.host.identity_file)
        assert entry["host"]["security_key_public"] == selected.host.identity_public_key
        assert entry["seat_broker"] == base64.b64encode(
            selected.seat.broker_public_key.value
        ).decode("ascii")


def test_root_inbox_mapping_omits_routes_for_other_seats() -> None:
    request = replace(enrollment_request(), local_machine="main")

    mapping = json.loads(render_enrollment(request).seat_inbox_configuration.contents)

    assert mapping["routes"] == []


def test_rendered_two_machine_subset_uses_the_existing_v2_public_loader(
    tmp_path: Path,
) -> None:
    """Removing canonical public enrollment fields must make this behavior fail."""
    bundle = render_enrollment(enrollment_request())
    path = tmp_path / "public-enrollment-v2.json"
    _write_root_fixture(path, bundle.public_enrollment.contents)

    loaded = enrollment.load_root_owned(path, owner_uid=os.getuid())
    selected = loaded.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0407"
    )

    public_document = json.loads(bundle.public_enrollment.contents)
    root_document = json.loads(bundle.root_policy.contents)
    public_brokers = {
        machine["id"]: machine["broker_public_key"]
        for machine in public_document["machines"]
    }
    root_route = root_document["routes"][0]
    assert loaded.local_machine == "laptop"
    assert selected.route_id.hex() == root_document["routes"][0]["id"]
    assert selected.key.fingerprint == _FINGERPRINT_0407
    assert public_document["version"] == 3
    assert (
        public_document["policy_generation"] == enrollment_request().profile.generation
    )
    assert loaded.policy_generation == enrollment_request().profile.generation
    assert root_document["displayed_keys"][1]["label"] == "0407"
    assert root_route["requester_broker"] == "ssh-ed25519 " + public_brokers["main"]
    assert root_route["target_broker"] == "ssh-ed25519 " + public_brokers["main"]
    assert root_route["seat_broker"] == "ssh-ed25519 " + public_brokers["laptop"]
    assert root_route["selected_key"] == _FINGERPRINT_0407
    assert root_route["caller_uids"] == [1000]
    assert root_route["administrator_uids"] == [1000]
    assert bundle.administrator_enrollment.contents == b"version=1\nuid=1000\n"
    assert (
        bundle.public_enrollment.sha256
        == hashlib.sha256(bundle.public_enrollment.contents).hexdigest()
    )


def test_renderer_adds_an_explicit_third_owner_key_without_changing_route_ids(
    tmp_path: Path,
) -> None:
    public_0408, fingerprint_0408 = _security_key(8)
    request = replace(
        enrollment_request(),
        owner_keys=(
            *enrollment_request().owner_keys,
            OwnerSecurityKey("0408", public_0408, fingerprint_0408),
        ),
        routes=(
            replace(
                enrollment_request().routes[0],
                identity_file_0408="/home/ntw/.ssh/id_ed25519_sk_ntw_0408",
            ),
        ),
    )

    bundle = render_enrollment(request)
    path = tmp_path / "public-enrollment-v3.json"
    _write_root_fixture(path, bundle.public_enrollment.contents)
    loaded = enrollment.load_root_owned(path, owner_uid=os.getuid())
    document = json.loads(bundle.public_enrollment.contents)
    root_policy = json.loads(bundle.root_policy.contents)

    selected = loaded.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0408"
    )
    assert selected.key.fingerprint == fingerprint_0408
    assert str(selected.host.identity_file).endswith("id_ed25519_sk_ntw_0408")
    assert document["keys"][-1]["label"] == "0408"
    assert document["routes"][0]["selected_keys"][-1] == fingerprint_0408
    assert root_policy["routes"][0]["allowed_keys"][-1] == fingerprint_0408
    assert root_policy["routes"][0]["id"] == json.loads(
        render_enrollment(enrollment_request()).root_policy.contents
    )["routes"][0]["id"]


def test_renderer_requires_the_third_identity_path_with_the_third_key() -> None:
    public_0408, fingerprint_0408 = _security_key(8)
    request = replace(
        enrollment_request(),
        owner_keys=(
            *enrollment_request().owner_keys,
            OwnerSecurityKey("0408", public_0408, fingerprint_0408),
        ),
    )

    with pytest.raises(EnrollmentRenderError, match="0408 requires"):
        render_enrollment(request)


def test_route_identifiers_bind_broker_pins_and_keep_owner_key_rotation_separate() -> (
    None
):
    """Dropping broker pins from route-ID derivation would make this fail."""
    first = render_enrollment(enrollment_request())
    rotated_public, rotated_fingerprint = _security_key(27)
    rotated_owner = replace(
        enrollment_request(),
        owner_keys=(
            OwnerSecurityKey("0406", _PUBLIC_0406, _FINGERPRINT_0406),
            OwnerSecurityKey("0407", rotated_public, rotated_fingerprint),
        ),
    )
    rotated_broker = replace(
        enrollment_request(),
        machines=(
            MachinePublicFacts("main", "omarchy-main", _ed25519_wire(3)),
            MachinePublicFacts("laptop", "omarchy-legion-laptop", _ed25519_wire(2)),
        ),
    )

    first_root = json.loads(first.root_policy.contents)
    owner_rotated_root = json.loads(
        render_enrollment(rotated_owner).root_policy.contents
    )
    broker_rotated_root = json.loads(
        render_enrollment(rotated_broker).root_policy.contents
    )

    assert first_root["routes"][0]["id"] == owner_rotated_root["routes"][0]["id"]
    assert first_root["routes"][0]["id"] != broker_rotated_root["routes"][0]["id"]


def test_renderer_derives_unique_ids_for_distinct_approved_topologies() -> None:
    """Collapsing distinct approved topologies onto one route ID is a bug."""
    direct = enrollment_request().routes[0]
    second = RouteDefinition(
        requester="laptop",
        target="laptop",
        seat="main",
        address="100.64.0.11",
        port=22,
        server_host_public_key=_ed25519_public(92),
        identity_file_0406="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
        identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
    )

    bundle = render_enrollment(replace(enrollment_request(), routes=(direct, second)))
    root_document = json.loads(bundle.root_policy.contents)
    route_ids = [route["id"] for route in root_document["routes"]]

    assert len(route_ids) == 2
    assert len(set(route_ids)) == 2


def test_renderer_accepts_all_four_requesters_for_each_available_seat() -> None:
    request = enrollment_request()
    machines = (
        *request.machines,
        MachinePublicFacts("basement", "omarchy-basement", _ed25519_wire(3)),
        MachinePublicFacts("asus", "omarchy-asus-l203m", _ed25519_wire(4)),
    )
    routes = tuple(
        RouteDefinition(
            requester=requester,
            target=requester,
            seat=seat,
            address=f"100.78.6.{index + 60}",
            port=22,
            server_host_public_key=_ed25519_public(index + 90),
            identity_file_0406="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
            identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
        )
        for index, (requester, seat) in enumerate(
            (requester, seat)
            for requester in ("main", "laptop", "basement", "asus")
            for seat in ("main", "laptop", "asus")
        )
    )

    bundle = render_enrollment(replace(request, machines=machines, routes=routes))
    policy = json.loads(bundle.root_policy.contents)

    assert len(policy["routes"]) == 12
    assert {
        (route["requester"], route["target"], route["seat"])
        for route in policy["routes"]
    } == {
        (machine, machine, seat)
        for machine in ("main", "laptop", "basement", "asus")
        for seat in ("main", "laptop", "asus")
    }


@pytest.mark.parametrize(
    "render_request",
    [
        replace(
            enrollment_request(),
            routes=(
                enrollment_request().routes[0],
                replace(enrollment_request().routes[0], route_id=b"x" * 16),
            ),
        ),
        replace(
            enrollment_request(),
            routes=(replace(enrollment_request().routes[0], seat="basement"),),
        ),
        replace(
            enrollment_request(),
            machines=(
                MachinePublicFacts("main", "omarchy-main", _ed25519_wire(1)),
                MachinePublicFacts("laptop", "omarchy-legion-laptop", _ed25519_wire(1)),
            ),
        ),
        replace(
            enrollment_request(),
            routes=(
                replace(
                    enrollment_request().routes[0],
                    identity_file_0407="/root/.ssh/id_ed25519_sk_0407",
                ),
            ),
        ),
        replace(
            enrollment_request(),
            routes=(
                replace(
                    enrollment_request().routes[0],
                    identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
                ),
            ),
        ),
        replace(
            enrollment_request(),
            routes=(
                replace(
                    enrollment_request().routes[0],
                    identity_file_0406="/home/ntw/.ssh/../.ssh/id_ed25519_sk_ntw_0406",
                ),
            ),
        ),
        replace(
            enrollment_request(),
            routes=(
                replace(
                    enrollment_request().routes[0],
                    identity_file_0406="/home/ntw/.ssh//id_ed25519_sk_ntw_0406",
                ),
            ),
        ),
        replace(
            enrollment_request(),
            routes=(replace(enrollment_request().routes[0], route_id=b"\0" * 16),),
        ),
        replace(enrollment_request(), owner_keys=(enrollment_request().owner_keys[0],)),
        replace(
            enrollment_request(),
            owner_keys=(
                OwnerSecurityKey("0406", _PUBLIC_0406, _FINGERPRINT_0406),
                OwnerSecurityKey("0407", _PUBLIC_0406, _FINGERPRINT_0406),
            ),
        ),
        replace(enrollment_request(), profile=VerifiedProfile(b"p" * 63, b"b" * 32, 1)),
        replace(enrollment_request(), profile=VerifiedProfile(b"p" * 64, b"b" * 31, 1)),
        replace(enrollment_request(), profile=VerifiedProfile(b"p" * 64, b"b" * 32, 0)),
    ],
)
def test_renderer_refuses_ambiguous_or_nonapproved_public_inputs(
    render_request: EnrollmentRenderRequest,
) -> None:
    """Accepting duplicate, self-seat, alias, unsafe-path, or malformed inputs is a bug."""
    with pytest.raises(EnrollmentRenderError):
        render_enrollment(render_request)


@pytest.mark.parametrize("kind", ["ecdsa", "other-application"])
def test_renderer_rejects_owner_keys_unsupported_by_native_policy(kind: str) -> None:
    def ssh_string(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    if kind == "ecdsa":
        key_type = "sk-ecdsa-sha2-nistp256@openssh.com"
        raw = b"".join(
            ssh_string(value)
            for value in (
                key_type.encode("ascii"),
                b"nistp256",
                b"\x04" + b"x" * 64,
                b"ssh:ntw",
            )
        )
    else:
        key_type = "sk-ssh-ed25519@openssh.com"
        raw = b"".join(
            ssh_string(value)
            for value in (key_type.encode("ascii"), b"x" * 32, b"ssh:other")
        )
    public_key = key_type + " " + base64.b64encode(raw).decode("ascii")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode(
        "ascii"
    ).rstrip("=")
    request = replace(
        enrollment_request(),
        owner_keys=(
            enrollment_request().owner_keys[0],
            OwnerSecurityKey("0407", public_key, fingerprint),
        ),
    )
    with pytest.raises(EnrollmentRenderError):
        render_enrollment(request)


def test_renderer_imports_without_the_ui_or_private_master_runtime(
    tmp_path: Path,
) -> None:
    library = str(Path(__file__).resolve().parent.parent / "lib")
    result = subprocess.run(
        (
            "/usr/bin/python3",
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import privilege_enrollment_builder; print('loaded')",
            library,
        ),
        cwd=tmp_path,
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == b"loaded\n"
    assert result.stderr == b""


def test_renderer_records_a_touch_label_outside_the_old_serials() -> None:
    public_touch, fingerprint_touch = _security_key(46)
    request = replace(
        enrollment_request(),
        owner_keys=(
            *enrollment_request().owner_keys,
            OwnerSecurityKey(
                "0406-touch",
                public_touch,
                fingerprint_touch,
                approval="touch",
            ),
        ),
        routes=(
            replace(
                enrollment_request().routes[0],
                identity_files=(
                    (
                        "0406-touch",
                        "/home/ntw/.ssh/id_ed25519_sk_ntw_approval_touch_0406",
                    ),
                ),
            ),
        ),
    )

    displayed = json.loads(render_enrollment(request).root_policy.contents)[
        "displayed_keys"
    ]

    by_label = {item["label"]: item for item in displayed}
    assert set(by_label) == {"0406", "0406-touch", "0407"}
    assert "approval" not in by_label["0406"]
    assert "approval" not in by_label["0407"]
    assert by_label["0406-touch"]["approval"] == "touch"
    assert by_label["0406-touch"]["fingerprint"] == fingerprint_touch


def test_renderer_accepts_two_labels_without_the_old_required_pair() -> None:
    public_one, fingerprint_one = _security_key(61)
    public_two, fingerprint_two = _security_key(62)
    request = replace(
        enrollment_request(),
        owner_keys=(
            OwnerSecurityKey("desk-a", public_one, fingerprint_one),
            OwnerSecurityKey("desk-b", public_two, fingerprint_two, approval="pin"),
        ),
        routes=(
            replace(
                enrollment_request().routes[0],
                identity_files=(
                    ("desk-a", "/home/ntw/.ssh/id_ed25519_sk_ntw_desk_a"),
                    ("desk-b", "/home/ntw/.ssh/id_ed25519_sk_ntw_desk_b"),
                ),
            ),
        ),
    )

    root = json.loads(render_enrollment(request).root_policy.contents)

    assert [item["label"] for item in root["displayed_keys"]] == ["desk-a", "desk-b"]
    assert root["routes"][0]["selected_key"] == fingerprint_one
    assert "approval" not in root["displayed_keys"][0]


def test_renderer_refuses_a_bad_label_approval_or_ninth_key() -> None:
    public_key, fingerprint = _security_key(63)
    bad_label = replace(
        enrollment_request(),
        owner_keys=(
            OwnerSecurityKey("bad key", public_key, fingerprint),
            enrollment_request().owner_keys[1],
        ),
    )
    ninth = replace(
        enrollment_request(),
        owner_keys=tuple(
            OwnerSecurityKey(f"k{index}", *_security_key(70 + index))
            for index in range(9)
        ),
        routes=(
            replace(
                enrollment_request().routes[0],
                identity_files=tuple(
                    (f"k{index}", f"/home/ntw/.ssh/id_ed25519_sk_ntw_k{index}")
                    for index in range(9)
                ),
            ),
        ),
    )

    with pytest.raises(EnrollmentRenderError, match="label or approval"):
        render_enrollment(bad_label)
    with pytest.raises(EnrollmentRenderError, match="two to eight"):
        render_enrollment(ninth)

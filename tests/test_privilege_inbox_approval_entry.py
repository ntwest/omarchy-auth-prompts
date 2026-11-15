"""Installed helper enrollment binding and deterministic artifact contracts."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import subprocess
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from privilege_enrollment import EnrollmentError, PrivilegeEnrollment, load_root_owned
from privilege_inbox_approval_entry import enrolled_inbox_route, main
from privilege_inbox_helper_entry import SealedInboxHelperError
from privilege_inbox_helper_wire import InboxHelperContext
from privilege_protocol import Invocation
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)

type JsonValue = bool | int | str | list[JsonValue] | dict[str, JsonValue] | None


def _security_key(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    public_key = f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public_key, fingerprint


_PUBLIC_0406, _KEY_0406 = _security_key(6)
_PUBLIC_0407, _KEY_0407 = _security_key(7)
_ROUTE_ID = "0123456789abcdef0123456789abcdef"


def _broker_blob(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _document() -> dict[str, JsonValue]:
    return {
        "version": 1,
        "machines": [
            {
                "id": "main",
                "label": "omarchy-main",
                "broker_public_key": _broker_blob(b"m" * 51),
            },
            {
                "id": "laptop",
                "label": "omarchy-legion-laptop",
                "broker_public_key": _broker_blob(b"l" * 51),
            },
            {
                "id": "basement",
                "label": "omarchy-basement",
                "broker_public_key": _broker_blob(b"b" * 51),
            },
        ],
        "keys": [
            {
                "fingerprint": _KEY_0406,
                "label": "YubiKey 0406",
                "public_key": _PUBLIC_0406,
            },
            {
                "fingerprint": _KEY_0407,
                "label": "YubiKey 0407",
                "public_key": _PUBLIC_0407,
            },
        ],
        "routes": [
            {
                "route_id": _ROUTE_ID,
                "requester": "main",
                "target": "basement",
                "seat": "laptop",
                "selected_keys": [_KEY_0406, _KEY_0407],
                "host": {
                    "address": "100.64.0.12",
                    "port": 22,
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREHOSTKEY basement",
                    "identity_files": {
                        _KEY_0406: "/home/ntw/.ssh/id_ed25519_sk_0406",
                        _KEY_0407: "/home/ntw/.ssh/id_ed25519_sk_0407",
                    },
                },
            }
        ],
    }


def _v2_document() -> dict[str, JsonValue]:
    document = _document()
    document["version"] = 2
    document["local_machine"] = "main"
    routes = document["routes"]
    assert isinstance(routes, list)
    route = routes[0]
    assert isinstance(route, dict)
    route["seat"] = "main"
    return document


def _context() -> InboxHelperContext:
    return InboxHelperContext(
        approval_session_nonce=b"a" * 32,
        challenge_record=b"challenge",
        challenge_signature=b"challenge-signature",
        origin_record=b"origin",
        origin_signature=b"origin-signature",
        route_id=b"r" * 16,
        scope_id=b"s" * 16,
        inbox_nonce=b"i" * 32,
        request_id=b"q" * 16,
        target_preflight_nonce=b"t" * 32,
        challenge_digest=b"d" * 32,
        target_broker_pin=b"target-pin",
        requester_broker_pin=b"requester-pin",
        seat_broker_pin=b"seat-pin",
    )


def _origin_record() -> bytes:
    return b"POR\x01\x00\x01\x02\x03\x04"


def _origin_signature() -> bytes:
    return b"\x00\xf1\x8a\x42\x00"


def _challenge() -> ChallengeV2:
    return ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=bytes(range(16)),
        target_preflight_nonce=bytes(range(32)),
        broker_boot_identity=b"boot-identity",
        policy_generation=7,
        route_id=bytes(range(16, 32)),
        approval_deadline_ns=120_000_000_000,
        requester=b"requester-key",
        target=b"target-key",
        seat=b"seat-key",
        attested_original_caller_uid=1000,
        attested_original_caller_pid=4242,
        attested_original_caller_start_identity=123456,
        execution_uid=0,
        selected_key=b"SHA256:selected",
        administrator_policy=b"admin-policy",
        origin_proof_binding=origin_proof_binding_digest(
            _origin_record(), _origin_signature()
        ),
        invocation=Invocation(
            argv=(b"/usr/bin/id", b"--user"),
            executable_path=b"/usr/bin/id",
            executable_identity=b"dev:ino:mode",
            working_directory=b"/",
            environment_policy=b"stock-pkexec-v1",
            output_machine=b"requester-key",
            output_uid=1000,
        ),
    )


def test_route_authority_uses_seat_bindings_not_target_policy_generation(
    tmp_path: Path,
) -> None:
    """A signed target generation is independent from the root-owned seat generation."""
    document = _v2_document()
    document.update(version=3, policy_generation=3)
    path = tmp_path / "enrollment.json"
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    enrollment = load_root_owned(path, owner_uid=os.getuid())
    challenge = replace(
        _challenge(),
        policy_generation=2,
        requester=b"main",
        target=b"basement",
        seat=b"main",
        selected_key=_KEY_0406.encode("ascii"),
        route_id=bytes.fromhex(_ROUTE_ID),
    )
    context = replace(
        _context(),
        challenge_record=encode_challenge_v2(challenge),
        route_id=challenge.route_id,
        requester_broker_pin=b"m" * 51,
        target_broker_pin=b"b" * 51,
        seat_broker_pin=b"m" * 51,
    )
    selected = enrolled_inbox_route(context, enrollment)
    assert selected.requester.label == "omarchy-main"
    assert selected.target.label == "omarchy-basement"
    assert selected.key.label == "YubiKey 0406"
    for field in (
        "target_broker_pin",
        "requester_broker_pin",
        "seat_broker_pin",
        "route_id",
    ):
        with pytest.raises(SealedInboxHelperError):
            enrolled_inbox_route(replace(context, **{field: b"wrong"}), enrollment)
    for changed in (
        replace(challenge, selected_key=b"SHA256:unknown"),
        replace(challenge, seat=b"laptop"),
        replace(challenge, route_id=b"x" * 16),
    ):
        with pytest.raises((SealedInboxHelperError, EnrollmentError)):
            enrolled_inbox_route(
                replace(context, challenge_record=encode_challenge_v2(changed)),
                enrollment,
            )


def test_inbox_approval_entry_selects_route_by_hint(tmp_path: Path) -> None:
    document = _v2_document()
    document.update(version=3, policy_generation=3)
    path = tmp_path / "enrollment.json"
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    enrollment = load_root_owned(path, owner_uid=os.getuid())
    keys = tuple(sorted((_KEY_0406.encode("ascii"), _KEY_0407.encode("ascii"))))
    v4 = replace(
        _challenge(),
        protocol_version=4,
        purpose=SignaturePurposeV2.CHALLENGE_V4,
        policy_generation=2,
        requester=b"main",
        target=b"basement",
        seat=b"main",
        selected_key=b"",
        allowed_keys=keys,
        hint_key=keys[0],
        route_id=bytes.fromhex(_ROUTE_ID),
    )
    context = replace(
        _context(),
        route_id=v4.route_id,
        requester_broker_pin=b"m" * 51,
        target_broker_pin=b"b" * 51,
        seat_broker_pin=b"m" * 51,
    )
    labels = {
        _KEY_0406.encode("ascii"): "YubiKey 0406",
        _KEY_0407.encode("ascii"): "YubiKey 0407",
    }
    for hint in keys:
        challenge = replace(v4, hint_key=hint)
        selected = enrolled_inbox_route(
            replace(context, challenge_record=encode_challenge_v2(challenge)),
            enrollment,
        )
        assert selected.key.label == labels[hint]
    unenrolled = replace(
        v4, allowed_keys=(b"SHA256:unknown",), hint_key=b"SHA256:unknown"
    )
    with pytest.raises((SealedInboxHelperError, EnrollmentError)):
        enrolled_inbox_route(
            replace(context, challenge_record=encode_challenge_v2(unenrolled)),
            enrollment,
        )


def test_fixed_helper_rejects_arguments_without_consuming_fd3() -> None:
    assert main(["--socket", "/tmp/attacker"]) == 2


def test_inbox_helper_bundle_is_deterministic_and_isolated(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    artifacts = [tmp_path / "first", tmp_path / "second"]
    for artifact in artifacts:
        built = subprocess.run(
            [
                "/usr/bin/python3",
                "-I",
                str(repo / "privilege/packaging/build-inbox-approval.py"),
                str(artifact),
            ],
            capture_output=True,
            check=False,
        )
        assert built.returncode == 0, built.stderr
        assert artifact.read_bytes().startswith(b"#!/usr/bin/python3 -I\n")
    assert artifacts[0].read_bytes() == artifacts[1].read_bytes()
    with zipfile.ZipFile(artifacts[0]) as archive:
        assert "fido_locks.py" in archive.namelist()
        assert "privilege_inbox_approval_entry.py" in archive.namelist()
        assert (
            archive.read("privilege_inbox_approval_entry.py")
            == (repo / "lib/privilege_inbox_approval_entry.py").read_bytes()
        )
    refused = subprocess.run(
        [artifacts[0], "--untrusted"], capture_output=True, check=False
    )
    assert refused.returncode == 2, refused.stderr
    assert refused.stdout == b""


def test_inbox_approval_bundle_builds_with_v4_imports(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    artifact = tmp_path / "bundle"
    built = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            str(repo / "privilege/packaging/build-inbox-approval.py"),
            str(artifact),
        ],
        capture_output=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    with zipfile.ZipFile(artifact) as archive:
        protocol = archive.read("privilege_protocol_v2.py")
        assert b"def approval_record_matches_challenge" in protocol
        for module in (
            "privilege_challenge_v2",
            "privilege_inbox_helper_entry",
            "privilege_root_seat_controller",
            "privilege_safe_logging",
            "privilege_seat_approval_session",
            "privilege_seat_v2",
        ):
            assert (
                archive.read(f"{module}.py")
                == (repo / f"lib/{module}.py").read_bytes()
            )
    refused = subprocess.run([artifact, "--untrusted"], capture_output=True, check=False)
    assert refused.returncode == 2, refused.stderr


def inbox_test_enrollment(tmp_path: Path) -> PrivilegeEnrollment:
    """Build one public enrollment fixture for production composition tests."""
    document = _v2_document()
    document.update(version=3, policy_generation=7)
    path = tmp_path / "interactive-enrollment.json"
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    return load_root_owned(path, owner_uid=os.getuid())

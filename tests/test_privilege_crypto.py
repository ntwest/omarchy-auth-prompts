"""The Python adapter accepts only a verified native broker result."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import NamedTuple, cast

import pytest
from privilege_protocol import (
    ApprovalRecord,
    BrokerPurpose,
    Challenge,
    CryptoError,
    Invocation,
    PublicKey,
    encode_approval_record,
    encode_challenge,
    verify_broker_record,
)


def test_proof_provider_is_never_a_production_artifact() -> None:
    """A dummy provider in a production manifest would permit a fake approval."""
    fixtures = Path(__file__).parent / "fixtures/privilege"
    proof = json.loads((fixtures / "proof-manifest.json").read_text(encoding="utf-8"))
    production = json.loads(
        (fixtures / "production-manifest.json").read_text(encoding="utf-8")
    )

    assert proof["mode"] == "proof"
    assert proof["proof_provider"] is True
    assert production["mode"] == "production"
    assert production["proof_provider"] is False


def _helper(path: Path, response: bytes) -> None:
    path.write_text(
        "#!/usr/bin/python3\n"
        "import sys\n"
        "sys.stdin.buffer.read()\n"
        f"sys.stdout.buffer.write({response!r})\n",
        encoding="utf-8",
    )
    path.chmod(0o700)


def _sshsig_raw(path: Path) -> bytes:
    lines = path.read_text(encoding="ascii").splitlines()
    encoded = "".join(line for line in lines if not line.startswith("---"))
    return base64.b64decode(encoded, validate=True)


def _seat_observation_record(*, state: int = 0, sequence: int = 1) -> bytes:
    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    return (
        b"SOB\x01\xb6"
        + b"R" * 16
        + b"T" * 16
        + b"P" * 32
        + field(b"seat-broker-public-key")
        + field(b"B" * 32)
        + b"N" * 32
        + sequence.to_bytes(8, "big")
        + bytes((state,))
    )


def _seat_boot_proof_record(*, seat_boot: bytes = b"B" * 32) -> bytes:
    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    return (
        b"SBP\x01\xb9"
        + b"R" * 16
        + b"T" * 16
        + b"P" * 32
        + field(b"target-broker")
        + field(b"target-route")
        + field(b"seat-broker")
        + field(b"seat-route")
        + field(b"A" * 32)
        + field(seat_boot)
    )


def _seat_inbox_controller_record(
    *,
    controller_uid: int = 1_000,
    executable_digest: bytes = b"E" * 32,
) -> bytes:
    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    return (
        b"SIC\x01\xbb"
        + b"R" * 16
        + b"S" * 16
        + b"I" * 32
        + b"N" * 32
        + len(b"0407").to_bytes(2, "big")
        + b"0407"
        + (9).to_bytes(8, "big")
        + field(b"requester-broker")
        + field(b"seat-broker")
        + controller_uid.to_bytes(4, "big")
        + (1001).to_bytes(4, "big")
        + (2).to_bytes(8, "big")
        + executable_digest
    )


def _json_object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise AssertionError("protocol JSON value is not an object")
    object_value = cast("dict[object, object]", value)
    if not all(isinstance(key, str) for key in object_value):
        raise AssertionError("protocol JSON object has a non-string key")
    return {key: item for key, item in object_value.items() if isinstance(key, str)}


def _json_array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise AssertionError("protocol JSON value is not an array")
    return cast("list[object]", value)


def _seat_controller_role_vectors() -> tuple[dict[str, bytes], dict[str, bytes]]:
    document = _json_object(
        json.loads(
        (Path(__file__).parents[1] / "privilege" / "protocol-v2.json").read_text(
            encoding="utf-8"
        )
        )
    )
    if "seat_controller_role_record" not in document:
        raise AssertionError("SRC shared vectors are absent")
    role_record = _json_object(document["seat_controller_role_record"])
    if "vectors" not in role_record or "negative_vectors" not in role_record:
        raise AssertionError("SRC shared vectors are absent")
    raw_vectors = _json_object(role_record["vectors"])
    raw_negative_vectors = _json_array(role_record["negative_vectors"])
    vectors: dict[str, bytes] = {}
    for name, value in raw_vectors.items():
        if not isinstance(value, str):
            raise AssertionError("SRC canonical vector is malformed")
        vectors[name] = bytes.fromhex(value)
    negatives: dict[str, bytes] = {}
    for item in raw_negative_vectors:
        negative = _json_object(item)
        name = negative.get("name")
        source = negative.get("source")
        operation = negative.get("operation")
        offset = negative.get("offset")
        value_hex = negative.get("value_hex")
        if (
            not isinstance(name, str)
            or not isinstance(source, str)
            or not isinstance(operation, str)
            or not isinstance(offset, int)
            or not isinstance(value_hex, str)
            or source not in vectors
        ):
            raise AssertionError("SRC negative vector fields are malformed")
        record = bytearray(vectors[source])
        value = bytes.fromhex(value_hex)
        if operation == "replace":
            if offset < 0 or offset + len(value) > len(record):
                raise AssertionError("SRC replacement vector exceeds its source")
            record[offset : offset + len(value)] = value
        elif operation == "append":
            record.extend(value)
        elif operation == "truncate" and 0 <= offset <= len(record):
            del record[len(record) - offset :]
        else:
            raise AssertionError("SRC negative vector operation is malformed")
        negatives[name] = bytes(record)
    return vectors, negatives


def test_seat_output_role_has_its_own_broker_signature_domain(tmp_path: Path) -> None:
    proof = _require_crypto_proof()
    vectors, negatives = _seat_controller_role_vectors()
    key = tmp_path / "seat-output-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    signer = [
        str(proof / "privilege-broker-sign"),
        "--purpose",
        "seat-output-role-v1",
        "--key",
        str(key),
    ]
    verifier = [
        str(proof / "privilege-verify"),
        "--role",
        "broker",
        "--purpose",
        "seat-output-role-v1",
    ]

    def request(value: bytes, signature: bytes, purpose: int = 0xBC) -> bytes:
        return b"PVRQ\x01" + bytes((purpose,)) + b"".join(
            len(item).to_bytes(4, "big") + item
            for item in (public_key, value, signature)
        )

    for record in vectors.values():
        signed = subprocess.run(signer, input=record, capture_output=True, check=False)
        assert signed.returncode == 0, signed.stderr.decode(errors="replace")
        accepted = subprocess.run(
            verifier, input=request(record, signed.stdout), capture_output=True, check=False
        )
        assert accepted.returncode == 0, accepted.stderr.decode(errors="replace")
    for malformed in negatives.values():
        assert subprocess.run(signer, input=malformed, capture_output=True, check=False).returncode != 0
    record = vectors["requester_proof"]
    signed = subprocess.run(signer, input=record, capture_output=True, check=False)
    assert signed.returncode == 0
    assert subprocess.run(
        verifier, input=request(record, signed.stdout, 0xBB), capture_output=True, check=False
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "seat-output-role-v1"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0


def test_seat_inbox_controller_has_its_own_broker_signature_domain(
    tmp_path: Path,
) -> None:
    proof = _require_crypto_proof()
    key = tmp_path / "seat-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    record = _seat_inbox_controller_record()
    signer = [
        str(proof / "privilege-broker-sign"),
        "--purpose",
        "seat-inbox-controller-v1",
        "--key",
        str(key),
    ]
    signed = subprocess.run(signer, input=record, capture_output=True, check=False)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")

    def request(value: bytes, signature: bytes, purpose: int = 0xBB) -> bytes:
        return b"PVRQ\x01" + bytes((purpose,)) + b"".join(
            len(item).to_bytes(4, "big") + item
            for item in (public_key, value, signature)
        )

    verifier = [
        str(proof / "privilege-verify"),
        "--role",
        "broker",
        "--purpose",
        "seat-inbox-controller-v1",
    ]
    accepted = subprocess.run(
        verifier, input=request(record, signed.stdout), capture_output=True, check=False
    )
    assert accepted.returncode == 0, accepted.stderr.decode(errors="replace")
    for malformed in (
        record[:-1],
        record + b"x",
        b"SIC\x01\xba" + record[5:],
        _seat_inbox_controller_record(controller_uid=999),
        _seat_inbox_controller_record(executable_digest=bytes(32)),
    ):
        assert subprocess.run(signer, input=malformed, capture_output=True, check=False).returncode != 0
    assert subprocess.run(
        verifier,
        input=request(record, signed.stdout, 0xBA),
        capture_output=True,
        check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "seat-inbox-controller-v1"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0


def test_seat_boot_proof_has_its_own_broker_signature_domain(tmp_path: Path) -> None:
    proof = _require_crypto_proof()
    key = tmp_path / "seat-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    record = _seat_boot_proof_record()
    signer = [
        str(proof / "privilege-broker-sign"),
        "--purpose",
        "seat-boot-proof-v1",
        "--key",
        str(key),
    ]
    signed = subprocess.run(signer, input=record, capture_output=True, check=False)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")

    def request(value: bytes, signature: bytes, purpose: int = 0xB9) -> bytes:
        return b"PVRQ\x01" + bytes((purpose,)) + b"".join(
            len(item).to_bytes(4, "big") + item
            for item in (public_key, value, signature)
        )

    verifier = [
        str(proof / "privilege-verify"),
        "--role",
        "broker",
        "--purpose",
        "seat-boot-proof-v1",
    ]
    accepted = subprocess.run(
        verifier, input=request(record, signed.stdout), capture_output=True, check=False
    )
    assert accepted.returncode == 0, accepted.stderr.decode(errors="replace")
    assert accepted.stdout == (
        b"PVFY\x01\xb9"
        + len(public_key).to_bytes(4, "big")
        + public_key
        + len(record).to_bytes(4, "big")
        + record
    )
    for malformed in (
        record[:-1],
        record + b"x",
        b"SBP\x01\xb6" + record[5:],
        record[:5] + bytes(16) + record[21:],
        record[:37] + bytes(32) + record[69:],
        _seat_boot_proof_record(seat_boot=bytes(32)),
    ):
        assert subprocess.run(
            signer, input=malformed, capture_output=True, check=False
        ).returncode != 0
    for label, malformed in enumerate(
        (_seat_boot_proof_record(seat_boot=bytes(32)), record + b"x")
    ):
        forged_file = tmp_path / f"invalid-boot-proof-{label}"
        forged_file.write_bytes(malformed)
        external = subprocess.run(
            [
                "/usr/bin/ssh-keygen",
                "-Y",
                "sign",
                "-f",
                str(key),
                "-n",
                "omarchy-privilege-seat-boot-proof-v1",
                str(forged_file),
            ],
            capture_output=True,
            check=False,
        )
        assert external.returncode == 0, external.stderr.decode(errors="replace")
        assert subprocess.run(
            verifier,
            input=request(malformed, _sshsig_raw(forged_file.with_suffix(".sig"))),
            capture_output=True,
            check=False,
        ).returncode != 0
    assert subprocess.run(
        verifier,
        input=request(record, signed.stdout, 0xB6),
        capture_output=True,
        check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "seat-boot-proof-v1"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0


def test_seat_observation_broker_signer_uses_separate_canonical_purpose(
    tmp_path: Path,
) -> None:
    proof = _require_crypto_proof()
    key = tmp_path / "seat-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    record = _seat_observation_record()
    signer = [
        str(proof / "privilege-broker-sign"),
        "--purpose",
        "seat-observation-v1",
        "--key",
        str(key),
    ]
    signed = subprocess.run(signer, input=record, capture_output=True, check=False)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")

    def request(value: bytes, signature: bytes) -> bytes:
        return b"PVRQ\x01\xb6" + b"".join(
            len(item).to_bytes(4, "big") + item
            for item in (public_key, value, signature)
        )

    verifier = [
        str(proof / "privilege-verify"),
        "--role",
        "broker",
        "--purpose",
        "seat-observation-v1",
    ]
    accepted = subprocess.run(
        verifier, input=request(record, signed.stdout), capture_output=True, check=False
    )
    assert accepted.returncode == 0, accepted.stderr.decode(errors="replace")
    assert accepted.stdout == (
        b"PVFY\x01\xb6"
        + len(public_key).to_bytes(4, "big")
        + public_key
        + len(record).to_bytes(4, "big")
        + record
    )
    for malformed in (
        record[:-1],
        record + b"x",
        b"SOB\x01\xb7" + record[5:],
        _seat_observation_record(state=3),
        _seat_observation_record(sequence=0),
        record[:5] + bytes(16) + record[21:],
        record[:5] + b"R" * 16 + bytes(16) + record[37:],
    ):
        assert subprocess.run(
            signer, input=malformed, capture_output=True, check=False
        ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "seat-observation-v1"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "popup-admission-v1"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0
    for label, malformed in enumerate(
        (
            _seat_observation_record(state=3),
            _seat_observation_record(sequence=0),
            record.replace(b"P" * 32, bytes(32), 1),
            record.replace(b"N" * 32, bytes(32), 1),
        )
    ):
        forged_file = tmp_path / f"invalid-observation-{label}"
        forged_file.write_bytes(malformed)
        external = subprocess.run(
            [
                str(proof / "source/ssh-keygen"),
                "-Y",
                "sign",
                "-f",
                str(key),
                "-n",
                "omarchy-privilege-seat-observation-v1",
                str(forged_file),
            ],
            capture_output=True,
            check=False,
        )
        assert external.returncode == 0, external.stderr.decode(errors="replace")
        assert subprocess.run(
            verifier,
            input=request(malformed, _sshsig_raw(forged_file.with_suffix(".sig"))),
            capture_output=True,
            check=False,
        ).returncode != 0

    wrong_namespace_file = tmp_path / "wrong-observation-namespace"
    wrong_namespace_file.write_bytes(record)
    external = subprocess.run(
        [
            str(proof / "source/ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            "omarchy-privilege-popup-admission-v1",
            str(wrong_namespace_file),
        ],
        capture_output=True,
        check=False,
    )
    assert external.returncode == 0, external.stderr.decode(errors="replace")
    assert subprocess.run(
        verifier,
        input=request(record, _sshsig_raw(wrong_namespace_file.with_suffix(".sig"))),
        capture_output=True,
        check=False,
    ).returncode != 0


def _challenge_frame(
    purpose: BrokerPurpose,
    argv: tuple[bytes, ...] = (b"/usr/bin/id",),
    *,
    executable_path: bytes = b"/usr/bin/id",
    working_directory: bytes = b"/",
    environment_policy: bytes = b"stock-pkexec-v1",
) -> bytes:
    """Return a complete canonical signing request for the native helper."""
    return encode_challenge(
        Challenge(
            protocol_version=1,
            purpose=purpose,
            request_id=bytes(range(16)),
            nonce=bytes(range(32)),
            broker_boot_identity=b"boot",
            policy_generation=1,
            route_id=bytes(range(16, 32)),
            approval_deadline_ns=1,
            requester=b"requester",
            target=b"target",
            seat=b"seat",
            caller_uid=1000,
            caller_pid=1,
            caller_start_identity=1,
            execution_uid=0,
            selected_key=b"selected",
            administrator_policy=b"policy",
            invocation=Invocation(
                argv=argv,
                executable_path=executable_path,
                executable_identity=b"dev:ino",
                working_directory=working_directory,
                environment_policy=environment_policy,
                output_machine=b"requester",
                output_uid=1000,
            ),
        )
    )


def _challenge_frame_with_empty_environment_policy() -> bytes:
    """Return an otherwise canonical challenge with its environment field structurally empty."""
    frame = _challenge_frame(BrokerPurpose.CHALLENGE)
    encoded_policy = len(b"stock-pkexec-v1").to_bytes(4, "big") + b"stock-pkexec-v1"
    offset = frame.index(encoded_policy)
    payload = frame[4:offset] + bytes(4) + frame[offset + len(encoded_policy) :]
    return len(payload).to_bytes(4, "big") + payload


def _origin_record() -> bytes:
    """Fixed POR v1 vector matching the broker's origin_record layout."""
    return (
        b"POR\x01"
        + bytes(range(16))
        + bytes(range(16, 32))
        + bytes(range(32))
        + bytes.fromhex("00000000000003e8")  # caller UID 1000
        + bytes.fromhex("0000000000001092")  # caller PID 4242
        + bytes.fromhex("0000000000000001")  # process start identity
        + b"\x00\x00\x00\x0dsha256:digest"
        + b"\x00\x00\x00\x0abroker-key"
    )


def _popup_admission_record(
    *,
    purpose: int = 0xB7,
    request_id: bytes = b"\x01" * 16,
    challenge_digest: bytes = b"\x06" * 32,
    reply_socket: bytes = b"\x00omarchy-privilege-123",
    reply_uid: int = 0,
    reply_pid: int = 123,
    issued_ns: int = 1_000_000_000,
    admission_open_expires_ns: int = 2_000_000_000,
    reply_expires_ns: int = 121_000_000_000,
    selected_key: bytes = b"SHA256:" + b"A" * 43,
    nonce: bytes = b"\x05" * 32,
) -> bytes:
    """PUA v1 with the field order and bounds in popup_admission.cpp."""

    def blob(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    return b"".join(
        (
            b"PUA\x01" + bytes((purpose,)),
            request_id,
            blob(b"request-key"),
            blob(challenge_digest),
            blob(b"\x02" * 32),
            blob(reply_socket),
            reply_uid.to_bytes(4, "big"),
            reply_pid.to_bytes(8, "big"),
            (456).to_bytes(8, "big"),
            issued_ns.to_bytes(8, "big"),
            admission_open_expires_ns.to_bytes(8, "big"),
            reply_expires_ns.to_bytes(8, "big"),
            blob(b"issuer-broker"),
            blob(b"\x03" * 32),
            blob(b"seat-broker"),
            blob(selected_key),
            nonce,
        )
    )


def _target_exchange_result_record(*, operation: int = 2, outcome: bytes | None = None) -> bytes:
    """PTXR v1 binds an approve, cancel, or active-result outcome to its own purpose."""
    canonical_outcome = (
        b"PST\x01\x03"
        + b"R" * 16
        + b"T" * 16
        + b"N" * 32
        + b"D" * 32
        + b"\x03"
        + (0).to_bytes(4, "big")
    )
    embedded = canonical_outcome if outcome is None else outcome
    return b"PTXR\x01\xb8" + bytes((operation,)) + len(embedded).to_bytes(4, "big") + embedded


def _approval_record() -> bytes:
    """The distinct PAP v1 record bound to a target challenge digest."""
    return encode_approval_record(
        ApprovalRecord(
            protocol_version=1,
            request_id=bytes(range(16)),
            route_id=bytes(range(16, 32)),
            nonce=bytes(range(32)),
            selected_key=b"SHA256:selected",
            challenge_digest=bytes(range(32, 64)),
        )
    )


def _challenge_frame_with_boot_identity(
    *,
    purpose: BrokerPurpose,
    broker_boot_identity: bytes,
    environment_policy: bytes = b"stock-pkexec-v1",
) -> bytes:
    """Replace only the V1/V2-shared boot field while retaining canonical framing."""
    old = _challenge_frame(purpose, environment_policy=environment_policy)
    boot_offset = 4 + 4 + 1 + 16 + 32
    original_boot_length = int.from_bytes(old[boot_offset : boot_offset + 4], "big")
    payload = (
        old[4:boot_offset]
        + len(broker_boot_identity).to_bytes(4, "big")
        + broker_boot_identity
        + old[boot_offset + 4 + original_boot_length :]
    )
    return len(payload).to_bytes(4, "big") + payload


def _challenge_v2_frame(
    *,
    environment_policy: bytes = b"stock-pkexec-v1",
    broker_boot_identity: bytes = b"boot",
) -> bytes:
    """V1 invocation grammar with only the specified v2 origin binding added."""
    old = _challenge_frame_with_boot_identity(
        purpose=BrokerPurpose.CHALLENGE,
        broker_boot_identity=broker_boot_identity,
        environment_policy=environment_policy,
    )
    administrator_policy = b"\x00\x00\x00\x06policy"
    offset = old.index(administrator_policy) + len(administrator_policy)
    binding = bytes(range(32, 64))
    payload = (2).to_bytes(4, "big") + b"\x06" + old[9:offset] + binding + old[offset:]
    return len(payload).to_bytes(4, "big") + payload


def _challenge_v1_with_raw_boot_identity(boot_identity: bytes) -> bytes:
    """Return a structurally canonical V1 frame that only violates V1 boot text."""
    return _challenge_frame_with_boot_identity(
        purpose=BrokerPurpose.CHALLENGE,
        broker_boot_identity=boot_identity,
    )


@pytest.mark.parametrize(
    ("purpose", "purpose_code", "frame"),
    [
        pytest.param(
            "challenge",
            1,
            _challenge_frame(
                BrokerPurpose.CHALLENGE,
                environment_policy=b"\x00\xff" + bytes(range(1, 31)),
            ),
            id="v1",
        ),
        pytest.param(
            "challenge-v2",
            6,
            _challenge_v2_frame(
                environment_policy=b"\x00\xff" + bytes(range(1, 31)),
            ),
            id="v2",
        ),
    ],
)
def test_broker_challenge_signer_and_verifier_accept_binary_environment_hash(
    tmp_path: Path, purpose: str, purpose_code: int, frame: bytes
) -> None:
    """A binary environment hash, including NUL and invalid UTF-8, is signed byte-for-byte."""
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    signed = subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", purpose, "--key", str(key)],
        input=frame,
        capture_output=True,
        check=False,
    )
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    request = b"PVRQ\x01" + bytes((purpose_code,)) + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", purpose],
        input=request,
        capture_output=True,
        check=False,
    )
    assert verified.returncode == 0, verified.stderr.decode(errors="replace")


def _approval_v2_record(challenge: bytes) -> bytes:
    selected = b"SHA256:selected"
    return (
        b"PAP\x02" + (2).to_bytes(4, "big") + bytes(range(16))
        + bytes(range(16, 32)) + bytes(range(32))
        + len(selected).to_bytes(4, "big") + selected
        + hashlib.sha256(challenge).digest()
    )


def _replace_bytes(record: bytes, offset: int, size: int, value: bytes) -> bytes:
    assert len(value) == size
    return record[:offset] + value + record[offset + size:]


def _v2_challenge_zero_identifiers(frame: bytes) -> tuple[bytes, ...]:
    boot_length_offset = 4 + 4 + 1 + 16 + 32
    boot_length = int.from_bytes(
        frame[boot_length_offset : boot_length_offset + 4], "big"
    )
    route_id_offset = boot_length_offset + 4 + boot_length + 8
    caller_uid_offset = route_id_offset + 16 + 8
    for _ in range(3):
        size = int.from_bytes(frame[caller_uid_offset:caller_uid_offset + 4], "big")
        caller_uid_offset += 4 + size
    return (
        _replace_bytes(frame, 9, 16, bytes(16)),
        _replace_bytes(frame, 25, 32, bytes(32)),
        _replace_bytes(frame, route_id_offset, 16, bytes(16)),
        _replace_bytes(frame, caller_uid_offset, 4, bytes(4)),
    )


def _v2_approval_zero_identifiers(record: bytes) -> tuple[bytes, ...]:
    return (
        _replace_bytes(record, 8, 16, bytes(16)),
        _replace_bytes(record, 24, 16, bytes(16)),
        _replace_bytes(record, 40, 32, bytes(32)),
    )


def test_popup_admission_broker_signer_requires_canonical_pua_and_namespace(
    tmp_path: Path,
) -> None:
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    record = _popup_admission_record()
    signer = [
        str(proof / "privilege-broker-sign"),
        "--purpose",
        "popup-admission-v1",
        "--key",
        str(key),
    ]
    signed = subprocess.run(signer, input=record, capture_output=True, check=False)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")

    def request(value: bytes, signature: bytes) -> bytes:
        return b"PVRQ\x01\xb7" + b"".join(
            len(field).to_bytes(4, "big") + field
            for field in (public_key, value, signature)
        )

    verifier = [
        str(proof / "privilege-verify"),
        "--role",
        "broker",
        "--purpose",
        "popup-admission-v1",
    ]
    accepted = subprocess.run(
        verifier, input=request(record, signed.stdout), capture_output=True, check=False
    )
    assert accepted.returncode == 0, accepted.stderr.decode(errors="replace")
    assert accepted.stdout == (
        b"PVFY\x01\xb7"
        + len(public_key).to_bytes(4, "big")
        + public_key
        + len(record).to_bytes(4, "big")
        + record
    )
    for malformed in (
        record[:-1],
        record + b"x",
        _popup_admission_record(purpose=6),
        _popup_admission_record(request_id=bytes(16)),
        _popup_admission_record(challenge_digest=b"\x06" * 31),
        _popup_admission_record(reply_socket=b"/tmp/user-owned.sock"),
        _popup_admission_record(reply_uid=1000),
        _popup_admission_record(reply_pid=0),
        _popup_admission_record(admission_open_expires_ns=3_000_000_001),
        _popup_admission_record(admission_open_expires_ns=1_000_000_000),
        _popup_admission_record(reply_expires_ns=2_000_000_000),
        _popup_admission_record(reply_expires_ns=601_000_000_001),
        _popup_admission_record(selected_key=b"0406"),
        _popup_admission_record(nonce=bytes(32)),
    ):
        assert subprocess.run(
            signer, input=malformed, capture_output=True, check=False
        ).returncode != 0
    assert subprocess.run(
        verifier,
        input=request(record[:-1] + b"x", signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "origin"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "popup-admission-v1"],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0

    for label, malformed in enumerate(
        (
            _popup_admission_record(challenge_digest=b"\x06" * 31),
            _popup_admission_record(reply_uid=1000),
            _popup_admission_record(admission_open_expires_ns=3_000_000_001),
            _popup_admission_record(reply_expires_ns=2_000_000_000),
            _popup_admission_record(reply_expires_ns=601_000_000_001),
            _popup_admission_record(selected_key=b"0406"),
            _popup_admission_record(nonce=bytes(32)),
        )
    ):
        forged_file = tmp_path / f"malformed-{label}"
        forged_file.write_bytes(malformed)
        external = subprocess.run(
            [
                str(proof / "source/ssh-keygen"),
                "-Y",
                "sign",
                "-f",
                str(key),
                "-n",
                "omarchy-privilege-popup-admission-v1",
                str(forged_file),
            ],
            capture_output=True,
            check=False,
        )
        assert external.returncode == 0, external.stderr.decode(errors="replace")
        assert subprocess.run(
            verifier,
            input=request(malformed, _sshsig_raw(forged_file.with_suffix(".sig"))),
            capture_output=True,
            check=False,
        ).returncode != 0

    wrong_namespace_file = tmp_path / "wrong-namespace"
    wrong_namespace_file.write_bytes(record)
    external = subprocess.run(
        [
            str(proof / "source/ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            "omarchy-privilege-status-v1",
            str(wrong_namespace_file),
        ],
        capture_output=True,
        check=False,
    )
    assert external.returncode == 0, external.stderr.decode(errors="replace")
    assert subprocess.run(
        verifier,
        input=request(record, _sshsig_raw(wrong_namespace_file.with_suffix(".sig"))),
        capture_output=True,
        check=False,
    ).returncode != 0

    source = proof / "source"
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    fake_key = tmp_path / "fake-sk"
    fake_env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    generated_fake = subprocess.run(
        [
            str(source / "ssh-keygen"),
            "-q",
            "-t",
            "ed25519-sk",
            "-w",
            str(dummy),
            "-O",
            "verify-required",
            "-O",
            "application=ssh:ntw",
            "-N",
            "",
            "-f",
            str(fake_key),
        ],
        capture_output=True,
        check=False,
        env=fake_env,
    )
    assert generated_fake.returncode == 0, generated_fake.stderr.decode(errors="replace")
    assert subprocess.run(
        [
            str(proof / "privilege-broker-sign"),
            "--purpose",
            "popup-admission-v1",
            "--key",
            str(fake_key),
        ],
        input=record,
        capture_output=True,
        check=False,
    ).returncode != 0
    fake_record_file = tmp_path / "fake-sk-signed-pua"
    fake_record_file.write_bytes(record)
    fake_signed = subprocess.run(
        [
            str(source / "ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(fake_key),
            "-n",
            "omarchy-privilege-popup-admission-v1",
            str(fake_record_file),
        ],
        capture_output=True,
        check=False,
        env=fake_env,
    )
    assert fake_signed.returncode == 0, fake_signed.stderr.decode(errors="replace")
    fake_public_key = base64.b64decode(fake_key.with_suffix(".pub").read_text().split()[1])
    fake_signature = _sshsig_raw(fake_record_file.with_suffix(".sig"))
    fake_request = b"PVRQ\x01\xb7" + b"".join(
        len(field).to_bytes(4, "big") + field
        for field in (fake_public_key, record, fake_signature)
    )
    assert subprocess.run(
        verifier,
        input=fake_request,
        capture_output=True,
        check=False,
    ).returncode != 0


def test_target_exchange_result_broker_signer_has_its_own_canonical_purpose(
    tmp_path: Path,
) -> None:
    """PTXR results use byte 0xB8 and cannot share the popup-admission domain."""
    proof = _require_crypto_proof()
    key = tmp_path / "target-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    signer = [
        str(proof / "privilege-broker-sign"),
        "--purpose",
        "target-exchange-result-v1",
        "--key",
        str(key),
    ]

    def request(value: bytes, signature: bytes) -> bytes:
        return b"PVRQ\x01\xb8" + b"".join(
            len(field).to_bytes(4, "big") + field for field in (public_key, value, signature)
        )

    verifier = [
        str(proof / "privilege-verify"),
        "--role",
        "broker",
        "--purpose",
        "target-exchange-result-v1",
    ]
    for operation in (2, 3, 4):
        record = _target_exchange_result_record(operation=operation)
        signed = subprocess.run(signer, input=record, capture_output=True, check=False)
        assert signed.returncode == 0, signed.stderr.decode(errors="replace")
        accepted = subprocess.run(
            verifier, input=request(record, signed.stdout), capture_output=True, check=False
        )
        assert accepted.returncode == 0, accepted.stderr.decode(errors="replace")
        assert accepted.stdout == (
            b"PVFY\x01\xb8"
            + len(public_key).to_bytes(4, "big")
            + public_key
            + len(record).to_bytes(4, "big")
            + record
        )

    for malformed in (
        record[:-1],
        record + b"x",
        _replace_bytes(record, 5, 1, b"\xb7"),
        _replace_bytes(record, 6, 1, b"\x01"),
        _replace_bytes(record, 6, 1, b"\x05"),
        _replace_bytes(record, 15, 1, b"\x05"),
        _target_exchange_result_record(outcome=record[11:-1]),
    ):
        assert subprocess.run(
            signer, input=malformed, capture_output=True, check=False
        ).returncode != 0
    assert subprocess.run(
        [
            str(proof / "privilege-verify"),
            "--role",
            "broker",
            "--purpose",
            "popup-admission-v1",
        ],
        input=request(record, signed.stdout),
        capture_output=True,
        check=False,
    ).returncode != 0

    wrong_namespace_file = tmp_path / "wrong-target-result-namespace"
    wrong_namespace_file.write_bytes(record)
    external = subprocess.run(
        [
            str(proof / "source/ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            "omarchy-privilege-popup-admission-v1",
            str(wrong_namespace_file),
        ],
        capture_output=True,
        check=False,
    )
    assert external.returncode == 0, external.stderr.decode(errors="replace")
    assert subprocess.run(
        verifier,
        input=request(record, _sshsig_raw(wrong_namespace_file.with_suffix(".sig"))),
        capture_output=True,
        check=False,
    ).returncode != 0


def test_v2_broker_challenge_with_raw_boot_identity_uses_exact_schema_and_namespace(
    tmp_path: Path,
) -> None:
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True, check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    boot_identity = b"\x00\xff" + bytes(range(30))
    frame = _challenge_v2_frame(broker_boot_identity=boot_identity)
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    signer = [str(proof / "privilege-broker-sign"), "--purpose", "challenge-v2", "--key", str(key)]
    signed = subprocess.run(signer, input=frame, capture_output=True, check=False)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    request = b"PVRQ\x01\x06" + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "challenge-v2"],
        input=request, capture_output=True, check=False,
    )
    assert verified.returncode == 0, verified.stderr.decode(errors="replace")
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "challenge"],
        input=request, capture_output=True, check=False,
    ).returncode != 0
    v1_labeled_request = request[:5] + b"\x01" + request[6:]
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "challenge"],
        input=v1_labeled_request, capture_output=True, check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "challenge-v2"],
        input=request, capture_output=True, check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "challenge", "--key", str(key)],
        input=frame, capture_output=True, check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "challenge", "--key", str(key)],
        input=_challenge_v1_with_raw_boot_identity(boot_identity),
        capture_output=True,
        check=False,
    ).returncode != 0
    binding_start = frame.index(bytes(range(32, 64)))
    argc_offset = binding_start + 32
    short_binding = frame[4:binding_start] + frame[binding_start + 1:]
    stdin_offset = frame.rindex(b"\x00\x00\x00\x00\x09requester")
    for index, malformed in enumerate((
        frame[:8] + b"\x01" + frame[9:],  # v2 version with v1 purpose
        frame[:4] + (1).to_bytes(4, "big") + frame[8:],  # v1 version with v2 purpose
        frame[:-1],
        frame + b"x",
        len(short_binding).to_bytes(4, "big") + short_binding,
        frame[:argc_offset] + (65).to_bytes(4, "big") + frame[argc_offset + 4:],
        frame[:stdin_offset] + b"\x01" + frame[stdin_offset + 1:],
        *_v2_challenge_zero_identifiers(frame),
    )):
        refused = subprocess.run(signer, input=malformed, capture_output=True, check=False)
        assert refused.returncode != 0, index
    for index, malformed in enumerate((
        frame[:4] + (1).to_bytes(4, "big") + frame[8:],
        *_v2_challenge_zero_identifiers(frame),
    )):
        malformed_file = tmp_path / f"externally-signed-malformed-{index}"
        malformed_file.write_bytes(malformed)
        external = subprocess.run(
            [str(proof / "source/ssh-keygen"), "-Y", "sign", "-f", str(key),
             "-n", "omarchy-privilege-challenge-v2", str(malformed_file)],
            capture_output=True, check=False,
        )
        assert external.returncode == 0, external.stderr.decode(errors="replace")
        malformed_request = b"PVRQ\x01\x06" + b"".join(
            len(value).to_bytes(4, "big") + value
            for value in (public_key, malformed_file.read_bytes(),
                          _sshsig_raw(malformed_file.with_suffix(".sig")))
        )
        assert subprocess.run(
            [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "challenge-v2"],
            input=malformed_request, capture_output=True, check=False,
        ).returncode != 0


def test_v2_approval_signer_and_verifier_require_pap2_up_uv(tmp_path: Path) -> None:
    proof = _require_crypto_proof()
    source = proof / "source"
    key = tmp_path / "approval"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ, "DISPLAY": ":proof", "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force", "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    generated = subprocess.run(
        [str(source / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
         "-O", "verify-required", "-O", "application=ssh:ntw", "-N", "", "-f", str(key)],
        capture_output=True, check=False, env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    frame = _approval_v2_record(_challenge_v2_frame())
    admission_fd, _ = _pipe(b"A")
    pin_fd, _ = _pipe(b"1234")
    signed = subprocess.run(
        [str(proof / "privilege-sign"), "--purpose", "approval-v2", "--handle", str(key),
         "--provider", str(dummy), "--admission-fd", str(admission_fd), "--pin-fd", str(pin_fd)],
        input=frame, capture_output=True, check=False, env=env, pass_fds=(admission_fd, pin_fd),
    )
    os.close(admission_fd)
    os.close(pin_fd)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    request = b"PVRQ\x01\x07" + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval-v2"],
        input=request, capture_output=True, check=False,
    ).returncode == 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
        input=request, capture_output=True, check=False,
    ).returncode != 0
    v1_labeled_request = request[:5] + b"\x04" + request[6:]
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
        input=v1_labeled_request, capture_output=True, check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "approval-v2"],
        input=request, capture_output=True, check=False,
    ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "approval-v2", "--key", str(key)],
        input=frame, capture_output=True, check=False,
    ).returncode != 0
    for wrong_version in (_approval_record(), frame[:3] + b"\x01" + frame[4:]):
        admission_fd, _ = _pipe(b"A")
        pin_fd, _ = _pipe(b"1234")
        refused = subprocess.run(
            [str(proof / "privilege-sign"), "--purpose", "approval-v2", "--handle", str(key),
             "--provider", str(dummy), "--admission-fd", str(admission_fd), "--pin-fd", str(pin_fd)],
            input=wrong_version, capture_output=True, check=False, env=env,
            pass_fds=(admission_fd, pin_fd),
        )
        assert refused.returncode != 0
        assert os.read(admission_fd, 1) == b"A"
        assert os.read(pin_fd, 4) == b"1234"
        os.close(admission_fd)
        os.close(pin_fd)
    for index, malformed in enumerate(_v2_approval_zero_identifiers(frame)):
        malformed_file = tmp_path / f"externally-signed-pap2-{index}"
        malformed_file.write_bytes(malformed)
        external = subprocess.run(
            [str(source / "ssh-keygen"), "-Y", "sign", "-f", str(key),
             "-n", "omarchy-privilege-approval-v2", str(malformed_file)],
            capture_output=True, check=False, env=env,
        )
        assert external.returncode == 0, external.stderr.decode(errors="replace")
        malformed_request = b"PVRQ\x01\x07" + b"".join(
            len(value).to_bytes(4, "big") + value
            for value in (public_key, malformed,
                          _sshsig_raw(malformed_file.with_suffix(".sig")))
        )
        assert subprocess.run(
            [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval-v2"],
            input=malformed_request, capture_output=True, check=False,
        ).returncode != 0
    admission_fd, _ = _pipe(b"A")
    pin_fd, _ = _pipe(b"1234")
    v1_signer = subprocess.run(
        [str(proof / "privilege-sign"), "--purpose", "approval", "--handle", str(key),
         "--provider", str(dummy), "--admission-fd", str(admission_fd), "--pin-fd", str(pin_fd)],
        input=frame, capture_output=True, check=False, env=env,
        pass_fds=(admission_fd, pin_fd),
    )
    assert v1_signer.returncode != 0
    assert os.read(admission_fd, 1) == b"A"
    assert os.read(pin_fd, 4) == b"1234"
    os.close(admission_fd)
    os.close(pin_fd)
    for malformed in (
        frame[:3] + b"\x01" + frame[4:],
        frame[:4] + (1).to_bytes(4, "big") + frame[8:],
        frame[:-1], frame + b"x", frame[:72] + (0).to_bytes(4, "big") + frame[76:],
        *_v2_approval_zero_identifiers(frame),
    ):
        admission_fd, _ = _pipe(b"A")
        pin_fd, _ = _pipe(b"1234")
        refused = subprocess.run(
            [str(proof / "privilege-sign"), "--purpose", "approval-v2", "--handle", str(key),
             "--provider", str(dummy), "--admission-fd", str(admission_fd), "--pin-fd", str(pin_fd)],
            input=malformed, capture_output=True, check=False, env=env,
            pass_fds=(admission_fd, pin_fd),
        )
        assert refused.returncode != 0
        assert os.read(admission_fd, 1) == b"A"
        assert os.read(pin_fd, 4) == b"1234"
        os.close(admission_fd)
        os.close(pin_fd)


def _malformed_approval_records() -> tuple[bytes, ...]:
    record = _approval_record()
    return (
        b"POR\x01" + record[4:],
        record[:4] + b"\x00\x00\x00\x02" + record[8:],
        record[:20],
        record[:65],
        record[:72] + b"\x00\x00\x00\x00" + record[91:],
        record[:72] + b"\x00\x01\x00\x01" + record[76:],
        record[:80] + b"\x00" + record[81:],
        record[:-1],
        record + b"x",
        _challenge_frame(BrokerPurpose.APPROVAL),
    )


def _v4_schema() -> dict[str, object]:
    path = Path(__file__).parents[1] / "privilege/protocol-v4.json"
    decoded = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(decoded, dict)
    return cast("dict[str, object]", decoded)


def _v4_golden_challenge() -> bytes:
    return bytes.fromhex(str(_v4_schema()["golden_vector_hex"]))


def _v4_golden_approval() -> bytes:
    section = _v4_schema()["approval_record"]
    assert isinstance(section, dict)
    return bytes.fromhex(str(cast("dict[str, object]", section)["golden_vector_hex"]))


def _v4_negative_frames() -> list[tuple[str, bytes]]:
    golden = _v4_golden_challenge()
    vectors = _v4_schema()["negative_vectors"]
    assert isinstance(vectors, list)
    frames: list[tuple[str, bytes]] = []
    for item in cast("list[dict[str, object]]", vectors):
        offset = item["offset"]
        assert isinstance(offset, int)
        match item["operation"]:
            case "replace":
                value = bytes.fromhex(str(item["value_hex"]))
                frame = golden[:offset] + value + golden[offset + len(value) :]
            case "append":
                frame = golden + bytes.fromhex(str(item["value_hex"]))
            case "truncate":
                frame = golden[: len(golden) - offset]
            case other:
                raise AssertionError(other)
        frames.append((str(item["name"]), frame))
    return frames


def _generate_broker_key(tmp_path: Path) -> Path:
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True, check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    return key


def test_v4_broker_challenge_signs_and_verifies_under_challenge_v4(tmp_path: Path) -> None:
    proof = _require_crypto_proof()
    key = _generate_broker_key(tmp_path)
    frame = _v4_golden_challenge()
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    signer = [str(proof / "privilege-broker-sign"), "--purpose", "challenge-v4", "--key", str(key)]
    signed = subprocess.run(signer, input=frame, capture_output=True, check=False)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    request = b"PVRQ\x01\x08" + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    verifier = [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "challenge-v4"]
    verified = subprocess.run(verifier, input=request, capture_output=True, check=False)
    assert verified.returncode == 0, verified.stderr.decode(errors="replace")
    # The signature is bound to the v4 namespace and purpose, so no other label accepts it.
    for other_purpose, other_byte in (("challenge-v2", b"\x06"), ("challenge", b"\x01")):
        relabeled = request[:5] + other_byte + request[6:]
        assert subprocess.run(
            [str(proof / "privilege-verify"), "--role", "broker", "--purpose", other_purpose],
            input=relabeled, capture_output=True, check=False,
        ).returncode != 0
    assert subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "challenge-v4"],
        input=request, capture_output=True, check=False,
    ).returncode != 0
    # A v2 signing purpose refuses the v4 frame and the v4 purpose refuses the v2 frame.
    assert subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "challenge-v2", "--key", str(key)],
        input=frame, capture_output=True, check=False,
    ).returncode != 0
    assert subprocess.run(
        signer, input=_challenge_v2_frame(), capture_output=True, check=False,
    ).returncode != 0
    # The v4 approval purpose is never a broker signing purpose.
    assert subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "approval-v4", "--key", str(key)],
        input=_v4_golden_approval(), capture_output=True, check=False,
    ).returncode != 0


def test_v4_challenge_parser_refuses_negative_vectors(tmp_path: Path) -> None:
    proof = _require_crypto_proof()
    key = _generate_broker_key(tmp_path)
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    frames = _v4_negative_frames()
    assert len(frames) >= 12
    for name, frame in frames:
        assert subprocess.run(
            [str(proof / "privilege-broker-sign"), "--purpose", "challenge-v4", "--key", str(key)],
            input=frame, capture_output=True, check=False,
        ).returncode != 0, name
        # The signature itself is valid, so only the verifier's parser can refuse the record.
        malformed_file = tmp_path / f"externally-signed-v4-{name}"
        malformed_file.write_bytes(frame)
        external = subprocess.run(
            [str(proof / "source/ssh-keygen"), "-Y", "sign", "-f", str(key),
             "-n", "omarchy-privilege-challenge-v4", str(malformed_file)],
            capture_output=True, check=False,
        )
        assert external.returncode == 0, external.stderr.decode(errors="replace")
        request = b"PVRQ\x01\x08" + b"".join(
            len(value).to_bytes(4, "big") + value
            for value in (public_key, frame, _sshsig_raw(malformed_file.with_suffix(".sig")))
        )
        assert subprocess.run(
            [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "challenge-v4"],
            input=request, capture_output=True, check=False,
        ).returncode != 0, name


def test_v4_approval_signer_and_verifier_require_pap4_up_uv(tmp_path: Path) -> None:
    proof = _require_crypto_proof()
    source = proof / "source"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ, "DISPLAY": ":proof", "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force", "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }

    def make_key(name: str, *options: str) -> Path:
        path = tmp_path / name
        generated = subprocess.run(
            [str(source / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
             "-O", "application=ssh:ntw", *options, "-N", "", "-f", str(path)],
            capture_output=True, check=False, env=env,
        )
        assert generated.returncode == 0, generated.stderr.decode(errors="replace")
        return path

    def sign(purpose: str, key: Path, record: bytes) -> subprocess.CompletedProcess[bytes]:
        admission_fd, _ = _pipe(b"A")
        pin_fd, _ = _pipe(b"1234")
        try:
            return subprocess.run(
                [str(proof / "privilege-sign"), "--purpose", purpose, "--handle", str(key),
                 "--provider", str(dummy), "--admission-fd", str(admission_fd),
                 "--pin-fd", str(pin_fd)],
                input=record, capture_output=True, check=False, env=env,
                pass_fds=(admission_fd, pin_fd),
            )
        finally:
            os.close(admission_fd)
            os.close(pin_fd)

    def verify(purpose: str, role: str, wire: bytes, key: bytes, record: bytes,
               signature: bytes) -> int:
        request = b"PVRQ\x01" + wire + b"".join(
            len(value).to_bytes(4, "big") + value for value in (key, record, signature)
        )
        return subprocess.run(
            [str(proof / "privilege-verify"), "--role", role, "--purpose", purpose],
            input=request, capture_output=True, check=False,
        ).returncode

    key = make_key("approval", "-O", "verify-required")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])
    record = _v4_golden_approval()
    signed = sign("approval-v4", key, record)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    assert verify("approval-v4", "approval", b"\x09", public_key, record, signed.stdout) == 0
    # The record and the signature are bound to purpose nine under both roles and labels.
    assert verify("approval-v2", "approval", b"\x07", public_key, record, signed.stdout) != 0
    assert verify("approval-v4", "broker", b"\x09", public_key, record, signed.stdout) != 0
    assert verify("approval-v4", "approval", b"\x07", public_key, record, signed.stdout) != 0

    # A PAP v2 record and a PAP v4 record each refuse the other purpose, before any PIN is read.
    v2_record = _approval_v2_record(_challenge_v2_frame())
    for purpose, wrong in (("approval-v2", record), ("approval-v4", v2_record)):
        admission_fd, _ = _pipe(b"A")
        pin_fd, _ = _pipe(b"1234")
        refused = subprocess.run(
            [str(proof / "privilege-sign"), "--purpose", purpose, "--handle", str(key),
             "--provider", str(dummy), "--admission-fd", str(admission_fd),
             "--pin-fd", str(pin_fd)],
            input=wrong, capture_output=True, check=False, env=env,
            pass_fds=(admission_fd, pin_fd),
        )
        assert refused.returncode != 0, purpose
        assert os.read(admission_fd, 1) == b"A"
        assert os.read(pin_fd, 4) == b"1234"
        os.close(admission_fd)
        os.close(pin_fd)

    # Malformed PAP v4 records never reach the PIN.
    used_key_length = record.index(b"SHA256:fixture-0406") - 4
    zero_request_id = _replace_bytes(record, 8, 16, bytes(16))
    zero_route_id = _replace_bytes(record, 24, 16, bytes(16))
    zero_nonce = _replace_bytes(record, 40, 32, bytes(32))
    empty_key = record[:used_key_length] + bytes(4) + record[used_key_length + 4 + 19 :]
    for malformed in (
        record[:-1], record + b"x", zero_request_id, zero_route_id, zero_nonce, empty_key,
        record[:3] + b"\x02" + record[4:], record[:4] + (2).to_bytes(4, "big") + record[8:],
    ):
        admission_fd, _ = _pipe(b"A")
        pin_fd, _ = _pipe(b"1234")
        refused = subprocess.run(
            [str(proof / "privilege-sign"), "--purpose", "approval-v4", "--handle", str(key),
             "--provider", str(dummy), "--admission-fd", str(admission_fd),
             "--pin-fd", str(pin_fd)],
            input=malformed, capture_output=True, check=False, env=env,
            pass_fds=(admission_fd, pin_fd),
        )
        assert refused.returncode != 0
        assert os.read(admission_fd, 1) == b"A"
        assert os.read(pin_fd, 4) == b"1234"
        os.close(admission_fd)
        os.close(pin_fd)

    # A signature made without user verification fails verification, as does another application.
    weak_key = make_key("approval-no-uv")
    weak_public = base64.b64decode(weak_key.with_suffix(".pub").read_text().split()[1])
    weak_file = tmp_path / "pap4-no-uv"
    weak_file.write_bytes(record)
    weak = subprocess.run(
        [str(source / "ssh-keygen"), "-Y", "sign", "-f", str(weak_key),
         "-n", "omarchy-privilege-approval-v4", str(weak_file)],
        capture_output=True, check=False, env=env,
    )
    assert weak.returncode == 0, weak.stderr.decode(errors="replace")
    weak_signature = _sshsig_raw(weak_file.with_suffix(".sig"))
    assert verify("approval-v4", "approval", b"\x09", weak_public, record, weak_signature) != 0

    wrong_app = tmp_path / "wrong-application"
    generated = subprocess.run(
        [str(source / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
         "-O", "verify-required", "-O", "application=ssh:other", "-N", "", "-f", str(wrong_app)],
        capture_output=True, check=False, env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    refused_app = sign("approval-v4", wrong_app, record)
    assert refused_app.returncode != 0

    def raw_signature(key_path: Path, name: str) -> bytes:
        message = tmp_path / name
        message.write_bytes(record)
        signed_raw = subprocess.run(
            [str(source / "ssh-keygen"), "-Y", "sign", "-f", str(key_path),
             "-n", "omarchy-privilege-approval-v4", str(message)],
            capture_output=True, check=False, env=env,
        )
        assert signed_raw.returncode == 0, signed_raw.stderr.decode(errors="replace")
        return _sshsig_raw(message.with_suffix(".sig"))

    # Positive control: the good verify-required ssh:ntw key, signed the same way over the same
    # record, verifies. So the two refusals below come from the missing flag and the application.
    good_signature = raw_signature(key, "pap4-good")
    assert verify("approval-v4", "approval", b"\x09", public_key, record, good_signature) == 0

    # The verifier itself refuses what privilege-sign would never produce: a PAP v4 signature
    # made without user presence, and one from a key enrolled for an application other than
    # ssh:ntw, each validly signed over the exact record under the approval-v4 namespace.
    no_touch = make_key("approval-no-up", "-O", "no-touch-required", "-O", "verify-required")
    no_touch_public = base64.b64decode(no_touch.with_suffix(".pub").read_text().split()[1])
    no_touch_signature = raw_signature(no_touch, "pap4-no-up")
    assert verify(
        "approval-v4", "approval", b"\x09", no_touch_public, record, no_touch_signature
    ) != 0
    wrong_app_public = base64.b64decode(wrong_app.with_suffix(".pub").read_text().split()[1])
    wrong_app_signature = raw_signature(wrong_app, "pap4-wrong-application")
    assert verify(
        "approval-v4", "approval", b"\x09", wrong_app_public, record, wrong_app_signature
    ) != 0


def _pipe(value: bytes) -> tuple[int, int]:
    read_fd, write_fd = os.pipe()
    os.write(write_fd, value)
    os.close(write_fd)
    return read_fd, write_fd


def _require_crypto_proof() -> Path:
    configured_proof = os.environ.get("OMARCHY_PRIVILEGE_CRYPTO_PROOF")
    if not configured_proof:
        pytest.skip("set OMARCHY_PRIVILEGE_CRYPTO_PROOF to run the fake-provider proof")
    proof = Path(configured_proof).resolve()
    if not proof.is_dir():
        pytest.fail(f"configured fake-provider proof is not a directory: {proof}")
    return proof


@pytest.mark.parametrize("configured_proof", [None, ""], ids=["unset", "empty"])
def test_fake_provider_proof_requires_a_nonempty_explicit_opt_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    configured_proof: str | None,
) -> None:
    """Unset or empty opt-in skips even when the current directory resembles a proof."""
    (tmp_path / "source").mkdir()
    (tmp_path / "privilege-sign").touch()
    monkeypatch.chdir(tmp_path)
    if configured_proof is None:
        monkeypatch.delenv("OMARCHY_PRIVILEGE_CRYPTO_PROOF", raising=False)
    else:
        monkeypatch.setenv("OMARCHY_PRIVILEGE_CRYPTO_PROOF", configured_proof)

    with pytest.raises(pytest.skip.Exception, match="OMARCHY_PRIVILEGE_CRYPTO_PROOF"):
        _require_crypto_proof()


def test_fake_provider_proof_rejects_a_configured_missing_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A misspelled proof path must fail instead of silently skipping fake-provider coverage."""
    monkeypatch.setenv("OMARCHY_PRIVILEGE_CRYPTO_PROOF", str(tmp_path / "missing-proof"))

    with pytest.raises(pytest.fail.Exception, match="configured fake-provider proof"):
        _require_crypto_proof()


def test_fake_provider_proof_uses_an_explicit_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An explicit directory remains available without generated proof artifacts."""
    proof = tmp_path / "proof"
    proof.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OMARCHY_PRIVILEGE_CRYPTO_PROOF", str(proof))

    assert _require_crypto_proof() == proof


@pytest.mark.parametrize(
    ("options", "accepted"),
    [
        pytest.param(("verify-required",), True, id="up-and-uv"),
        pytest.param((), False, id="up-only"),
        pytest.param(("no-touch-required", "verify-required"), False, id="uv-only"),
        pytest.param(("no-touch-required",), False, id="neither"),
    ],
)
@pytest.mark.parametrize("approval_version", [1, 2], ids=["pap-v1", "pap-v2"])
def test_fake_provider_cryptographically_checks_each_approval_flag_combination(
    tmp_path: Path, options: tuple[str, ...], accepted: bool, approval_version: int
) -> None:
    """Dropping UP or UV enforcement would accept the matching dummy-SK signature."""
    proof = _require_crypto_proof()
    source = proof / "source"
    key = tmp_path / "approval"
    message = tmp_path / "message"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    message.write_bytes(
        _approval_record() if approval_version == 1
        else _approval_v2_record(_challenge_v2_frame())
    )
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    option_args = [value for option in options for value in ("-O", option)]
    generated = subprocess.run(
        [
            str(source / "ssh-keygen"),
            "-q",
            "-t",
            "ed25519-sk",
            "-w",
            str(dummy),
            *option_args,
            "-O",
            "application=ssh:ntw",
            "-N",
            "",
            "-f",
            str(key),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")
    signed = subprocess.run(
        [
            str(source / "ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            f"omarchy-privilege-approval-v{approval_version}",
            str(message),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    record = message.read_bytes()
    request = b"PVRQ\x01" + bytes((4 if approval_version == 1 else 7,)) + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (public_key, record, _sshsig_raw(message.with_suffix(".sig")))
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose",
         "approval" if approval_version == 1 else "approval-v2"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert (verified.returncode == 0) is accepted, verified.stderr.decode(
        "utf-8", errors="replace"
    )
    wrong_namespace = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "route"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert wrong_namespace.returncode != 0


_APPROVAL_PURPOSE_FIELDS: dict[str, tuple[int, str]] = {
    "approval": (4, "omarchy-privilege-approval-v1"),
    "approval-v2": (7, "omarchy-privilege-approval-v2"),
    "approval-v4": (9, "omarchy-privilege-approval-v4"),
}


def _approval_message(purpose: str) -> bytes:
    if purpose == "approval":
        return _approval_record()
    if purpose == "approval-v2":
        return _approval_v2_record(_challenge_v2_frame())
    if purpose == "approval-v4":
        return _v4_golden_approval()
    raise AssertionError(purpose)


def _approval_proof_env(proof: Path, askpass: Path) -> dict[str, str]:
    dummy = proof / "source/regress/misc/sk-dummy/sk-dummy.so"
    return {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(proof / "source/ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }


def _write_askpass(path: Path) -> None:
    path.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    path.chmod(0o700)


def _make_approval_key(
    proof: Path, path: Path, options: tuple[str, ...], env: dict[str, str]
) -> None:
    dummy = proof / "source/regress/misc/sk-dummy/sk-dummy.so"
    option_args = [value for option in options for value in ("-O", option)]
    generated = subprocess.run(
        [
            str(proof / "source/ssh-keygen"),
            "-q",
            "-t",
            "ed25519-sk",
            "-w",
            str(dummy),
            *option_args,
            "-O",
            "application=ssh:ntw",
            "-N",
            "",
            "-f",
            str(path),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")


def _verify_approval_flags(
    tmp_path: Path, purpose: str, options: tuple[str, ...], mode: str | None
) -> int:
    """Sign one dummy key and return the approval verifier's status for that mode."""
    proof = _require_crypto_proof()
    askpass = tmp_path / "askpass"
    _write_askpass(askpass)
    env = _approval_proof_env(proof, askpass)
    label = "argc5" if mode is None else mode
    option_label = "-".join(options) if options else "presence"
    key = tmp_path / f"approval-{purpose}-{label}-{option_label}"
    _make_approval_key(proof, key, options, env)
    record = _approval_message(purpose)
    message = tmp_path / f"message-{purpose}-{label}-{option_label}"
    message.write_bytes(record)
    purpose_code, namespace = _APPROVAL_PURPOSE_FIELDS[purpose]
    signed = subprocess.run(
        [
            str(proof / "source/ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            namespace,
            str(message),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    request = b"PVRQ\x01" + bytes((purpose_code,)) + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (public_key, record, _sshsig_raw(message.with_suffix(".sig")))
    )
    command = [str(proof / "privilege-verify"), "--role", "approval", "--purpose", purpose]
    if mode is not None:
        command.extend(["--verification", mode])
    verified = subprocess.run(command, input=request, capture_output=True, check=False)
    return verified.returncode


class _TouchSignature(NamedTuple):
    returncode: int
    stdout: bytes
    stderr: bytes
    pin_left: bytes
    diagnostic: bytes


def _sign_approval_mode(
    proof: Path,
    key: Path,
    record: bytes,
    purpose: str,
    mode: str,
    env: dict[str, str],
    *,
    diagnostic: bool,
) -> _TouchSignature:
    """Sign with the helper. Touch mode must leave the PIN pipe unread."""
    admission_fd, _closed_admission = _pipe(b"A")
    pin_fd, _closed_pin = _pipe(b"1234")
    diagnostic_read, diagnostic_write = os.pipe()
    dummy = proof / "source/regress/misc/sk-dummy/sk-dummy.so"
    command = [
        str(proof / "privilege-sign"),
        "--purpose",
        purpose,
        "--handle",
        str(key),
        "--provider",
        str(dummy),
        "--admission-fd",
        str(admission_fd),
        "--pin-fd",
        str(pin_fd),
    ]
    if diagnostic:
        command.extend(["--diagnostic-fd", "5", "--verification", mode])
    else:
        command.extend(["--verification", mode])

    def move_diagnostic() -> None:
        os.dup2(diagnostic_write, 5)
        if diagnostic_write != 5:
            os.close(diagnostic_write)

    passed = (admission_fd, pin_fd, diagnostic_write) if diagnostic else (admission_fd, pin_fd)
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        pass_fds=passed,
        preexec_fn=move_diagnostic if diagnostic else None,
    )
    os.close(diagnostic_write)
    try:
        stdout, stderr = process.communicate(input=record, timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise
    code = process.returncode
    assert code is not None
    pin_left = os.read(pin_fd, 4)
    os.close(admission_fd)
    os.close(pin_fd)
    reported = os.read(diagnostic_read, 9) if diagnostic else b""
    os.close(diagnostic_read)
    return _TouchSignature(code, stdout, stderr, pin_left, reported)


@pytest.mark.parametrize("purpose", ["approval", "approval-v2", "approval-v4"])
def test_touch_mode_accepts_presence_without_verification(tmp_path: Path, purpose: str) -> None:
    """A touch target accepts a presence-only ssh:ntw signature for every approval purpose."""
    assert _verify_approval_flags(tmp_path, purpose, (), "touch") == 0


@pytest.mark.parametrize("purpose", ["approval", "approval-v2", "approval-v4"])
def test_touch_mode_accepts_presence_and_verification(tmp_path: Path, purpose: str) -> None:
    """A PIN signature still counts when the target asked for touch."""
    assert _verify_approval_flags(tmp_path, purpose, ("verify-required",), "touch") == 0


@pytest.mark.parametrize("purpose", ["approval", "approval-v2", "approval-v4"])
def test_touch_mode_rejects_no_presence(tmp_path: Path, purpose: str) -> None:
    """Touch mode still requires the user to touch the key."""
    assert _verify_approval_flags(tmp_path, purpose, ("no-touch-required",), "touch") == 1


@pytest.mark.parametrize("purpose", ["approval", "approval-v2", "approval-v4"])
def test_pin_mode_rejects_presence_without_verification(tmp_path: Path, purpose: str) -> None:
    """PIN mode, including the original five-argument command, refuses a touch-only signature."""
    assert _verify_approval_flags(tmp_path, purpose, (), "pin") == 1
    assert _verify_approval_flags(tmp_path, purpose, (), None) == 1
    assert _verify_approval_flags(tmp_path, purpose, ("verify-required",), "pin") == 0
    assert _verify_approval_flags(tmp_path, purpose, ("verify-required",), None) == 0


@pytest.mark.parametrize("purpose", ["approval", "approval-v2", "approval-v4"])
def test_touch_mode_signing_skips_the_pin(tmp_path: Path, purpose: str) -> None:
    """Touch signing leaves the PIN unread and produces a signature PIN mode refuses."""
    proof = _require_crypto_proof()
    askpass = tmp_path / "askpass"
    _write_askpass(askpass)
    env = _approval_proof_env(proof, askpass)
    key = tmp_path / "approval"
    _make_approval_key(proof, key, (), env)
    record = _approval_message(purpose)
    for diagnostic in (False, True):
        signed = _sign_approval_mode(
            proof, key, record, purpose, "touch", env, diagnostic=diagnostic
        )
        assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
        assert signed.pin_left == b"1234"
        assert signed.diagnostic == b""
        public_key = base64.b64decode(
            key.with_suffix(".pub").read_text().split()[1], validate=True
        )
        purpose_code, _namespace = _APPROVAL_PURPOSE_FIELDS[purpose]
        request = b"PVRQ\x01" + bytes((purpose_code,)) + b"".join(
            len(value).to_bytes(4, "big") + value
            for value in (public_key, record, signed.stdout)
        )
        accepted = subprocess.run(
            [
                str(proof / "privilege-verify"),
                "--role",
                "approval",
                "--purpose",
                purpose,
                "--verification",
                "touch",
            ],
            input=request,
            capture_output=True,
            check=False,
        )
        refused = subprocess.run(
            [str(proof / "privilege-verify"), "--role", "approval", "--purpose", purpose],
            input=request,
            capture_output=True,
            check=False,
        )
        assert accepted.returncode == 0, accepted.stderr.decode("utf-8", errors="replace")
        assert refused.returncode == 1


def test_fake_provider_privilege_sign_consumes_admission_and_pin_before_one_signature(
    tmp_path: Path,
) -> None:
    """Opening the handle before admission or reusing a PIN must not produce a signature."""
    proof = _require_crypto_proof()
    source = proof / "source"
    key = tmp_path / "approval"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    generated = subprocess.run(
        [
            str(source / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
            "-O", "verify-required", "-O", "application=ssh:ntw",
            "-N", "", "-f", str(key),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")
    frame = _approval_record()
    admission_fd, _ = _pipe(b"A")
    pin_fd, _ = _pipe(b"1234")
    signed = subprocess.run(
        [
            str(proof / "privilege-sign"), "--purpose", "approval", "--handle", str(key),
            "--provider", str(dummy), "--admission-fd", str(admission_fd), "--pin-fd", str(pin_fd),
        ],
        input=frame,
        capture_output=True,
        check=False,
        env=env,
        pass_fds=(admission_fd, pin_fd),
    )
    os.close(admission_fd)
    os.close(pin_fd)
    assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    request = b"PVRQ\x01\x04" + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert verified.returncode == 0, verified.stderr.decode("utf-8", errors="replace")
    refused = subprocess.run(
        [
            str(proof / "privilege-sign"), "--purpose", "approval", "--handle", str(key),
            "--provider", str(dummy), "--admission-fd", "3", "--pin-fd", "4",
        ],
        input=b"\x00\x00\x00\x02x",
        capture_output=True,
        check=False,
        env=env,
    )
    assert refused.returncode != 0


def test_malformed_approval_records_leave_admission_and_pin_unread(tmp_path: Path) -> None:
    """The signer rejects a non-PAP record before touching a PIN or handle."""
    proof = _require_crypto_proof()
    for record in _malformed_approval_records():
        admission_fd, _ = _pipe(b"A")
        pin_fd, _ = _pipe(b"1234")
        refused = subprocess.run(
            [
                str(proof / "privilege-sign"), "--purpose", "approval", "--handle",
                str(tmp_path / "unopened-handle"), "--provider",
                str(proof / "source/regress/misc/sk-dummy/sk-dummy.so"),
                "--admission-fd", str(admission_fd), "--pin-fd", str(pin_fd),
            ],
            input=record,
            capture_output=True,
            check=False,
            pass_fds=(admission_fd, pin_fd),
        )
        assert refused.returncode != 0
        assert os.read(admission_fd, 1) == b"A"
        assert os.read(pin_fd, 4) == b"1234"
        os.close(admission_fd)
        os.close(pin_fd)


def test_approval_verifier_rejects_validly_signed_non_pap_records(tmp_path: Path) -> None:
    """A valid SK signature and flags cannot turn malformed bytes into an approval."""
    proof = _require_crypto_proof()
    source = proof / "source"
    key = tmp_path / "approval"
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    generated = subprocess.run(
        [
            str(source / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
            "-O", "verify-required", "-O", "application=ssh:ntw", "-N", "", "-f", str(key),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    for index, (record, accepted) in enumerate(
        ((_approval_record(), True), *((value, False) for value in _malformed_approval_records()))
    ):
        message = tmp_path / f"record-{index}"
        message.write_bytes(record)
        signed = subprocess.run(
            [
                str(source / "ssh-keygen"), "-Y", "sign", "-f", str(key),
                "-n", "omarchy-privilege-approval-v1", str(message),
            ],
            capture_output=True,
            check=False,
            env=env,
        )
        assert signed.returncode == 0
        request = b"PVRQ\x01\x04" + b"".join(
            len(value).to_bytes(4, "big") + value
            for value in (public_key, record, _sshsig_raw(message.with_suffix(".sig")))
        )
        verified = subprocess.run(
            [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
            input=request,
            capture_output=True,
            check=False,
        )
        assert (verified.returncode == 0) is accepted, index


@pytest.mark.parametrize(
    "application", ["ssh:wrong-application-v1", "ssh:omarchy-privilege-approval-v1"]
)
def test_verifier_refuses_wrong_sk_application(tmp_path: Path, application: str) -> None:
    """UP and UV do not authorize an SK enrolled for another application."""
    proof = _require_crypto_proof()
    source = proof / "source"
    key = tmp_path / "wrong-application"
    message = tmp_path / "message"
    message.write_bytes(_approval_record())
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    generated = subprocess.run(
        [
            str(source / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
            "-O", "verify-required", "-O", f"application={application}",
            "-N", "", "-f", str(key),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")
    signed = subprocess.run(
        [
            str(source / "ssh-keygen"), "-Y", "sign", "-f", str(key), "-n",
            "omarchy-privilege-approval-v1", str(message),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    request = b"PVRQ\x01\x04" + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (public_key, message.read_bytes(), _sshsig_raw(message.with_suffix(".sig")))
    )
    refused = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert refused.returncode != 0


@pytest.mark.parametrize(
    ("argv", "executable_path", "working_directory", "environment_policy"),
    [
        pytest.param((b"/usr/bin/id", b"x" * 243 + "€".encode()), b"/usr/bin/id", b"/", b"stock-pkexec-v1", id="display-split"),
        pytest.param((b"/usr/bin/id", b"\xc0\x80"), b"/usr/bin/id", b"/", b"stock-pkexec-v1", id="argv-overlong"),
        pytest.param((b"/usr/bin/id", b"\xed\xa0\x80"), b"/usr/bin/id", b"/", b"stock-pkexec-v1", id="argv-surrogate"),
        pytest.param((b"/usr/bin/id",), b"/usr/bin/\xc0\x80", b"/", b"stock-pkexec-v1", id="executable-path-overlong"),
        pytest.param((b"/usr/bin/id",), b"/usr/bin/id", b"/\xed\xa0\x80", b"stock-pkexec-v1", id="working-directory-surrogate"),
        pytest.param((b"/usr/bin/id",), b"/usr/bin/id", b"/", None, id="environment-policy-empty"),
    ],
)
def test_broker_challenge_signer_refuses_invalid_invocation_or_environment(
    tmp_path: Path,
    argv: tuple[bytes, ...],
    executable_path: bytes,
    working_directory: bytes,
    environment_policy: bytes | None,
) -> None:
    """The broker cannot sign invalid invocation text or an empty environment policy."""
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0
    valid = subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "challenge", "--key", str(key)],
        input=_challenge_frame(BrokerPurpose.CHALLENGE),
        capture_output=True,
        check=False,
    )
    assert valid.returncode == 0
    invalid = (
        _challenge_frame_with_empty_environment_policy()
        if environment_policy is None
        else _challenge_frame(
            BrokerPurpose.CHALLENGE,
            argv,
            executable_path=executable_path,
            working_directory=working_directory,
            environment_policy=environment_policy,
        )
    )
    refused = subprocess.run(
        [
            str(proof / "privilege-broker-sign"), "--purpose", "challenge", "--key", str(key),
        ],
        input=invalid,
        capture_output=True,
        check=False,
    )
    assert refused.returncode != 0


def test_broker_challenge_signer_refuses_deadline_above_int64(tmp_path: Path) -> None:
    """An unrepresentable target deadline cannot be broker signed."""
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0
    valid = subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "challenge", "--key", str(key)],
        input=_challenge_frame(BrokerPurpose.CHALLENGE),
        capture_output=True,
        check=False,
    )
    assert valid.returncode == 0
    invalid = bytearray(_challenge_frame(BrokerPurpose.CHALLENGE))
    invalid[89:97] = (2**63).to_bytes(8, "big")
    refused = subprocess.run(
        [
            str(proof / "privilege-broker-sign"), "--purpose", "challenge", "--key", str(key),
        ],
        input=invalid,
        capture_output=True,
        check=False,
    )
    assert refused.returncode != 0


@pytest.mark.parametrize("purpose", ["challenge", "origin", "route"])
def test_broker_signer_binds_the_software_role_and_exact_namespace(
    tmp_path: Path, purpose: str
) -> None:
    """A broker signature must not cross a purpose, key, or approval-role boundary."""
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")
    frame = (
        _origin_record()
        if purpose == "origin"
        else _challenge_frame(BrokerPurpose[purpose.upper()])
    )
    if purpose == "origin":
        schema = Path(__file__).parents[1] / "privilege/protocol-v1.json"
        vector = json.loads(schema.read_text(encoding="utf-8"))["origin_record"]
        assert frame == bytes.fromhex(vector["golden_vector_hex"])
    signed = subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", purpose, "--key", str(key)],
        input=frame,
        capture_output=True,
        check=False,
    )
    assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    purpose_code = {"challenge": 1, "origin": 2, "route": 3}[purpose]
    request = b"PVRQ\x01" + bytes((purpose_code,)) + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", purpose],
        input=request,
        capture_output=True,
        check=False,
    )
    assert verified.returncode == 0, verified.stderr.decode("utf-8", errors="replace")
    modified_request = b"PVRQ\x01" + bytes((purpose_code,)) + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (public_key, frame[:-1] + bytes((frame[-1] ^ 1,)), signed.stdout)
    )
    modified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", purpose],
        input=modified_request,
        capture_output=True,
        check=False,
    )
    assert modified.returncode != 0
    approval = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert approval.returncode != 0
    wrong_purpose = "route" if purpose != "route" else "origin"
    wrong = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", wrong_purpose],
        input=request,
        capture_output=True,
        check=False,
    )
    assert wrong.returncode != 0
    other_key = tmp_path / "other"
    other_generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other_key)],
        capture_output=True,
        check=False,
    )
    assert other_generated.returncode == 0, other_generated.stderr.decode("utf-8", errors="replace")
    wrong_public_key = base64.b64decode(
        other_key.with_suffix(".pub").read_text().split()[1], validate=True
    )
    wrong_key_request = b"PVRQ\x01" + bytes((purpose_code,)) + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (wrong_public_key, frame, signed.stdout)
    )
    wrong_key = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", purpose],
        input=wrong_key_request,
        capture_output=True,
        check=False,
    )
    assert wrong_key.returncode != 0


@pytest.mark.parametrize(
    "record",
    [
        b"PXR\x01" + _origin_record()[4:],
        b"POR\x02" + _origin_record()[4:],
        _origin_record()[:91],
        _origin_record()[:100],
        _origin_record()[:-1],
        _origin_record()[:92] + b"\x00\x00\x00\x00" + _origin_record()[109:],
        _origin_record()[:92] + b"\x00\x01\x00\x01" + _origin_record()[96:],
        _origin_record()[:109] + b"\x00\x00\x00\x00",
        _origin_record() + b"extra",
        _challenge_frame(BrokerPurpose.ORIGIN),
    ],
    ids=[
        "wrong-magic", "wrong-version", "truncated-identity", "truncated-digest",
        "truncated-key", "empty-digest", "oversized-digest", "empty-key",
        "trailing-bytes", "challenge-layout",
    ],
)
def test_origin_record_rejected_before_signing_and_after_external_signature(
    tmp_path: Path, record: bytes
) -> None:
    """Malformed origin records must fail both helper entry points."""
    proof = _require_crypto_proof()
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")
    signed = subprocess.run(
        [str(proof / "privilege-broker-sign"), "--purpose", "origin", "--key", str(key)],
        input=record,
        capture_output=True,
        check=False,
    )
    assert signed.returncode != 0
    message = tmp_path / "record"
    message.write_bytes(record)
    external = subprocess.run(
        [str(proof / "source/ssh-keygen"), "-Y", "sign", "-f", str(key),
         "-n", "omarchy-privilege-origin-v1", str(message)],
        capture_output=True,
        check=False,
    )
    assert external.returncode == 0, external.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    request = b"PVRQ\x01\x02" + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (public_key, record, _sshsig_raw(message.with_suffix(".sig")))
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "broker", "--purpose", "origin"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert verified.returncode != 0


def test_verified_native_broker_result_binds_role_key_and_purpose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Changing the helper's purpose or enrolled key must invalidate the record."""
    helper = tmp_path / "privilege-verify"
    _helper(
        helper,
        b"PVFY\x01\x02\x00\x00\x00\x03key\x00\x00\x00\x06record",
    )
    monkeypatch.setenv("OMARCHY_PRIVILEGE_VERIFY_HELPER", str(helper))

    result = verify_broker_record(
        b"record", b"signature", PublicKey(b"key"), BrokerPurpose.ORIGIN
    )

    assert result.record == b"record"
    assert result.key.value == b"key"
    assert result.purpose is BrokerPurpose.ORIGIN


@pytest.mark.parametrize(
    "response",
    [
        b"PVFY\x01\x01\x00\x00\x00\x03key\x00\x00\x00\x06record",
        b"PVFY\x01\x02\x00\x00\x00\x05other\x00\x00\x00\x06record",
        b"PVFY\x01\x02\x00\x00\x00\x03key\x00\x00\x00\x05other",
        b"debug: signature verified",
    ],
)
def test_broker_adapter_rejects_helper_result_substitution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: bytes
) -> None:
    """A caller cannot replace a native verification result with a status string."""
    helper = tmp_path / "privilege-verify"
    _helper(helper, response)
    monkeypatch.setenv("OMARCHY_PRIVILEGE_VERIFY_HELPER", os.fspath(helper))

    with pytest.raises(CryptoError):
        verify_broker_record(
            b"record", b"signature", PublicKey(b"key"), BrokerPurpose.ORIGIN
        )

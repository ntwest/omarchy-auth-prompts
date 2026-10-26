"""Cross-language contract tests for detached privilege protocol version two."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_protocol import (
    Invocation,
    ProtocolError,
    decode_approval_record,
    decode_challenge,
)
from privilege_protocol_v2 import (
    ApprovalRecordV2,
    ChallengeV2,
    ProtocolV2Error,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    decode_approval_record_v2,
    decode_challenge_v2,
    encode_approval_record_v2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)

if TYPE_CHECKING:
    from collections.abc import Callable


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
        origin_proof_binding=origin_proof_binding_digest(_origin_record(), _origin_signature()),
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


class _JsonObject(dict[str, object]):
    """A JSON object whose parser-enforced keys are always strings."""


def _json_object(pairs: list[tuple[str, object]]) -> _JsonObject:
    return _JsonObject(pairs)


def _schema() -> dict[str, object]:
    path = Path(__file__).parents[1] / "privilege/protocol-v2.json"
    decoded: object = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_json_object,
    )
    if not isinstance(decoded, _JsonObject):
        raise AssertionError("the protocol schema must be a JSON object")
    return dict(decoded)


def _truncate(data: bytes) -> bytes:
    return data[:-1]


def _add_trailing_byte(data: bytes) -> bytes:
    return data + b"\x00"


def _wrong_frame_size(data: bytes) -> bytes:
    return b"\x00\x01" + data[2:]


def _status_purpose(data: bytes) -> bytes:
    return data[:8] + b"\x05" + data[9:]


def _approval_purpose(data: bytes) -> bytes:
    return data[:8] + b"\x07" + data[9:]


def _v1_version(data: bytes) -> bytes:
    return data[:4] + b"\x00\x00\x00\x01" + data[8:]


def _zero_request_id(challenge: ChallengeV2) -> ChallengeV2:
    return replace(challenge, request_id=b"\x00" * 16)


def _zero_route_id(challenge: ChallengeV2) -> ChallengeV2:
    return replace(challenge, route_id=b"\x00" * 16)


def _zero_nonce(challenge: ChallengeV2) -> ChallengeV2:
    return replace(challenge, target_preflight_nonce=b"\x00" * 32)


def _short_origin_binding(challenge: ChallengeV2) -> ChallengeV2:
    return replace(challenge, origin_proof_binding=b"short")


def _nul_argument(challenge: ChallengeV2) -> ChallengeV2:
    return replace(challenge, invocation=replace(challenge.invocation, argv=(b"bad\x00",)))


def _long_argument(challenge: ChallengeV2) -> ChallengeV2:
    return replace(challenge, invocation=replace(challenge.invocation, argv=(b"x" * 4097,)))


def test_origin_proof_binding_matches_the_cross_language_digest() -> None:
    """POB v2 retains binary POR and signature bytes, including NULs."""
    schema = _schema()
    binding = schema["origin_proof_binding"]
    assert isinstance(binding, dict)
    preimage = b"POB\x02" + len(_origin_record()).to_bytes(4, "big") + _origin_record()
    preimage += len(_origin_signature()).to_bytes(4, "big") + _origin_signature()

    assert preimage.hex() == binding["golden_preimage_hex"]
    assert hashlib.sha256(preimage).hexdigest() == binding["golden_digest_hex"]
    assert origin_proof_binding_digest(_origin_record(), _origin_signature()).hex() == binding[
        "golden_digest_hex"
    ]


def test_challenge_round_trip_matches_the_cross_language_vector() -> None:
    """V2 preserves the V1 invocation tail after its origin-binding field."""
    schema = _schema()
    challenge = _challenge()
    encoded = encode_challenge_v2(challenge)

    assert encoded.hex() == schema["golden_vector_hex"]
    assert decode_challenge_v2(encoded) == challenge


def test_challenge_round_trip_preserves_a_raw_binary_boot_identity() -> None:
    boot_identity = b"\x00\xff" + bytes(range(30))
    challenge = replace(_challenge(), broker_boot_identity=boot_identity)

    assert len(boot_identity) == 32
    assert decode_challenge_v2(encode_challenge_v2(challenge)) == challenge


def test_approval_record_matches_the_cross_language_vector() -> None:
    """PAP v2 signs the SHA-256 digest of the complete framed V2 challenge."""
    schema = _schema()
    approval = approval_record_v2_for_challenge(_challenge())
    encoded = encode_approval_record_v2(approval)
    approval_schema = schema["approval_record"]
    assert isinstance(approval_schema, dict)

    assert encoded.hex() == approval_schema["golden_vector_hex"]
    assert decode_approval_record_v2(encoded) == approval
    assert approval.challenge_digest == hashlib.sha256(encode_challenge_v2(_challenge())).digest()


def test_purpose_namespaces_leave_status_purpose_five_unavailable() -> None:
    """Challenge and approval use distinct values; status purpose five is not accepted here."""
    assert SignaturePurposeV2.CHALLENGE_V2.value == 6
    assert SignaturePurposeV2.APPROVAL_V2.value == 7
    assert SignaturePurposeV2.CHALLENGE_V2.namespace == b"omarchy-privilege-challenge-v2"
    assert SignaturePurposeV2.APPROVAL_V2.namespace == b"omarchy-privilege-approval-v2"

    with pytest.raises(ValueError):
        SignaturePurposeV2(5)


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(_truncate, id="truncated"),
        pytest.param(_add_trailing_byte, id="trailing"),
        pytest.param(_wrong_frame_size, id="wrong-frame-size"),
        pytest.param(_status_purpose, id="status-purpose"),
        pytest.param(_approval_purpose, id="approval-purpose"),
        pytest.param(_v1_version, id="v1-version"),
    ],
)
def test_challenge_decoder_refuses_noncanonical_or_downgraded_frames(
    mutation: Callable[[bytes], bytes],
) -> None:
    with pytest.raises(ProtocolV2Error):
        decode_challenge_v2(mutation(encode_challenge_v2(_challenge())))


def test_cross_version_codecs_refuse_each_others_records() -> None:
    """Neither V1 decoder can interpret V2 bytes, and vice versa."""
    challenge = _challenge()
    challenge_frame = encode_challenge_v2(challenge)
    approval_record = encode_approval_record_v2(approval_record_v2_for_challenge(challenge))

    with pytest.raises(ProtocolError):
        decode_challenge(challenge_frame)
    with pytest.raises(ProtocolError):
        decode_approval_record(approval_record)
    with pytest.raises(ProtocolV2Error):
        decode_challenge_v2(b"\x00\x00\x00\x00")
    with pytest.raises(ProtocolV2Error):
        decode_approval_record_v2(b"PAP\x01")


def test_empty_argument_retains_the_existing_invocation_tail() -> None:
    """An empty argv element is signed data rather than a missing argument."""
    challenge = _challenge()
    with_empty_argument = replace(
        challenge,
        invocation=replace(challenge.invocation, argv=(b"/usr/bin/id", b"")),
    )

    assert decode_challenge_v2(encode_challenge_v2(with_empty_argument)) == with_empty_argument


@pytest.mark.parametrize(
    "invalid_challenge",
    [
        pytest.param(_zero_request_id, id="zero-request-id"),
        pytest.param(_zero_route_id, id="zero-route-id"),
        pytest.param(_zero_nonce, id="zero-nonce"),
        pytest.param(_short_origin_binding, id="short-binding"),
        pytest.param(_nul_argument, id="nul-argument"),
        pytest.param(_long_argument, id="long-argument"),
    ],
)
def test_challenge_encoder_refuses_invalid_identifiers_and_invocation(
    invalid_challenge: Callable[[ChallengeV2], ChallengeV2],
) -> None:
    with pytest.raises(ProtocolV2Error):
        encode_challenge_v2(invalid_challenge(_challenge()))


def test_public_decoders_and_binding_reject_malformed_runtime_types() -> None:
    """Detached data must already have canonical bytes types at this boundary."""
    encoded = encode_challenge_v2(_challenge())

    with pytest.raises(ProtocolV2Error):
        decode_challenge_v2(bytearray(encoded))
    with pytest.raises(ProtocolV2Error):
        decode_approval_record_v2(memoryview(b"PAP\x02"))
    with pytest.raises(ProtocolV2Error):
        origin_proof_binding_digest(bytearray(b"POR"), b"signature")
    with pytest.raises(ProtocolV2Error):
        encode_challenge_v2(object())
    with pytest.raises(ProtocolV2Error):
        encode_approval_record_v2(object())


def test_approval_encoder_refuses_zero_identity_and_wrong_digest_size() -> None:
    approval = approval_record_v2_for_challenge(_challenge())
    for invalid in (
        replace(approval, request_id=b"\x00" * 16),
        replace(approval, route_id=b"\x00" * 16),
        replace(approval, target_preflight_nonce=b"\x00" * 32),
        replace(approval, challenge_digest=b"short"),
        replace(approval, selected_key=b""),
        replace(approval, selected_key=b"SHA256:\x00selected"),
    ):
        with pytest.raises(ProtocolV2Error):
            encode_approval_record_v2(invalid)


def test_pap_digest_changes_when_any_signed_origin_binding_changes() -> None:
    challenge = _challenge()
    changed = replace(challenge, origin_proof_binding=hashlib.sha256(b"changed").digest())

    assert approval_record_v2_for_challenge(challenge).challenge_digest != approval_record_v2_for_challenge(
        changed
    ).challenge_digest


def test_explicit_approval_record_round_trips() -> None:
    record = ApprovalRecordV2(
        protocol_version=2,
        request_id=bytes(range(16)),
        route_id=bytes(range(16, 32)),
        target_preflight_nonce=bytes(range(32)),
        selected_key=b"SHA256:selected",
        challenge_digest=bytes(range(32, 64)),
    )

    assert decode_approval_record_v2(encode_approval_record_v2(record)) == record

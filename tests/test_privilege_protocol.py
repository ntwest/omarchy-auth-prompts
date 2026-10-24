"""Cross-language contract tests for the version-one privilege challenge."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_protocol import (
    BrokerPurpose,
    Challenge,
    Invocation,
    ProtocolError,
    decode_challenge,
    encode_challenge,
    numbered_argv,
    validate_pkexec_strings,
)

if TYPE_CHECKING:
    from collections.abc import Callable


def _challenge() -> Challenge:
    return Challenge(
        protocol_version=1,
        purpose=BrokerPurpose.CHALLENGE,
        request_id=bytes(range(16)),
        nonce=bytes(range(32)),
        broker_boot_identity=b"boot-identity",
        policy_generation=7,
        route_id=bytes(range(16, 32)),
        approval_deadline_ns=120_000_000_000,
        requester=b"requester-key",
        target=b"target-key",
        seat=b"seat-key",
        caller_uid=1000,
        caller_pid=4242,
        caller_start_identity=123456,
        execution_uid=0,
        selected_key=b"SHA256:selected",
        administrator_policy=b"admin-policy",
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


def test_round_trip_preserves_every_signed_field() -> None:
    """Dropping or reordering any signed field must break this equality."""
    challenge = _challenge()

    assert decode_challenge(encode_challenge(challenge)) == challenge


def _drop_last(data: bytes) -> bytes:
    return data[:-1]


def _add_trailing_byte(data: bytes) -> bytes:
    return data + b"\x00"


def _change_frame_size(data: bytes) -> bytes:
    return b"\x00\x01" + data[2:]


def test_canonical_bytes_match_the_reviewed_cross_language_vector() -> None:
    """A field-size or ordering change must disagree with the checked-in bytes."""
    schema = Path(__file__).parents[1] / "privilege/protocol-v1.json"

    vector = json.loads(schema.read_text(encoding="utf-8"))["golden_vector_hex"]

    assert encode_challenge(_challenge()).hex() == vector


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(_drop_last, id="trailing-field-byte-truncated"),
        pytest.param(_add_trailing_byte, id="trailing-byte"),
        pytest.param(_change_frame_size, id="wrong-frame-size"),
    ],
)
def test_decoder_refuses_noncanonical_frame(
    mutation: Callable[[bytes], bytes],
) -> None:
    """Accepting truncation or extra bytes would allow a different signed message."""
    encoded = encode_challenge(_challenge())

    with pytest.raises(ProtocolError):
        decode_challenge(mutation(encoded))


def test_encoder_refuses_nul_argument_before_a_signing_request() -> None:
    """A NUL argv value cannot be represented by stock pkexec's D-Bus request."""
    challenge = _challenge()
    bad_invocation = replace(challenge.invocation, argv=(b"/usr/bin/id\x00",))

    with pytest.raises(ProtocolError):
        encode_challenge(replace(challenge, invocation=bad_invocation))


def test_encoder_refuses_deadline_outside_signed_int64_range() -> None:
    """A u64 wire value cannot overflow the signed nanosecond deadline."""
    challenge = _challenge()

    with pytest.raises(ProtocolError, match="int64"):
        encode_challenge(replace(challenge, approval_deadline_ns=2**63))


def test_empty_non_nul_argument_round_trips() -> None:
    """An empty argv element is a signed value, not a missing field."""
    challenge = _challenge()
    invocation = replace(challenge.invocation, argv=(b"/usr/bin/id", b""))

    assert decode_challenge(encode_challenge(replace(challenge, invocation=invocation))) == replace(
        challenge, invocation=invocation
    )


def test_numbered_argv_matches_the_popup_golden_rendering() -> None:
    """A display that drops byte values can make the approved command ambiguous."""
    argv = (b"/usr/bin/printf", b'"quoted"', b"one\\two", b"", b"\t")

    assert numbered_argv(argv) == (
        "0 [15 bytes]: /usr/bin/printf",
        '1 [8 bytes]: "quoted"',
        "2 [7 bytes]: one\\\\two",
        "3 [0 bytes]: ",
        "4 [1 byte]: \\x09",
    )


def test_numbered_argv_refuses_control_heavy_output_above_display_limit() -> None:
    """A compact signed argv can expand past the card's safe plain-text limit."""
    argv = (b"\x01" * 4_095,) * 4

    with pytest.raises(ProtocolError, match="display"):
        numbered_argv(argv)


def test_numbered_argv_accepts_the_exact_popup_display_boundary() -> None:
    """Python and the popup accept the same 16,384-character inspection view."""
    argv = tuple(b"x" * size for size in (4_079, 4_079, 4_079, 4_080))

    assert len("\n".join(numbered_argv(argv))) == 16_384


def test_pkexec_strings_refuse_control_heavy_numbered_display_before_pin() -> None:
    """Valid UTF-8 bytes still need a bounded reversible approval display."""
    argv = (b"\x01" * 4_095,) * 4

    with pytest.raises(ProtocolError, match="display"):
        validate_pkexec_strings(argv, display_limit=16_384)


def test_pkexec_utf8_shortening_refuses_before_pin() -> None:
    """A byte-truncated UTF-8 string must not reach the hardware-PIN stage."""
    # The unshortened text is valid. Taking 23 bytes cuts the final euro sign in half.
    argv = (b"/usr/bin/echo", b"1234567\xe2\x82\xac")

    with pytest.raises(ProtocolError, match="shortened"):
        validate_pkexec_strings(argv, display_limit=23)

"""Canonical PUA v1 codec contracts shared with the native seat service."""

from __future__ import annotations

from dataclasses import replace

import privilege_popup_admission_wire as wire
import pytest


def _record() -> wire.PopupAdmissionRecord:
    return wire.PopupAdmissionRecord(
        request_id=b"\x01" * 16,
        request_key=b"a" * 32,
        target_challenge_digest=b"\x02" * 32,
        displayed_card_digest=b"\x03" * 32,
        reply_socket_address=b"\0omarchy-privilege-root-reply",
        reply_server_uid=0,
        reply_server_pid=123,
        reply_server_start=456,
        issued_at_ns=1_000_000_000,
        expires_at_ns=2_000_000_000,
        issuer_broker=b"issuer-broker-key",
        issuer_boot_identity=b"\x04" * 32,
        approval_seat=b"seat-broker-key",
        selected_key_fingerprint=b"SHA256:" + b"A" * 43,
        one_use_nonce=b"\x05" * 32,
    )


def test_popup_admission_record_uses_the_native_pua_v1_field_order() -> None:
    record = _record()

    encoded = wire.encode_popup_admission(record)

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    expected = b"".join(
        (
            b"PUA\x01\xb7",
            record.request_id,
            field(record.request_key),
            field(record.target_challenge_digest),
            field(record.displayed_card_digest),
            field(record.reply_socket_address),
            record.reply_server_uid.to_bytes(4, "big"),
            record.reply_server_pid.to_bytes(8, "big"),
            record.reply_server_start.to_bytes(8, "big"),
            record.issued_at_ns.to_bytes(8, "big"),
            record.expires_at_ns.to_bytes(8, "big"),
            field(record.issuer_broker),
            field(record.issuer_boot_identity),
            field(record.approval_seat),
            field(record.selected_key_fingerprint),
            record.one_use_nonce,
        )
    )
    assert encoded == expected
    assert encoded.hex() == (
        "50554101b7010101010101010101010101010101010000002061616161616161616161616161616161616161616161616161616161616161610000002002020202020202020202020202020202020202020202020202020202020202020000002003030303030303030303030303030303030303030303030303030303030303030000001d006f6d61726368792d70726976696c6567652d726f6f742d7265706c7900000000000000000000007b00000000000001c8000000003b9aca000000000077359400000000116973737565722d62726f6b65722d6b65790000002004040404040404040404040404040404040404040404040404040404040404040000000f736561742d62726f6b65722d6b6579000000325348413235363a414141414141414141414141414141414141414141414141414141414141414141414141414141414141410505050505050505050505050505050505050505050505050505050505050505"
    )
    assert wire.decode_popup_admission(encoded) == record


@pytest.mark.parametrize(
    "changed",
    [
        replace(_record(), reply_server_uid=1_000),
        replace(_record(), reply_socket_address=b"/tmp/not-abstract"),
        replace(_record(), expires_at_ns=3_000_000_001),
        replace(_record(), target_challenge_digest=b"\0" * 32),
        replace(_record(), selected_key_fingerprint=b"SHA256:" + b"?" * 43),
    ],
)
def test_popup_admission_record_refuses_unsafe_bindings(
    changed: wire.PopupAdmissionRecord,
) -> None:
    with pytest.raises(wire.PopupAdmissionWireError):
        wire.encode_popup_admission(changed)


def test_popup_admission_record_refuses_trailing_and_wrong_purpose_bytes() -> None:
    encoded = wire.encode_popup_admission(_record())
    wrong_purpose = bytearray(encoded)
    wrong_purpose[4] = 1

    with pytest.raises(wire.PopupAdmissionWireError):
        wire.decode_popup_admission(encoded + b"\0")
    with pytest.raises(wire.PopupAdmissionWireError):
        wire.decode_popup_admission(bytes(wrong_purpose))

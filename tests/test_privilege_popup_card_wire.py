"""Exact PUC v1 vectors and rejection cases for the popup card codec."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import privilege_popup_card_wire as card_wire
import pytest


def _record() -> card_wire.PopupAdmissionCardRecord:
    return card_wire.PopupAdmissionCardRecord(
        request_id=b"\x01" * 16,
        target_boot_identity=b"\x05" * 32,
        target_remaining_lifetime_ns=120_000_000_000,
        requester_label=b"omarchy-main",
        target_label=b"omarchy-basement",
        seat_label=b"omarchy-legion-laptop",
        requesting_account=b"ntw",
        execution_account=b"root",
        selected_key_label=b"0406",
        key_fingerprint=b"SHA256:" + b"A" * 43,
        argv=(b"/usr/bin/id", b"--user", b""),
    )


def test_popup_card_record_matches_native_puc_v1_golden_vector() -> None:
    record = _record()

    encoded = card_wire.encode_popup_admission_card(record)

    assert encoded.hex() == (
        "50554301010101010101010101010101010101010000002005050505050505050505050505050505050505050505050505050505050505050000001bf08eb0000000000c6f6d61726368792d6d61696e000000106f6d61726368792d626173656d656e74000000156f6d61726368792d6c6567696f6e2d6c6170746f70000000036e747700000004726f6f740000000430343036000000325348413235363a41414141414141414141414141414141414141414141414141414141414141414141414141414141414141000000030000000b2f7573722f62696e2f6964000000062d2d7573657200000000"
    )
    assert card_wire.popup_admission_card_digest(record).hex() == (
        "22c01397f70cc2af23015286ec83a32f46d7c4e41fd41a4d196089ce2a071f2c"
    )
    assert hashlib.sha256(encoded).digest() == card_wire.popup_admission_card_digest(
        record
    )


def test_popup_card_record_round_trips_only_canonical_bytes() -> None:
    encoded = card_wire.encode_popup_admission_card(_record())

    assert card_wire.decode_popup_admission_card(encoded) == _record()
    with pytest.raises(card_wire.PopupAdmissionCardWireError):
        card_wire.decode_popup_admission_card(encoded + b"\x00")


@pytest.mark.parametrize(
    ("changed", "message"),
    [
        (replace(_record(), requester_label=b"unknown requester"), "label"),
        (replace(_record(), target_remaining_lifetime_ns=0), "lifetime"),
        (replace(_record(), key_fingerprint=b"SHA256:" + b"?" * 43), "fingerprint"),
        (replace(_record(), argv=(b"/usr/bin/id\x00",)), "arguments"),
        (replace(_record(), argv=(b"/usr/bin/id", b"\xff")), "arguments"),
        (replace(_record(), argv=(b"/usr/bin/id", b"\x1b")), "arguments"),
        (replace(_record(), argv=(b"/usr/bin/id", b"\xc2\x80")), "arguments"),
        (replace(_record(), request_id=b"\x00" * 16), "request ID"),
    ],
)
def test_popup_card_record_rejects_unsafe_display_or_binding_fields(
    changed: card_wire.PopupAdmissionCardRecord, message: str
) -> None:
    with pytest.raises(card_wire.PopupAdmissionCardWireError, match=message):
        card_wire.encode_popup_admission_card(changed)


def test_popup_card_record_rejects_noncanonical_nested_field_lengths() -> None:
    encoded = bytearray(card_wire.encode_popup_admission_card(_record()))
    requester_length_offset = 4 + 16 + 4 + 32 + 8
    encoded[requester_length_offset : requester_length_offset + 4] = (81).to_bytes(
        4, "big"
    )

    with pytest.raises(card_wire.PopupAdmissionCardWireError):
        card_wire.decode_popup_admission_card(bytes(encoded))


@pytest.mark.parametrize(
    "invalid_argv",
    [
        [b"/usr/bin/id"],
        (bytearray(b"/usr/bin/id"),),
    ],
)
def test_popup_card_record_rejects_mutable_or_non_tuple_arguments(
    invalid_argv: object,
) -> None:
    record = _record()
    object.__setattr__(record, "argv", invalid_argv)

    with pytest.raises(card_wire.PopupAdmissionCardWireError, match="arguments"):
        card_wire.encode_popup_admission_card(record)

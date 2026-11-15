"""Contracts for the fixed root-owned PVCQ/PVCR popup context socket."""

from __future__ import annotations

import os
import socket
import threading
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

import privilege_popup_admission_wire as admission_wire
import privilege_popup_card_wire as card_wire
import privilege_popup_context_socket as context_socket
import privilege_popup_verifier as verifier
import pytest
from privilege_v4_vectors import record_vectors

if TYPE_CHECKING:
    from collections.abc import Callable


def _card() -> card_wire.PopupAdmissionCardRecord:
    return card_wire.PopupAdmissionCardRecord(
        request_id=b"\x01" * 16,
        target_boot_identity=b"\x02" * 32,
        target_remaining_lifetime_ns=120_000_000_000,
        requester_label=b"omarchy-main",
        target_label=b"omarchy-basement",
        seat_label=b"omarchy-legion-laptop",
        requesting_account=b"ntw",
        execution_account=b"root",
        selected_key_label=b"0406",
        key_fingerprint=b"SHA256:" + b"A" * 43,
        argv=(b"/usr/bin/id",),
    )


def _admission(
    *,
    reply_pid: int,
    reply_start: int,
    card: card_wire.PopupAdmissionCardRecord,
) -> admission_wire.PopupAdmissionRecord:
    return admission_wire.PopupAdmissionRecord(
        request_id=card.request_id,
        request_key=b"a" * 32,
        target_challenge_digest=b"\x03" * 32,
        displayed_card_digest=card_wire.popup_admission_card_digest(card),
        reply_socket_address=b"\0omarchy-privilege-root-context",
        reply_server_uid=0,
        reply_server_pid=reply_pid,
        reply_server_start=reply_start,
        issued_at_ns=1,
        admission_open_expires_at_ns=1_000_000,
        reply_expires_at_ns=90_000_000_000,
        issuer_broker=b"issuer-broker",
        issuer_boot_identity=b"\x04" * 32,
        approval_seat=b"seat-broker",
        selected_key_fingerprint=card.key_fingerprint,
        one_use_nonce=b"\x05" * 32,
    )


def _envelope(
    *,
    reply_pid: int,
    reply_start: int,
    card: card_wire.PopupAdmissionCardRecord | None = None,
) -> verifier.PopupAdmissionEnvelope:
    selected_card = _card() if card is None else card
    return verifier.PopupAdmissionEnvelope(
        admission_record=admission_wire.encode_popup_admission(
            _admission(reply_pid=reply_pid, reply_start=reply_start, card=selected_card)
        ),
        signature=b"signature",
        card_record=card_wire.encode_popup_admission_card(selected_card),
    )


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _response(
    envelope: verifier.PopupAdmissionEnvelope,
    *,
    label: bytes = b"0406",
    trailing: bytes = b"",
) -> bytes:
    admission = admission_wire.decode_popup_admission(envelope.admission_record)
    return b"".join(
        (
            b"PVCR\x01",
            admission.request_id,
            _field(admission.request_key),
            admission.target_challenge_digest,
            _field(admission.issuer_broker),
            admission.issuer_boot_identity,
            _field(admission.approval_seat),
            _field(label),
            admission.selected_key_fingerprint,
            _field(admission.reply_socket_address),
            admission.reply_server_uid.to_bytes(4, "big"),
            admission.reply_server_pid.to_bytes(8, "big"),
            admission.reply_server_start.to_bytes(8, "big"),
            trailing,
        )
    )


def _peer(pid: int, start_identity: int) -> context_socket.PeerIdentity:
    return context_socket.PeerIdentity(uid=0, pid=pid, start_identity=start_identity)


def _append_extra(raw: bytes) -> bytes:
    return raw + b"extra"


def _substitute_key_label(raw: bytes) -> bytes:
    return raw.replace(b"0406", b"0407", 1)


def _bound_context(
    envelope: verifier.PopupAdmissionEnvelope,
    raw: bytes,
    peer: context_socket.PeerIdentity,
) -> context_socket.PopupVerifierContext:
    return context_socket.bound_context(
        envelope, context_socket.decode_response(raw), peer
    )


@dataclass
class _SocketFixture:
    response: bytes | OSError
    sent: bytes = b""
    timeout_seconds: float | None = None
    connected_address: str | None = None
    closed: bool = False
    short_send: bool = False

    def settimeout(self, value: float | None) -> None:
        self.timeout_seconds = value

    def connect(self, address: str) -> None:
        self.connected_address = address

    def getsockopt(self, level: int, option: int, buffer_size: int) -> bytes:
        del level, option, buffer_size
        return b""

    def send(self, data: bytes) -> int:
        self.sent = data
        return len(data) - 1 if self.short_send else len(data)

    def recvmsg(
        self, buffer_size: int, ancillary_size: int
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
        del buffer_size, ancillary_size
        if isinstance(self.response, OSError):
            raise self.response
        return self.response, [], 0, ""

    def close(self) -> None:
        self.closed = True


@dataclass(frozen=True)
class _SocketFactory:
    value: _SocketFixture

    def __call__(self) -> context_socket.ContextSocket:
        return self.value


@dataclass
class _PeerReader:
    values: tuple[context_socket.PeerIdentity, ...]
    calls: int = 0

    def __call__(
        self, connected: context_socket.ContextSocket
    ) -> context_socket.PeerIdentity:
        del connected
        if self.calls >= len(self.values):
            raise AssertionError("peer reader called too many times")
        result = self.values[self.calls]
        self.calls += 1
        return result


def test_request_uses_only_the_three_exact_raw_records() -> None:
    envelope = _envelope(reply_pid=123, reply_start=456)

    encoded = context_socket.encode_request(envelope)

    assert encoded == b"".join(
        (
            b"PVCQ\x01",
            _field(envelope.admission_record),
            _field(envelope.signature),
            _field(envelope.card_record),
        )
    )


def test_response_produces_an_expectation_bound_to_signed_pua_and_puc() -> None:
    pid = os.getpid()
    start = context_socket.process_start_identity(pid)
    assert start is not None
    envelope = _envelope(reply_pid=pid, reply_start=start)

    context = _bound_context(envelope, _response(envelope), _peer(pid, start))

    assert context.expectation.request_id == b"\x01" * 16
    assert context.expectation.selected_key_label == b"0406"
    assert context.receiver.matches(
        socket_address=b"\0omarchy-privilege-root-context",
        uid=0,
        pid=pid,
        start_identity=start,
    )


def test_legacy_context_accepts_0408_bound_to_the_signed_card() -> None:
    pid = os.getpid()
    start = context_socket.process_start_identity(pid)
    assert start is not None
    card = replace(_card(), selected_key_label=b"0408")
    envelope = _envelope(reply_pid=pid, reply_start=start, card=card)

    context = _bound_context(
        envelope, _response(envelope, label=b"0408"), _peer(pid, start)
    )

    assert context.expectation.selected_key_label == b"0408"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_append_extra, "response"),
        (_substitute_key_label, "signed admission"),
    ],
)
def test_context_refuses_trailing_or_mismatched_response(
    mutate: Callable[[bytes], bytes], message: str
) -> None:
    pid = os.getpid()
    start = context_socket.process_start_identity(pid)
    assert start is not None
    envelope = _envelope(reply_pid=pid, reply_start=start)
    raw = _response(envelope)
    with pytest.raises(context_socket.PopupContextSocketError, match=message):
        _bound_context(envelope, mutate(raw), _peer(pid, start))


def test_context_refuses_a_root_peer_that_differs_from_the_reply_receiver() -> None:
    pid = os.getpid()
    start = context_socket.process_start_identity(pid)
    assert start is not None
    envelope = _envelope(reply_pid=pid, reply_start=start)
    with pytest.raises(
        context_socket.PopupContextSocketError, match="signed admission"
    ):
        _bound_context(envelope, _response(envelope), _peer(pid + 1, start))


def test_receive_one_uses_one_real_unix_seqpacket_message() -> None:
    local, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    payload = b"PVCR\x01" + b"x" * 20
    sender = threading.Thread(target=lambda: remote.send(payload))
    try:
        sender.start()
        assert context_socket.receive_one(local) == payload
        sender.join(timeout=1.0)
        assert not sender.is_alive()
    finally:
        local.close()
        remote.close()


def test_context_refuses_an_oversized_or_empty_request_field() -> None:
    envelope = verifier.PopupAdmissionEnvelope(
        admission_record=b"a" * (context_socket.MAX_PACKET_BYTES - 5),
        signature=b"s",
        card_record=b"c",
    )

    with pytest.raises(context_socket.PopupContextSocketError, match="exceeds"):
        context_socket.encode_request(envelope)


def test_client_uses_the_fixed_socket_and_checks_the_same_root_peer_twice() -> None:
    peer = _peer(123, 456)
    envelope = _envelope(reply_pid=peer.pid, reply_start=peer.start_identity)
    fixture = _SocketFixture(response=_response(envelope))
    reader = _PeerReader(values=(peer, peer))
    client = context_socket.PopupContextSocketClient(
        timeout_seconds=0.25,
        socket_factory=_SocketFactory(fixture),
        peer_identity_reader=reader,
    )

    result = client.context(envelope)

    assert result.expectation.request_key == b"a" * 32
    assert fixture.timeout_seconds == 0.25
    assert fixture.connected_address == os.fspath(context_socket.SOCKET_PATH)
    assert fixture.sent == context_socket.encode_request(envelope)
    assert fixture.closed
    assert reader.calls == 2


def test_client_refuses_a_root_peer_change_after_receiving_the_response() -> None:
    peer = _peer(123, 456)
    envelope = _envelope(reply_pid=peer.pid, reply_start=peer.start_identity)
    fixture = _SocketFixture(response=_response(envelope))
    reader = _PeerReader(values=(peer, _peer(123, 457)))
    client = context_socket.PopupContextSocketClient(
        socket_factory=_SocketFactory(fixture),
        peer_identity_reader=reader,
    )

    with pytest.raises(context_socket.PopupContextSocketError, match="changed"):
        client.context(envelope)

    assert fixture.closed
    assert reader.calls == 2


def test_client_refuses_a_short_request_write_and_closes_its_socket() -> None:
    peer = _peer(123, 456)
    envelope = _envelope(reply_pid=peer.pid, reply_start=peer.start_identity)
    fixture = _SocketFixture(response=_response(envelope), short_send=True)
    reader = _PeerReader(values=(peer,))
    client = context_socket.PopupContextSocketClient(
        socket_factory=_SocketFactory(fixture),
        peer_identity_reader=reader,
    )

    with pytest.raises(context_socket.PopupContextSocketError, match="not sent"):
        client.context(envelope)

    assert fixture.closed
    assert reader.calls == 1


def test_client_refuses_a_response_timeout_and_closes_its_socket() -> None:
    peer = _peer(123, 456)
    envelope = _envelope(reply_pid=peer.pid, reply_start=peer.start_identity)
    fixture = _SocketFixture(response=TimeoutError("timed out"))
    reader = _PeerReader(values=(peer,))
    client = context_socket.PopupContextSocketClient(
        socket_factory=_SocketFactory(fixture),
        peer_identity_reader=reader,
    )

    with pytest.raises(context_socket.PopupContextSocketError, match="unavailable"):
        client.context(envelope)

    assert fixture.closed
    assert reader.calls == 1


def test_pvcr2_matches_native_vector() -> None:
    vectors = record_vectors("verifier_context_v2")

    response = context_socket.decode_response(vectors.golden)

    assert response.allowed_key_labels == (b"0406", b"0407")
    assert response.selected_key_label == b""
    assert response.selected_key_fingerprint == (
        b"SHA256:8IgzCJDZBBDrOI47fxzdSRuueyfmy8iLZxGg+FSuGos"
    )
    assert response.request_key == b"request-key"
    assert response.receiver.pid == 42
    assert response.receiver.start_identity == 99


def test_pvcr2_negative_vectors_refuse() -> None:
    negatives = record_vectors("verifier_context_v2").negatives

    assert len(negatives) == 8
    for _name, frame in negatives:
        with pytest.raises(context_socket.PopupContextSocketError):
            context_socket.decode_response(frame)


def test_v4_context_binds_the_label_list_to_the_card() -> None:
    labels = (b"0406", b"0407")
    card = replace(
        _card(),
        selected_key_label=b"",
        allowed_key_labels=labels,
    )
    envelope = verifier.PopupAdmissionEnvelope(
        admission_record=admission_wire.encode_popup_admission(
            _admission(reply_pid=123, reply_start=456, card=card)
        ),
        signature=b"signature",
        card_record=card_wire.encode_popup_admission_card(card),
    )
    admission = admission_wire.decode_popup_admission(envelope.admission_record)

    def response(listed: tuple[bytes, ...]) -> bytes:
        return b"".join(
            (
                b"PVCR\x02",
                admission.request_id,
                _field(admission.request_key),
                admission.target_challenge_digest,
                _field(admission.issuer_broker),
                admission.issuer_boot_identity,
                _field(admission.approval_seat),
                (0).to_bytes(4, "big"),
                bytes([len(listed)]),
                *(_field(label) for label in listed),
                admission.selected_key_fingerprint,
                _field(admission.reply_socket_address),
                admission.reply_server_uid.to_bytes(4, "big"),
                admission.reply_server_pid.to_bytes(8, "big"),
                admission.reply_server_start.to_bytes(8, "big"),
            )
        )

    context = _bound_context(envelope, response(labels), _peer(123, 456))
    assert context.expectation.allowed_key_labels == labels
    assert context.expectation.selected_key_label == b""
    with pytest.raises(context_socket.PopupContextSocketError):
        _bound_context(envelope, response((b"0407", b"0406")), _peer(123, 456))
    with pytest.raises(context_socket.PopupContextSocketError):
        _bound_context(envelope, response((b"0406",)), _peer(123, 456))

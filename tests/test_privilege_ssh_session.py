"""Contracts for the bounded ordinary-SSH session control wire."""

from __future__ import annotations

import json
import socket
import struct
import threading
from typing import TYPE_CHECKING

import pytest
from privilege_ssh_session import (
    CompletionObservation,
    ControlClient,
    SessionHint,
    SSHSessionError,
    decode_hint,
    encode_hint,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


class _TestJSONObject:
    def __init__(self, pairs: list[tuple[str, object]]) -> None:
        self.values: dict[str, object] = dict(pairs)


def _hint(socket_path: Path) -> SessionHint:
    return SessionHint(
        seat="main",
        target="basement",
        key_label="0407",
        generation=7,
        route_id=bytes.fromhex("01" * 16),
        session_nonce=bytes.fromhex("02" * 32),
        control_socket=socket_path,
    )


def _receive(stream: socket.socket) -> dict[str, object]:
    header = stream.recv(4)
    assert len(header) == 4
    length = struct.unpack(">I", header)[0]
    body = stream.recv(length)
    assert len(body) == length
    value: object = json.loads(body, object_pairs_hook=_TestJSONObject)
    assert isinstance(value, _TestJSONObject)
    return value.values


def _send(stream: socket.socket, value: dict[str, object]) -> None:
    body = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    stream.sendall(struct.pack(">I", len(body)) + body)


def _serve_once(
    listener: socket.socket, handler: Callable[[socket.socket], None]
) -> threading.Thread:
    def serve() -> None:
        stream, _ = listener.accept()
        with stream:
            handler(stream)

    thread = threading.Thread(target=serve)
    thread.start()
    return thread


def test_hint_round_trip_preserves_the_exact_enrolled_bindings(tmp_path: Path) -> None:
    hint = _hint(tmp_path / "control.sock")

    assert decode_hint(encode_hint(hint)) == hint


@pytest.mark.parametrize(
    "text",
    [
        '{"v":1,"v":1}',
        '{"v":1,"seat":"main","target":"basement","key_label":"0407","generation":7,"route_id":"01","session_nonce":"02","control_socket":"/run/user/1000/x","extra":false}',
    ],
)
def test_decode_hint_refuses_ambiguous_or_extra_json_fields(text: str) -> None:
    with pytest.raises(SSHSessionError):
        decode_hint(text)


def test_control_client_keeps_one_peer_for_acquire_and_finish(tmp_path: Path) -> None:
    path = tmp_path / "control.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    hint = _hint(path)
    attempt = bytes.fromhex("03" * 16)
    observation = CompletionObservation(
        attempt_nonce=attempt,
        request_id=bytes.fromhex("04" * 16),
        kind="exited",
        code=17,
        output_complete=True,
    )

    def handler(stream: socket.socket) -> None:
        acquire = _receive(stream)
        assert acquire["operation"] == "acquire"
        assert acquire["attempt_nonce"] == attempt.hex()
        _send(
            stream,
            {
                "v": 1,
                "operation": "ready",
                "seat": "main",
                "target": "basement",
                "key_label": "0407",
                "generation": 7,
                "route_id": "01" * 16,
                "session_nonce": "02" * 32,
                "attempt_nonce": attempt.hex(),
            },
        )
        finish = _receive(stream)
        assert finish == {
            "v": 1,
            "operation": "finish",
            "seat": "main",
            "target": "basement",
            "key_label": "0407",
            "generation": 7,
            "route_id": "01" * 16,
            "session_nonce": "02" * 32,
            "attempt_nonce": attempt.hex(),
            "request_id": "04" * 16,
            "kind": "exited",
            "code": 17,
            "output_complete": True,
        }
        _send(
            stream,
            {
                "v": 1,
                "operation": "released",
                "seat": "main",
                "target": "basement",
                "key_label": "0407",
                "generation": 7,
                "route_id": "01" * 16,
                "session_nonce": "02" * 32,
                "attempt_nonce": attempt.hex(),
            },
        )

    thread = _serve_once(listener, handler)
    client = ControlClient(hint, timeout=1.0)
    client.acquire(attempt)
    client.finish(observation)
    thread.join(timeout=1.0)
    listener.close()
    assert not thread.is_alive()


def test_control_client_refuses_an_ack_bound_to_another_session(tmp_path: Path) -> None:
    path = tmp_path / "control.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    hint = _hint(path)
    attempt = bytes.fromhex("03" * 16)

    def handler(stream: socket.socket) -> None:
        _receive(stream)
        _send(
            stream,
            {
                "v": 1,
                "operation": "ready",
                "seat": "main",
                "target": "basement",
                "key_label": "0407",
                "generation": 7,
                "route_id": "05" * 16,
                "session_nonce": "02" * 32,
                "attempt_nonce": attempt.hex(),
            },
        )

    thread = _serve_once(listener, handler)
    with pytest.raises(SSHSessionError, match="session control failed"):
        ControlClient(hint, timeout=1.0).acquire(attempt)
    thread.join(timeout=1.0)
    listener.close()

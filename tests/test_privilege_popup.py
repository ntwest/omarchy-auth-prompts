"""Compatibility contract between verified seat context and the installed approval card."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, final

import pytest
from privilege_seat import CardContext
from privilege_seat_v2 import CardContextV2

if TYPE_CHECKING:
    from collections.abc import Callable


def _context() -> CardContext:
    return CardContext(
        requester="omarchy-main",
        requesting_account="ntw",
        target="omarchy-basement",
        execution_account="root",
        seat="omarchy-legion-laptop",
        selected_key="0406",
        key_fingerprint="SHA256:" + "A" * 43,
        request_id="1" * 32,
        command=("0 [7 bytes]: /bin/id",),
        argv_bytes=(b"/bin/id", b"-u"),
        approval_deadline_monotonic=120.0,
    )


def test_legacy_context_card_is_refused_by_signed_envelope_ui_models() -> None:
    from privilege_popup import build_open_envelope

    repo = Path(__file__).resolve().parent.parent
    frame = build_open_envelope(
        _context(),
        now_monotonic=20.0,
        now_epoch_ms=1_790_000_000_000,
        reply="@omarchy-privilege-1000-1234-" + "a" * 32,
        request_key="a" * 32,
        reply_server_pid=1234,
        reply_server_start=5678,
    )
    script = (
        "const fs=require('fs');"
        "const card=require(process.argv[1]);"
        "const wire=require(process.argv[2]);"
        "const value=JSON.parse(fs.readFileSync(0,'utf8'));"
        "if(card.validate(value.card)||wire.validEnvelope(value,value.deadlineEpochMs-1,card.validate))"
        "process.exit(1);"
    )
    completed = subprocess.run(
        [
            "node",
            "-e",
            script,
            str(repo / "ssh-askpass/plugin/PrivilegeModel.js"),
            str(repo / "ssh-askpass/privilege-plugin/TransportModel.js"),
        ],
        input=frame,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == ""


@pytest.mark.parametrize(
    ("context", "now"),
    [
        (replace(_context(), selected_key="unknown key"), 20.0),
        (replace(_context(), request_id="short"), 20.0),
        (replace(_context(), argv_bytes=(b"/bin/id",) * 65), 20.0),
        (replace(_context(), argv_bytes=(b"/bin/id", b"x" * 4097)), 20.0),
        (replace(_context(), argv_bytes=(b"", b"-u")), 20.0),
        (_context(), 120.0),
    ],
)
def test_refuses_unpresentable_or_expired_context(
    context: CardContext, now: float
) -> None:
    from privilege_popup import PopupProtocolError, build_open_envelope

    with pytest.raises(PopupProtocolError):
        build_open_envelope(
            context,
            now_monotonic=now,
            now_epoch_ms=1_790_000_000_000,
            reply="@omarchy-privilege-1000-1234-" + "a" * 32,
            request_key="a" * 32,
            reply_server_pid=1234,
            reply_server_start=5678,
        )


def test_reply_path_must_match_private_request_key() -> None:
    from privilege_popup import PopupProtocolError, build_open_envelope

    with pytest.raises(PopupProtocolError):
        build_open_envelope(
            _context(),
            now_monotonic=20.0,
            now_epoch_ms=1_790_000_000_000,
            reply="/tmp/forged-fifo",
            request_key="a" * 32,
            reply_server_pid=1234,
            reply_server_start=5678,
        )


@dataclass(frozen=True)
class _JsonObject:
    values: dict[str, object]


def _json_object(value: str) -> dict[str, object]:
    def unique(pairs: list[tuple[str, object]]) -> _JsonObject:
        return _JsonObject(dict(pairs))

    decoded: object = json.loads(value, object_pairs_hook=unique)
    assert isinstance(decoded, _JsonObject)
    return decoded.values


@final
class _Shell:
    reply: dict[str, str] | None
    status_value: str
    trailing: str

    def __init__(self, reply: dict[str, str] | None) -> None:
        self.reply = reply
        self.summoned: list[dict[str, object]] = []
        self.closed: list[tuple[str, str]] = []
        self.on_summon: Callable[[], None] | None = None
        self.close_succeeds = True
        self.status_value = (
            '{"boundInvocation":true,"boundReplySocket":true,"combinedApproval":true,'
            '"completeContext":true,"ready":true,"requestCleanup":true,"version":2}'
        )
        self.trailing = ""

    def status(self) -> str:
        return self.status_value

    def summon(self, envelope: str) -> bool:
        value = _json_object(envelope)
        self.summoned.append(value)
        if self.on_summon is not None:
            self.on_summon()
        if self.reply is not None:
            reply = dict(self.reply)
            request_id = value["requestId"]
            request_key = value["requestKey"]
            reply_path = value["reply"]
            assert isinstance(request_id, str)
            assert isinstance(request_key, str)
            assert isinstance(reply_path, str)
            reply.setdefault("requestId", request_id)
            reply.setdefault("requestKey", request_key)
            assert reply_path.startswith("@omarchy-privilege-")
            action = reply.get("action")
            kind = b"A" if action == "approve" else b"C" if action == "cancel" else b"X"
            pin = reply.get("pin", "")
            frame = (
                kind
                + reply["requestId"].encode()
                + reply["requestKey"].encode()
                + pin.encode()
            )
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
                channel.connect("\0" + reply_path[1:])
                channel.sendall(frame)
            if self.trailing:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as duplicate:
                    duplicate.connect("\0" + reply_path[1:])
                    duplicate.sendall(b"C" + request_id.encode() + request_key.encode())
        return True

    def close(self, request_id: str, request_key: str) -> bool:
        self.closed.append((request_id, request_key))
        return self.close_succeeds


def _adapter_context(*, deadline: float = 120.0) -> CardContextV2:
    context = _context()
    return CardContextV2(
        requester=context.requester,
        requesting_account=context.requesting_account,
        attested_original_caller_uid=1000,
        target=context.target,
        execution_account=context.execution_account,
        seat=context.seat,
        selected_key=context.selected_key,
        key_fingerprint=context.key_fingerprint,
        request_id=context.request_id,
        command=context.command,
        argv_bytes=context.argv_bytes,
        approval_deadline_monotonic=deadline,
    )


def test_adapter_uses_bound_abstract_socket_and_accepts_one_pin(tmp_path: Path) -> None:
    from privilege_popup_adapter import PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )

    pin = adapter.request_pin(_adapter_context())

    assert pin == bytearray(b"2468")
    assert len(shell.summoned) == 1
    envelope = shell.summoned[0]
    assert isinstance(envelope["reply"], str)
    assert envelope["reply"].startswith("@omarchy-privilege-")
    assert not (tmp_path / "omarchy-privilege/seat" / ("r." + "a" * 32)).exists()
    adapter.close()
    assert shell.closed == [("1" * 32, "a" * 32)]


@pytest.mark.parametrize(
    "reply",
    [
        {"action": "approve", "pin": "2468", "requestId": "b" * 32},
        {"action": "approve", "pin": "bad\nvalue"},
        {"action": "approve", "pin": "x" * 1025},
        {"action": "unexpected", "pin": "2468"},
    ],
)
def test_adapter_refuses_unbound_or_invalid_popup_replies(
    tmp_path: Path, reply: dict[str, str]
) -> None:
    from privilege_popup_adapter import PopupReplyRejected, PrivilegePopupAdapter

    shell = _Shell(reply)
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )

    with pytest.raises(PopupReplyRejected):
        adapter.request_pin(_adapter_context())

    assert shell.closed == [("1" * 32, "a" * 32)]
    assert not (tmp_path / "omarchy-privilege/seat" / ("r." + "a" * 32)).exists()


def test_adapter_refuses_old_fifo_ui_capability_before_creating_a_socket(
    tmp_path: Path,
) -> None:
    from privilege_popup_adapter import PopupUnavailable, PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    shell.status_value = (
        '{"boundInvocation":true,"combinedApproval":true,"completeContext":true,'
        '"requestCleanup":true,"version":1}'
    )
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )

    with pytest.raises(PopupUnavailable):
        adapter.request_pin(_adapter_context())

    assert shell.summoned == []
    assert not (tmp_path / "omarchy-privilege").exists()


def test_shell_timeout_logs_only_fixed_safe_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import privilege_popup_adapter
    import privilege_safe_logging

    messages: list[str] = []

    def record(_priority: int, message: str) -> None:
        messages.append(message)

    monkeypatch.setattr(
        privilege_safe_logging.syslog,
        "syslog",
        record,
    )

    def timeout(*_arguments: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired("secret-command", 0.2, output="PIN=2468")

    monkeypatch.setattr(privilege_popup_adapter.subprocess, "run", timeout)

    from privilege_popup_adapter import SubprocessPrivilegePopupShell

    assert SubprocessPrivilegePopupShell("secret-tool").status() == ""
    assert messages
    captured = "\n".join(messages)
    assert "component=popup-shell event=status outcome=start operation=status" in captured
    assert "component=popup-shell event=status outcome=timeout operation=status" in captured
    assert "secret-command" not in captured
    assert "2468" not in captured


def test_adapter_refuses_inactive_ui_before_binding_a_socket(tmp_path: Path) -> None:
    from privilege_popup_adapter import PopupUnavailable, PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    shell.status_value = (
        '{"boundInvocation":true,"boundReplySocket":true,"combinedApproval":true,'
        '"completeContext":true,"ready":false,"requestCleanup":true,"version":2}'
    )
    adapter = PrivilegePopupAdapter(shell=shell, runtime_dir=tmp_path)

    with pytest.raises(PopupUnavailable):
        adapter.request_pin(_adapter_context())

    assert shell.summoned == []
    assert not (tmp_path / "omarchy-privilege").exists()


def test_legacy_adapter_refuses_signed_envelope_ui_before_binding_a_socket(
    tmp_path: Path,
) -> None:
    from privilege_popup_adapter import PopupUnavailable, PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    shell.status_value = (
        '{"boundInvocation":true,"boundReplySocket":true,"combinedApproval":true,'
        '"completeContext":true,"ready":true,"requestCleanup":true,'
        '"signedEnvelope":true,"version":3}'
    )
    adapter = PrivilegePopupAdapter(shell=shell, runtime_dir=tmp_path)

    with pytest.raises(PopupUnavailable):
        adapter.request_pin(_adapter_context())

    assert shell.summoned == []
    assert not (tmp_path / "omarchy-privilege").exists()


def test_adapter_allows_bound_cancellation_and_refuses_a_second_reply(
    tmp_path: Path,
) -> None:
    from privilege_popup_adapter import PopupReplyRejected, PrivilegePopupAdapter

    cancelled = _Shell({"action": "cancel"})
    cancelled_runtime = tmp_path / "cancelled"
    cancelled_runtime.mkdir(mode=0o700)
    adapter = PrivilegePopupAdapter(
        shell=cancelled,
        runtime_dir=cancelled_runtime,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )
    assert adapter.request_pin(_adapter_context()) is None
    adapter.close()
    assert cancelled.closed == [("1" * 32, "a" * 32)]

    duplicated = _Shell({"action": "approve", "pin": "2468"})
    duplicated.trailing = '{"action":"cancel"}\n'
    duplicated_runtime = tmp_path / "duplicated"
    duplicated_runtime.mkdir(mode=0o700)
    adapter = PrivilegePopupAdapter(
        shell=duplicated,
        runtime_dir=duplicated_runtime,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )
    with pytest.raises(PopupReplyRejected):
        adapter.request_pin(_adapter_context())
    assert duplicated.closed == [("1" * 32, "a" * 32)]


def test_adapter_refuses_a_second_request_while_one_is_active(tmp_path: Path) -> None:
    from privilege_popup_adapter import PopupUnavailable, PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )
    second_request: list[PopupUnavailable] = []

    def request_again() -> None:
        with pytest.raises(PopupUnavailable) as caught:
            adapter.request_pin(_adapter_context())
        second_request.append(caught.value)

    shell.on_summon = request_again

    assert adapter.request_pin(_adapter_context()) == bytearray(b"2468")
    assert len(second_request) == 1
    adapter.close()
    assert shell.closed == [("1" * 32, "a" * 32)]


def test_adapter_preserves_reply_failure_when_bound_close_fails(tmp_path: Path) -> None:
    from privilege_popup_adapter import PopupReplyRejected, PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "invalid\nPIN"})
    shell.close_succeeds = False
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )

    with pytest.raises(PopupReplyRejected):
        adapter.request_pin(_adapter_context())

    assert shell.closed == [("1" * 32, "a" * 32)]
    assert not (tmp_path / "omarchy-privilege/seat" / ("r." + "a" * 32)).exists()


def test_adapter_closes_abstract_reply_socket_after_receiving_pin(
    tmp_path: Path,
) -> None:
    from privilege_popup_adapter import PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
        peer_origin=lambda _pid: True,
    )

    assert adapter.request_pin(_adapter_context()) == bytearray(b"2468")
    address = shell.summoned[0]["reply"]
    assert isinstance(address, str)
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel,
        pytest.raises(OSError),
    ):
        channel.connect("\0" + address[1:])
    adapter.close()


def _process_start(pid: int) -> int:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return int(fields[19])


def test_socket_reply_helper_checks_receiver_identity_before_pin_write() -> None:
    helper = Path(__file__).resolve().parent.parent / "bin/privilege-popup-reply"
    assert helper.is_file(), "privilege popup socket reply helper is missing"
    address = f"@omarchy-privilege-test-{os.getpid()}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind("\0" + address[1:])
        listener.listen(1)
        frame = b"A" + b"1" * 32 + b"a" * 32 + b"2468"
        wrong = subprocess.run(
            [
                str(helper),
                address,
                str(os.getpid() + 1),
                str(_process_start(os.getpid())),
            ],
            input=frame,
            capture_output=True,
            check=False,
            timeout=2,
        )
        assert wrong.returncode != 0
        listener.settimeout(0.1)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(0.1)
            assert connection.recv(1) == b""

        wrong_start = subprocess.run(
            [
                str(helper),
                address,
                str(os.getpid()),
                str(_process_start(os.getpid()) + 1),
            ],
            input=frame,
            capture_output=True,
            check=False,
            timeout=2,
        )
        assert wrong_start.returncode != 0
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(0.1)
            assert connection.recv(1) == b""

        same_user = subprocess.run(
            [str(helper), address, str(os.getpid()), str(_process_start(os.getpid()))],
            input=frame,
            capture_output=True,
            check=False,
            timeout=2,
        )
        assert same_user.returncode != 0
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(0.1)
            assert connection.recv(1) == b""

        cancel = b"C" + b"1" * 32 + b"a" * 32
        cancelled = subprocess.run(
            [str(helper), address, str(os.getpid()), str(_process_start(os.getpid()))],
            input=cancel,
            capture_output=True,
            check=False,
            timeout=2,
        )
        assert cancelled.returncode != 0
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(0.1)
            assert connection.recv(1) == b""


def test_socket_reply_helper_requires_exact_root_peer_identity() -> None:
    helper = Path(__file__).resolve().parent.parent / "bin/privilege-popup-reply"
    script = """\
import runpy
import sys
module = runpy.run_path(sys.argv[1])
matches = module["_expected_root_peer"]
assert matches((900, 0, 0), expected_pid=900, expected_start=77, peer_start=77) is True
assert matches((900, 1000, 0), expected_pid=900, expected_start=77, peer_start=77) is False
assert matches((901, 0, 0), expected_pid=900, expected_start=77, peer_start=77) is False
assert matches((900, 0, 0), expected_pid=900, expected_start=77, peer_start=78) is False
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, str(helper)],
        capture_output=True,
        check=False,
        timeout=2,
    )

    assert completed.returncode == 0, completed.stderr.decode()

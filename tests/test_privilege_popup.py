"""Compatibility contract between verified seat context and the installed approval card."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import final

import pytest
from privilege_seat import CardContext
from privilege_seat_v2 import CardContextV2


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


def test_verified_context_builds_card_accepted_by_real_ui_models() -> None:
    from privilege_popup import build_open_envelope

    repo = Path(__file__).resolve().parent.parent
    frame = build_open_envelope(
        _context(),
        now_monotonic=20.0,
        now_epoch_ms=1_790_000_000_000,
        reply=Path("/run/user/1000/omarchy-privilege/seat/r." + "a" * 32),
        request_key="a" * 32,
    )
    script = (
        "const fs=require('fs');"
        "const card=require(process.argv[1]);"
        "const wire=require(process.argv[2]);"
        "const value=JSON.parse(fs.readFileSync(0,'utf8'));"
        "if(!card.validate(value.card)||!wire.validEnvelope(value,value.deadlineEpochMs-1,card.validate))"
        "process.exit(1);"
        "process.stdout.write(card.rows(value.card).command);"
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
    assert "0 [7 bytes]: /bin/id" in completed.stdout
    assert "1 [2 bytes]: -u" in completed.stdout


@pytest.mark.parametrize(
    ("context", "now"),
    [
        (replace(_context(), selected_key="unknown"), 20.0),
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
            reply=Path("/run/user/1000/omarchy-privilege/seat/r." + "a" * 32),
            request_key="a" * 32,
        )


def test_reply_path_must_match_private_request_key() -> None:
    from privilege_popup import PopupProtocolError, build_open_envelope

    with pytest.raises(PopupProtocolError):
        build_open_envelope(
            _context(),
            now_monotonic=20.0,
            now_epoch_ms=1_790_000_000_000,
            reply=Path("/tmp/forged-fifo"),
            request_key="a" * 32,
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
        self.closed: list[str] = []
        self.status_value = (
            '{"boundInvocation":true,"combinedApproval":true,"completeContext":true,'
            '"requestCleanup":true,"version":1}'
        )
        self.trailing = ""

    def status(self) -> str:
        return self.status_value

    def summon(self, envelope: str) -> bool:
        value = _json_object(envelope)
        self.summoned.append(value)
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
            descriptor = os.open(reply_path, os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(
                    descriptor, (json.dumps(reply) + "\n" + self.trailing).encode()
                )
            finally:
                os.close(descriptor)
        return True

    def close(self, request_key: str) -> bool:
        self.closed.append(request_key)
        return True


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


def test_adapter_uses_private_fifo_and_accepts_one_bound_pin(tmp_path: Path) -> None:
    from privilege_popup_adapter import PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
    )

    pin = adapter.request_pin(_adapter_context())

    assert pin == bytearray(b"2468")
    assert len(shell.summoned) == 1
    envelope = shell.summoned[0]
    reply_path = tmp_path / "omarchy-privilege/seat" / ("r." + "a" * 32)
    assert envelope["reply"] == str(reply_path)
    assert not reply_path.exists()
    adapter.close()
    assert shell.closed == ["a" * 32]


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
    )

    with pytest.raises(PopupReplyRejected):
        adapter.request_pin(_adapter_context())

    assert shell.closed == ["a" * 32]
    assert not (tmp_path / "omarchy-privilege/seat" / ("r." + "a" * 32)).exists()


def test_adapter_refuses_incomplete_ui_capability_before_creating_a_fifo(
    tmp_path: Path,
) -> None:
    from privilege_popup_adapter import PopupUnavailable, PrivilegePopupAdapter

    shell = _Shell({"action": "approve", "pin": "2468"})
    shell.status_value = '{"version":1}'
    adapter = PrivilegePopupAdapter(
        shell=shell,
        runtime_dir=tmp_path,
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
    )

    with pytest.raises(PopupUnavailable):
        adapter.request_pin(_adapter_context())

    assert shell.summoned == []
    assert not (tmp_path / "omarchy-privilege").exists()


def test_adapter_allows_bound_cancellation_and_refuses_a_second_reply(
    tmp_path: Path,
) -> None:
    from privilege_popup_adapter import PopupReplyRejected, PrivilegePopupAdapter

    cancelled = _Shell({"action": "cancel"})
    adapter = PrivilegePopupAdapter(
        shell=cancelled,
        runtime_dir=tmp_path / "cancelled",
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
    )
    assert adapter.request_pin(_adapter_context()) is None
    adapter.close()
    assert cancelled.closed == ["a" * 32]

    duplicated = _Shell({"action": "approve", "pin": "2468"})
    duplicated.trailing = '{"action":"cancel"}\n'
    adapter = PrivilegePopupAdapter(
        shell=duplicated,
        runtime_dir=tmp_path / "duplicated",
        monotonic=lambda: 20.0,
        epoch_milliseconds=lambda: 1_790_000_000_000,
        request_key=lambda: "a" * 32,
    )
    with pytest.raises(PopupReplyRejected):
        adapter.request_pin(_adapter_context())
    assert duplicated.closed == ["a" * 32]

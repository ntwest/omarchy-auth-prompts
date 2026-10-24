"""Compatibility contract between verified seat context and the installed approval card."""

from __future__ import annotations

import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from privilege_seat import CardContext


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
        ["node", "-e", script, str(repo / "ssh-askpass/plugin/PrivilegeModel.js"),
         str(repo / "ssh-askpass/privilege-plugin/TransportModel.js")],
        input=frame, text=True, capture_output=True, check=False,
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
def test_refuses_unpresentable_or_expired_context(context: CardContext, now: float) -> None:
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

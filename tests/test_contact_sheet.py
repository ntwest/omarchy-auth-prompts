"""tools/contact_sheet.py: the pure parts (no screen involved)."""

from __future__ import annotations

import json

import contact_sheet as cs

from authprompts.base import events
from authprompts.turns import notices
from authprompts.turns.turns import KeyBusy, Verdict


def test_window_border_from_hyprctl_gradient() -> None:
    assert cs.window_border("ffe68e0d 0deg") == "#e68e0d"
    assert cs.window_border("ff33ccff ff00ff99 45deg") == "#33ccff"
    assert cs.window_border("") == ""


def test_crop_box_centres_the_backdrop() -> None:
    assert cs.crop_box(0, 0, 2560, 1440, 1.0) == "900,460 760x520"
    assert cs.crop_box(2560, 0, 3840, 2160, 1.5) == "3460,460 760x520"


def test_every_card_previews_on_the_plain_backdrop_without_the_tag() -> None:
    assert len({c.title for c in cs.CARDS}) == len(cs.CARDS)
    for card in cs.CARDS:
        data = json.loads(cs.payload(card, "#e68e0d", 2))
        assert (data["preview"], data["backdrop"], data["tag"]) == (True, True, False)
        assert card.plugin in ("ssh", "polkit")


def test_notice_tiles_cover_every_c2_text() -> None:
    tiles = cs.notice_tiles()
    assert len({t.title for t in tiles}) == len(tiles)
    assert all(t.body and not t.summary.startswith("@") for t in tiles)
    by = {t.title: t for t in tiles}
    brave = Verdict(
        ready=False,
        place=1,
        busy=KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True),
    )
    pk, ssh = cs.POLKIT_ENTRY, cs.SSH_ENTRY
    assert by["polkit waiting: Brave"].summary == notices.waiting_summary(pk, 1)
    assert by["polkit waiting: Brave"].summary.endswith("· auth-7f3a")
    assert by["polkit waiting: 2nd in line"].summary == notices.waiting_summary(pk, 2)
    assert by["ssh waiting: fido2-token"].summary == notices.waiting_summary(ssh, 1)
    assert by["polkit limit"].summary == notices.limit_summary(pk, brave, 60)
    assert by["ssh limit"].summary == notices.limit_summary(ssh, brave, 120)
    assert by["ssh limit"].body == (
        events.body_text(notices.action(ssh), ssh["requester"], "")
        + "\n"
        + notices.gave_up_line(ssh["label"], 120)
    )
    assert "2 min" in by["ssh limit"].summary
    assert "60 s" in by["polkit limit"].summary
    assert by["polkit interrupted"].summary == notices.taken_summary(pk, "Brave")
    assert by["ssh interrupted"].summary == notices.taken_summary(ssh, "Brave")
    assert by["ssh interrupted"].body == (
        events.body_text(notices.action(ssh), ssh["requester"], "")
        + "\n"
        + notices.taken_line("Brave")
    )
    assert by["wrong PIN"].summary == notices.wrong_pin_summary(7)
    assert by["wrong PIN"].body == events.body_text(
        notices.action(ssh), ssh["requester"], notices.replug_detail(7)
    )
    assert by["wrong PIN, replug"].body == events.body_text(
        notices.action(ssh), ssh["requester"], notices.replug_detail(3)
    )
    assert notices.replug_reminder(3) in by["wrong PIN, replug"].body
    assert notices.replug_reminder(7) not in by["wrong PIN"].body
    assert by["terminals while waiting"].summary == notices.gate_line(
        ssh["label"], brave
    )
    assert by["terminals while waiting"].body == notices.pkexec_line(brave)


def test_polkit_queue_card_previews_the_queue_line() -> None:
    card = next(c for c in cs.CARDS if c.title == "polkit: password, someone queued")
    assert (
        json.loads(cs.payload(card, "#e68e0d", 2))["queue"][0]["label"] == cs.SSH_HOST
    )

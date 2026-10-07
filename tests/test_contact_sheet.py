"""tools/contact_sheet.py: the pure parts (no screen involved)."""

from __future__ import annotations

import json

import contact_sheet as cs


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
    summaries = "\n".join(t.summary for t in tiles)
    for expected in ("Authorization waiting · next in line · auth-7f3a", "Authorization waiting · 2nd in line",
                     "SSH login waiting · next in line", "Authorization cancelled: Brave had your security key for 60 s",
                     "SSH login cancelled: Brave had your security key for 2 min",
                     "Authorization cancelled: Brave opened your security key — run it again when Brave is done",
                     "Wrong PIN for your security key: 7 tries left",
                     "auth-turn: ssh ntw@office-tower-omarchy waits: security key in use by Brave"):
        assert expected in summaries
    assert all(t.body and not t.summary.startswith("@") for t in tiles)


def test_replug_reminder_tile_matches_notices() -> None:
    import notices

    bodies = {t.title: t.body for t in cs.notice_tiles()}
    assert notices.replug_reminder(3) in bodies["wrong PIN, replug"]
    assert "Only" not in bodies["wrong PIN"]


def test_polkit_queue_card_previews_the_queue_line() -> None:
    card = next(c for c in cs.CARDS if c.title == "polkit: password, someone queued")
    assert json.loads(cs.payload(card, "#e68e0d", 2))["queue"][0]["label"] == cs.SSH_HOST

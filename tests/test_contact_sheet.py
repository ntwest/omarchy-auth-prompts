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

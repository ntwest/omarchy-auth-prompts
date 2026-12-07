"""wrong_pin.reread: the one wrong-PIN rule, shared by the ssh watchdog and the polkit companion
(spec v2.5)."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest

from authprompts.base import events
from authprompts.ssh import watchdog
from authprompts.turns import keys, notices, turns, wrong_pin

if TYPE_CHECKING:
    from collections.abc import Callable

Posted = list[tuple[str, str, str, str, str]]


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch) -> Posted:
    found: Posted = []

    def event(
        kind: str,
        summary: str,
        action: str,
        requester: str,
        detail: str = "",
        urgency: str = "normal",
        *,
        wait: bool = False,
    ) -> None:
        del urgency, wait
        found.append((kind, summary, action, requester, detail))

    monkeypatch.setattr(events, "event", event)
    return found


def reading_of(retries: int, plug: str = "boot:1:7") -> Callable[[], keys.Reading]:
    return lambda: keys.Reading("/dev/hidraw2", retries, "/sys/usb1/1-4", plug)


def test_a_drop_on_the_same_plug_posts_the_notice_with_the_replug_reminder_at_3(
    monkeypatch: pytest.MonkeyPatch, posted: Posted
) -> None:
    monkeypatch.setattr(keys, "single_device_reading", reading_of(7))
    new = wrong_pin.reread(
        8,
        "boot:1:7",
        "polkit-wrong-pin",
        "Authorize running '/usr/bin/true'",
        "bash (pid 9)",
    )
    assert new is not None
    assert new.retries == 7
    assert posted == [
        (
            "polkit-wrong-pin",
            "Wrong PIN for your security key: 7 tries left",
            "Authorize running '/usr/bin/true'",
            "bash (pid 9)",
            "",
        )
    ]
    monkeypatch.setattr(keys, "single_device_reading", reading_of(3))
    wrong_pin.reread(4, "boot:1:7", "polkit-wrong-pin", "a", "r")
    assert posted[-1][1:] == (
        "Wrong PIN for your security key: 3 tries left",
        "a",
        "r",
        notices.replug_reminder(3),
    )


@pytest.mark.parametrize(
    ("reading", "said"),
    [
        (reading_of(8), True),  # same tries: the reading, nothing said
        (reading_of(7, "boot:1:8"), False),  # replugged: not this plug-in's count
        (lambda: None, False),  # two keys, none, or no answer
    ],
)
def test_no_drop_or_another_plug_says_nothing(
    monkeypatch: pytest.MonkeyPatch,
    posted: Posted,
    reading: Callable[[], keys.Reading | None],
    said: bool,
) -> None:
    monkeypatch.setattr(keys, "single_device_reading", reading)
    assert (wrong_pin.reread(8, "boot:1:7", "x", "a", "r") is not None) is said
    assert posted == []


def test_the_watchdog_uses_the_shared_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[object, ...]] = []

    def reread(*args: object) -> None:
        seen.append(args)

    monkeypatch.setattr(wrong_pin, "reread", reread)
    tl = turns.TurnList()
    e = tl.register("ssh", os.getpid(), "root@h", "claude (pid 1)")
    tl.update(e["seq"], state="active", pin_retries=8, pin_plug="boot:1:7")
    watchdog.wrong_pin_check(tl, e["seq"], "root@h", "claude (pid 1)")
    assert seen == [
        (8, "boot:1:7", "ssh-wrong-pin", "SSH login to root@h", "claude (pid 1)")
    ]

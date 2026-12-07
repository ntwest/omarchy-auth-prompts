"""textutil and requester."""

from __future__ import annotations

from typing import TYPE_CHECKING

from authprompts.base import requester, textutil

if TYPE_CHECKING:
    from conftest import FakeSystem


def test_clean_strips_controls_collapses_and_caps() -> None:
    assert textutil.clean("a\nb\x1b[31m  c\t") == "a b [31m c"
    long = "x" * 200
    assert len(textutil.clean(long)) == 120
    assert textutil.clean(long).endswith("…")


def test_clean_strips_unicode_format_characters() -> None:
    rlo, pdf = "\N{RIGHT-TO-LEFT OVERRIDE}", "\N{POP DIRECTIONAL FORMATTING}"
    zwsp, bom = "\N{ZERO WIDTH SPACE}", "\N{ZERO WIDTH NO-BREAK SPACE}"
    assert textutil.clean(f"root@{rlo}liam.evil{pdf}") == "root@liam.evil"
    assert textutil.clean(f"ro{zwsp}ot@h{bom}x") == "root@hx"
    assert (
        textutil.clean("caf\N{LATIN SMALL LETTER E WITH ACUTE} ok")
        == "caf\N{LATIN SMALL LETTER E WITH ACUTE} ok"
    )


def test_markup_escape() -> None:
    assert textutil.markup_escape("<b>&</b>") == "&lt;b&gt;&amp;&lt;/b&gt;"


def test_describe_names_caller_and_app(fake: FakeSystem) -> None:
    fake.process(1, "systemd", ppid=0)
    fake.process(50, "Hyprland", ppid=1)
    fake.process(51, "kitty", ppid=50)
    fake.process(52, "zsh", ppid=51)
    fake.process(53, "claude", ppid=52)
    fake.process(54, "bash", ppid=53)
    fake.process(55, "pkexec-queued", ppid=54)
    assert requester.describe(55) == "claude (pid 53) in kitty"


def test_describe_without_app(fake: FakeSystem) -> None:
    fake.process(1, "systemd", ppid=0)
    fake.process(60, "cron", ppid=1)
    assert requester.describe(60) == "cron (pid 60)"


def test_describe_unknown_pid(fake: FakeSystem) -> None:
    assert requester.describe(999) == "unknown"

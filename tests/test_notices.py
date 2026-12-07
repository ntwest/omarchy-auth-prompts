"""notices and events.send/dismiss: wording, critical toasts with a fixed token, click to cancel."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from authprompts.base import events, procs
from authprompts.turns import notices, turns

if TYPE_CHECKING:
    from collections.abc import Sequence

    from conftest import FakeSystem

BRAVE = turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)
TOKEN = turns.KeyBusy("fido2-token", "fido2-token (fido2-token, pid 7)")
BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def ssh(seq: int = 4, label: str = "ntw@office-tower-omarchy") -> turns.Entry:
    return {
        "v": 1,
        "seq": seq,
        "kind": "ssh",
        "state": "waiting",
        "label": label,
        "requester": "claude (pid 4711) in foot",
        "pid": 1,
        "pid_start": 1,
        "token": "auth-7f3a",
    }


def polkit() -> turns.PolkitEntry:
    return {
        "v": 2,
        "seq": 9,
        "kind": "polkit",
        "state": "waiting",
        "label": "Authorize running '/usr/bin/true'",
        "requester": "bash (pid 9120) in foot",
        "pid": 1,
        "pid_start": 1,
        "agent": [1, 1],
        "links": None,
        "helpers": [],
        "since": 0.0,
        "deadline": 60.0,
        "cancelled": False,
        "token": "auth-0b1c",
    }


@pytest.mark.parametrize(
    ("place", "text"),
    [
        (1, "next in line"),
        (2, "2nd in line"),
        (3, "3rd in line"),
        (4, "4th in line"),
        (11, "11th in line"),
        (22, "22nd in line"),
    ],
)
def test_ordinal(place: int, text: str) -> None:
    assert notices.ordinal(place) == text


def test_waiting_wording() -> None:
    v = turns.Verdict(ready=False, place=2, busy=BRAVE)
    assert (
        notices.waiting_summary(polkit(), 2)
        == "Authorization waiting · 2nd in line · auth-0b1c"
    )
    assert (
        notices.waiting_summary(ssh(), 1)
        == "SSH login waiting · next in line · auth-7f3a"
    )
    assert notices.waiting_body(polkit(), v) == (
        "Security key in use by Brave. Click to cancel.\nAuthorize running '/usr/bin/true'"
    )
    assert notices.waiting_body(
        ssh(), turns.Verdict(ready=False, place=1, busy=TOKEN)
    ) == (
        "Security key in use by fido2-token. Click to cancel.\nSSH login to ntw@office-tower-omarchy"
    )
    behind = turns.Verdict(ready=False, place=2, ahead=ssh(3, "root@old-tower"))
    assert notices.waiting_body(polkit(), behind) == (
        "Waiting for SSH login to root@old-tower (claude (pid 4711) in foot) to finish. Click to cancel.\n"
        "Authorize running '/usr/bin/true'"
    )
    assert notices.waiting_body(polkit(), turns.Verdict(ready=False, place=2)) == (
        "Waiting for its turn. Click to cancel.\nAuthorize running '/usr/bin/true'"
    )
    assert (
        notices.blocker(behind)
        == "SSH login to root@old-tower (claude (pid 4711) in foot)"
    )
    assert (
        notices.blocker(turns.Verdict(ready=False, place=1, busy=BRAVE))
        == "Brave (brave, pid 4120)"
    )


def _syn_sent(fake: FakeSystem, inode: int) -> None:
    net = fake.proc / "net"
    net.mkdir(exist_ok=True)
    row = f"   0: 0100007F:9C40 0200007F:0016 02 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 0 10 0"
    (net / "tcp").write_text("header\n" + row + "\n")
    (net / "tcp6").write_text("header\n")


def test_connection_wait_wording_names_the_live_first_request(fake: FakeSystem) -> None:
    first = ssh(3, "ntw@omarchy-basement")
    first["pid"] = 1440858
    first["pid_start"] = 42
    _syn_sent(fake, 4242)
    fake.process(1440858, "ssh", start_ticks=42, fds={"3": "socket:[4242]"})
    queued = ssh(4, "ntw@omarchy-basement")
    queued["requester"] = "bun (pid 3216787)"
    verdict = turns.Verdict(ready=False, place=2, ahead=first)
    assert notices.connection_pending(first)
    assert (
        notices.waiting_summary(queued, verdict.place, ahead=verdict.ahead)
        == "SSH login waiting · 2nd in line · SSH connection pending · auth-7f3a"
    )
    assert notices.waiting_body(queued, verdict) == (
        "Waiting for SSH login to ntw@omarchy-basement (claude (pid 4711) in foot). SSH is not responding yet. "
        "No authentication prompt is open. Click to cancel.\nSSH login to ntw@omarchy-basement"
    )
    assert notices.connection_summary(first) == "SSH connection pending · auth-7f3a"
    assert notices.connection_body(first) == (
        "SSH login to ntw@omarchy-basement (claude (pid 4711) in foot) is waiting for SSH to respond. "
        "No authentication prompt is open."
    )


def test_connection_wait_does_not_trust_a_reused_pid(
    fake: FakeSystem, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = ssh(3, "ntw@omarchy-basement")
    first["pid"] = 1440858
    first["pid_start"] = 42
    _syn_sent(fake, 4242)
    fake.process(1440858, "ssh", start_ticks=43, fds={"3": "socket:[4242]"})

    def unexpected_connecting(pid: int) -> bool:
        raise AssertionError(pid)

    monkeypatch.setattr(procs, "connecting", unexpected_connecting)
    assert not notices.connection_pending(first)
    verdict = turns.Verdict(ready=False, place=2, ahead=first)
    assert (
        notices.waiting_summary(ssh(), verdict.place, ahead=verdict.ahead)
        == "SSH login waiting · 2nd in line · auth-7f3a"
    )


def test_connection_notice_waits_then_closes_without_a_cancel_action() -> None:
    t = Toasts()
    n = notices.ConnectionNotice(
        "auth-7f3a", grace=1.5, send=t.send, dismiss=t.dismiss, sleep=no_sleep
    )
    n.update(1.0, "s", "b")
    assert t.sent == []
    n.update(1.5, "s", "b")
    assert t.sent == [("s", "b", "normal", [])]
    n.close()
    assert t.dismissed == ["auth-7f3a"]


def test_result_wording() -> None:
    v = turns.Verdict(ready=False, place=1, busy=BRAVE)
    assert (
        notices.limit_summary(polkit(), v, 60)
        == "Authorization cancelled: Brave had your security key for 60 s"
    )
    assert (
        notices.limit_summary(ssh(), v, 120)
        == "SSH login cancelled: Brave had your security key for 2 min"
    )
    behind = turns.Verdict(ready=False, place=2, ahead=ssh(3))
    assert (
        notices.limit_summary(polkit(), behind, 60)
        == "Authorization cancelled: SSH login to ntw@office-tower-omarchy kept its turn for 60 s"
    )
    assert (
        notices.taken_summary(polkit(), "Brave")
        == "Authorization cancelled: Brave opened your security key — run it again when Brave is done"
    )
    assert notices.taken_summary(ssh(), "Brave").startswith(
        "SSH login cancelled: Brave opened"
    )
    assert (
        notices.wrong_pin_summary(7) == "Wrong PIN for your security key: 7 tries left"
    )
    assert notices.wrong_pin_summary(1) == "Wrong PIN for your security key: 1 try left"


def test_token_is_short_and_unique() -> None:
    tokens = {notices.new_token() for _ in range(50)}
    assert all(t.startswith("auth-") and len(t) == 9 for t in tokens)
    assert len(tokens) > 40


class Toasts:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str, list[str]]] = []
        self.dismissed: list[str] = []
        self.ok: list[bool] = []  # send results to play back (default: all succeed)
        self.confirm: list[
            bool
        ] = []  # dismiss answers to play back (default: confirmed)

    def send(
        self,
        summary: str,
        body: str,
        *,
        urgency: str = "normal",
        click: Sequence[str] = (),
    ) -> int | None:
        self.sent.append((summary, body, urgency, list(click)))
        return 42 if (self.ok.pop(0) if self.ok else True) else None

    def dismiss(self, token: str) -> bool:
        self.dismissed.append(token)
        return self.confirm.pop(0) if self.confirm else True


def no_sleep(_: float) -> None:
    pass


def notice(
    t: Toasts, token: str = "auth-7f3a", grace: float = 1.5
) -> notices.WaitingNotice:
    return notices.WaitingNotice(
        token,
        ["auth-turn", "cancel", "--seq", "4", "--start", "1"],
        grace=grace,
        send=t.send,
        dismiss=t.dismiss,
        sleep=no_sleep,
    )


def test_waiting_notice_grace_replace_and_close(tmp_path: Path) -> None:
    t = Toasts()
    n = notice(t)
    n.update(1.0, "s1", "b1")
    assert t.sent == []  # within the grace
    n.update(1.6, "s1", "b1")
    assert (tmp_path / "rt/notices/auth-7f3a").read_text().split()[0] == str(
        os.getpid()
    )  # a marker
    n.update(1.9, "s1", "b1")  # unchanged: not re-sent
    n.update(2.5, "s2", "b1")  # place changed: taken down, posted again
    assert (tmp_path / "rt/notices/auth-7f3a").exists()
    assert [(s, u) for s, _, u, _ in t.sent] == [("s1", "critical"), ("s2", "critical")]
    assert t.sent[0][3] == ["auth-turn", "cancel", "--seq", "4", "--start", "1"]
    assert t.dismissed == ["auth-7f3a"]
    n.close()
    assert t.dismissed == ["auth-7f3a", "auth-7f3a"]
    assert not (tmp_path / "rt/notices/auth-7f3a").exists()  # confirmed: marker gone
    n.close()
    assert len(t.dismissed) == 2  # once


def test_a_turn_within_the_grace_never_posts_or_dismisses() -> None:
    t = Toasts()
    n = notice(t, "auth-1")
    n.update(0.5, "s", "b")
    n.close()
    assert (t.sent, t.dismissed) == ([], [])


def test_a_failed_send_is_logged_once_and_a_posted_toast_still_goes(
    tmp_path: Path,
) -> None:
    """Plan review F6: posted, then a send failed, then posted again: the toast is dismissed."""
    t = Toasts()
    t.ok = [True, False, True]
    n = notice(t, "auth-1", grace=0)
    n.update(0, "s", "b")
    n.update(1, "s2", "b")
    n.update(2, "s3", "b")
    lines = (tmp_path / "state/events.log").read_text().splitlines()
    assert [json.loads(x)["kind"] for x in lines] == ["notify-failed"]
    t.dismissed.clear()
    n.close()
    assert t.dismissed == ["auth-1"]


def test_close_after_the_card_took_the_toast_down_is_done(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real events.dismiss against a shell that answers `none` (no such toast): one try, marker removed."""
    log = stub(tmp_path, "shell", "none")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    t = Toasts()
    n = notices.WaitingNotice(
        "auth-6",
        ["auth-turn", "cancel"],
        grace=0,
        send=t.send,
        dismiss=events.dismiss,
        sleep=no_sleep,
    )
    n.update(0, "s", "b")
    assert (tmp_path / "rt/notices/auth-6").exists()
    n.close()
    assert log.read_text().splitlines() == [
        "notifications",
        "dismiss",
        "auth-6",
    ]  # one try
    assert not (tmp_path / "rt/notices/auth-6").exists()


def test_a_dismiss_is_retried_until_confirmed_then_left_to_the_sweep(
    tmp_path: Path,
) -> None:
    t = Toasts()
    n = notice(t, "auth-2", grace=0)
    n.update(0, "s", "b")
    t.confirm = [False, True]
    n.close()
    assert t.dismissed == ["auth-2", "auth-2"]
    assert not (tmp_path / "rt/notices/auth-2").exists()
    n2 = notice(t, "auth-3", grace=0)
    n2.update(0, "s", "b")
    t.confirm = [False, False, False]
    n2.close()
    assert (tmp_path / "rt/notices/auth-3").exists()  # unconfirmed: the marker stays


def test_sweep_dismisses_the_toasts_of_dead_waiters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = stub(tmp_path, "shell", "ok")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    markers = tmp_path / "rt/notices"
    markers.mkdir(parents=True)
    (markers / "auth-dead").write_text("4242 1")
    me = procs.stat(os.getpid())
    assert me is not None
    (markers / "auth-live").write_text(f"{os.getpid()} {me.start}")
    notices.sweep()
    assert log.read_text().splitlines() == ["notifications", "dismiss", "auth-dead"]
    assert sorted(m.name for m in markers.iterdir()) == ["auth-live"]


def stub(tmp_path: Path, name: str, out: str) -> Path:
    log = tmp_path / f"{name}.log"
    script = tmp_path / name
    script.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" >> {log}\nenv >> {log}.env\nprintf "{out}"\n'
    )
    script.chmod(0o755)
    return log


def test_send_as_omarchy_action_critical_with_a_click_and_no_replace_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = stub(tmp_path, "notify", "17\\n")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert (
        events.send("S <b>", "B\x07", urgency="critical", click=["auth-turn", "cancel"])
        == 17
    )
    args = log.read_text().splitlines()
    assert args == [
        "--app-name",
        "omarchy-action",
        "-p",
        "-u",
        "critical",
        "S <b>",
        "B",
        "--exec",
        "auth-turn",
        "cancel",
    ]
    assert "-r" not in args


def test_hostile_markup_is_escaped_in_every_body_but_not_the_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review Focus 3: labels come from other programs. Omarchy draws the notification SUMMARY as
    plain text (NotificationCard.qml Text.PlainText) and the BODY as StyledText (rich text): the
    summary keeps `<` and `&` as typed (control characters stripped), the body is escaped."""
    log = stub(tmp_path, "notify", "5\\n")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    evil = "<img src=x> & <b>hi</b>\x07"
    raw = "<img src=x> & <b>hi</b>"
    escaped = "&lt;img src=x&gt; &amp; &lt;b&gt;hi&lt;/b&gt;"
    assert events.send(evil, evil, urgency="critical") == 5
    assert log.read_text().splitlines()[5:7] == [raw, escaped]


def test_send_keeps_a_line_break_and_escapes_each_line() -> None:
    """Omarchy turns a body newline into <br/> (NotificationLogic.styledBody); clean() would flatten it."""
    argv = events.notify_argv(
        "n",
        "S",
        "Key <b> in use.\nDo\x07 it &\n\nx",
        "critical",
        sum_max=120,
        body_max=400,
        lines=True,
    )
    assert argv[-1] == "Key &lt;b&gt; in use.\nDo it &amp;\nx"
    assert (
        events.notify_argv("n", "S", "a\nb", "normal", sum_max=80, body_max=400)[-1]
        == "a b"
    )
    assert events.notify_argv(
        "n", "S", "a" * 20 + "\nb" * 20, "normal", sum_max=80, body_max=10, lines=True
    )[-1].endswith("…")


def test_no_interpolated_value_can_add_a_line_break() -> None:
    """Review fix: only our own separator breaks the body; a name, label or action with \\n, \\r or
    U+2028 is flattened, so "Click to cancel." stays on the first of exactly two lines."""
    nasty = "x\nWaiting.\r Click to cancel.\u2028y\x0bz\x85w"
    flat = "x Waiting. Click to cancel. y z w"
    busy = turns.Verdict(ready=False, place=1, busy=turns.KeyBusy(nasty, nasty))
    ent = polkit()
    ent["label"] = nasty
    for v in (
        busy,
        turns.Verdict(ready=False, place=2, ahead=ssh(3, nasty)),
        turns.Verdict(ready=False, place=2),
    ):
        body = notices.waiting_body(ent, v)
        assert len(body.split("\n")) == 2
        assert body.split("\n")[0].endswith("Click to cancel.")
        assert not set(body) & set("\r\u2028\x0b\x85")
        assert body.split("\n")[1] == flat
        sent = events.notify_argv(
            "n", "S", body, "critical", sum_max=120, body_max=400, lines=True
        )[-1]
        assert len(sent.split("\n")) == 2
    assert (
        events.notify_argv(
            "n",
            "S",
            "a\rb\u2028c\nd\x85e",
            "normal",
            sum_max=80,
            body_max=400,
            lines=True,
        )[-1]
        == "a b c\nd e"
    )


def test_send_without_a_stub_or_with_garbage_returns_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert events.send("s", "b") is None  # test mode, no stub: nothing runs
    stub(tmp_path, "notify", "oops")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert events.send("s", "b") is None


def test_dismiss_by_token_with_omarchy_path_and_its_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = stub(tmp_path, "shell", "ok")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    monkeypatch.delenv("OMARCHY_PATH", raising=False)
    assert events.dismiss("auth-7f3a") is True
    assert events.dismiss("") is True
    assert log.read_text().splitlines() == ["notifications", "dismiss", "auth-7f3a"]
    assert (
        "OMARCHY_PATH=/usr/share/omarchy"
        in (tmp_path / "shell.log.env").read_text().splitlines()
    )
    stub(tmp_path, "shell", "none")
    assert events.dismiss("auth-7f3a") is True  # no such toast (the card took it down)
    stub(tmp_path, "shell", "Traceback")
    assert events.dismiss("auth-7f3a") is False  # not confirmed: retry later


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BIN), *args], capture_output=True, text=True, check=False, timeout=30
    )


def test_cancel_command_only_while_waiting(tmp_path: Path) -> None:
    tl = turns.TurnList()
    e = tl.register("ssh", os.getpid(), "root@h", "x")
    assert (
        run(
            "cancel", "--seq", str(e["seq"]), "--start", str(e["pid_start"] + 1)
        ).returncode
        == 1
    )
    assert (
        run("cancel", "--seq", str(e["seq"]), "--start", str(e["pid_start"])).returncode
        == 0
    )
    entry = tl.get(e["seq"])
    assert entry is not None
    assert entry.get("cancel_requested") is True
    tl.update(e["seq"], state="active")
    f = tl.register("ssh", os.getpid(), "root@h", "x")
    tl.update(f["seq"], state="active")
    assert (
        run("cancel", "--seq", str(f["seq"]), "--start", str(f["pid_start"])).returncode
        == 1
    )


def test_a_result_without_a_requester_reads_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = stub(tmp_path, "notify", "")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    events.event(
        "polkit-limit",
        "Authorization cancelled",
        "Authentication is needed to restart 'x.service'",
        "",
        wait=True,
    )
    assert not log.exists()
    assert "Authorization cancelled" in (tmp_path / "state/events.log").read_text()


def test_a_send_that_timed_out_is_still_dismissed(tmp_path: Path) -> None:
    """Rereview N5: busctl can time out after the toast landed; the dismiss follows any attempt."""
    t = Toasts()
    t.ok = [False]
    n = notice(t, "auth-4", grace=0)
    n.update(0, "s", "b")
    n.close()
    assert t.dismissed == ["auth-4"]
    assert not (tmp_path / "rt/notices/auth-4").exists()


def test_a_background_close_never_takes_down_a_newer_toast(tmp_path: Path) -> None:
    t = Toasts()
    n = notice(t, "auth-5", grace=0)
    n.update(0, "s", "b")
    n.close(wait=False)  # the companion's loop goes on
    n.update(1, "s2", "b")  # waits for that dismiss first
    assert t.dismissed == ["auth-5"]
    assert [x[0] for x in t.sent] == ["s", "s2"]
    n.close(wait=False)
    n.join()
    assert t.dismissed == ["auth-5", "auth-5"]


def test_sweep_drops_old_markers_and_caps_its_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = stub(tmp_path, "shell", "Traceback")  # a shell that never confirms
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    markers = tmp_path / "rt/notices"
    markers.mkdir(parents=True)
    old = markers / "auth-old0"
    old.write_text("4242 1")
    os.utime(old, (0, 0))
    for i in range(notices.SWEEP_MAX + 5):
        (markers / f"auth-{i:04x}").write_text("4242 1")
    notices.sweep()
    assert not old.exists()  # a day old: dropped, not dismissed
    assert (
        len(log.read_text().splitlines()) == 3 * notices.SWEEP_MAX
    )  # "notifications dismiss <t>" each
    assert (
        len(list(markers.iterdir())) == notices.SWEEP_MAX + 5
    )  # unconfirmed: kept for later


def test_shared_texts_for_the_watchdog_gate_and_contact_sheet() -> None:
    from authprompts.base import events

    assert (
        notices.taken_line("Brave")
        == "auth-turn: cancelled: security key taken by Brave"
    )
    assert (
        notices.gave_up_line("ntw@host", 120)
        == "auth-turn: gave up after 2 min; stopping ssh ntw@host"
    )
    assert notices.replug_detail(4) == ""
    assert notices.replug_detail(3) == notices.replug_reminder(3)
    assert notices.REPLUG_AT == 3
    assert (
        events.body_text("SSH login to h", "foot", "more")
        == "SSH login to h, requested by foot. more"
    )
    assert events.body_text("act", "", "") == "act."

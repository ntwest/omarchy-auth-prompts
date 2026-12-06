"""The polkit companion: claiming, the waiting/turn decision, notifications, limits, cancels, the
mid-request rule, tombstones (in-process with a fake world), and the stdin/stdout protocol (as a
program)."""

from __future__ import annotations

import json
import os
import select
import shutil
import signal
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, override

import pam_waiter
import pytest

from authprompts.base import procs
from authprompts.polkit import polkit_session as ps
from authprompts.turns import keys, keyuse, notices, turns

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from conftest import FakeSystem

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"
AGENT = 1139633
BRAVE = keyuse.External(
    pid=4120,
    start=1,
    comm="brave",
    use="open",
    name="Brave",
    long_name="Brave (brave, pid 4120)",
    browser=True,
)
OTHER = keyuse.External(
    pid=4121,
    start=1,
    comm="fido2-token",
    use="open",
    name="fido2-token",
    long_name="fido2-token (fido2-token, pid 4121)",
    browser=False,
)
FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
LABEL = "Authorize running '/usr/bin/true'"


class Clock:
    def __init__(self) -> None:
        self.t: float = 1_000_000.0

    def __call__(self) -> float:
        return self.t


class Toasts:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, list[str]]] = []
        self.dismissed: list[str] = []

    def send(
        self,
        summary: str,
        body: str,
        *,
        urgency: str = "normal",
        click: Sequence[str] = (),
    ) -> int | None:
        assert urgency == "critical"
        self.sent.append((summary, body, list(click)))
        return 5

    def dismiss(self, token: str) -> bool:
        self.dismissed.append(token)
        return True


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        may_hide: tuple[bool, str] = (True, ""),
        locked: bool = False,
    ) -> None:
        self.clock: Clock = Clock()  # wall time
        self.mono: Clock = Clock()  # monotonic time: never steps
        self.tl: turns.TurnList = turns.TurnList()
        self.toasts: Toasts = Toasts()
        self.out: list[dict[str, object]] = []
        self.bio: bool = False  # keys.plugged_bio, as the world says
        entry = self.tl.register_polkit(
            os.getpid(),
            LABEL,
            "",
            agent=(AGENT, 1),
            token="auth-0b1c",
            limit=60.0,
            now=self.clock(),
        )
        notice = notices.WaitingNotice(
            "auth-0b1c",
            ["auth-turn", "cancel"],
            grace=1.5,
            send=self.toasts.send,
            dismiss=self.toasts.dismiss,
        )
        self.session: ps.Session = ps.Session(
            self.tl,
            entry,
            may_hide=may_hide,
            notice=notice,
            emit=self.out.append,
            now=self.clock,
            mono=self.mono,
            claim_wait=2.0,
            cancel_ack=1.0,
            bio=lambda: self.bio,
            locked=locked,
        )

    def world(
        self,
        *,
        helpers: Sequence[tuple[int, int, int, int]] = (),
        busy: Sequence[keyuse.External] = (),
        locked: Sequence[tuple[int, int]] = (),
        no_waiter: Sequence[int] = (),
    ) -> ps.World:
        procs_ = tuple(
            keyuse.HelperProc(
                pid=p,
                start=s,
                unit=pam_waiter.HelperUnit(nr=n, peer=peer, uid=1000),
                waiter=p not in no_waiter,
            )
            for p, s, n, peer in helpers
        )
        users = tuple(
            keyuse.KeyUser(pid=p, start=s, comm="polkit-agent-he", use="lock")
            for p, s in locked
        )
        return ps.World(
            helpers=procs_,
            look=keyuse.Look(
                table=procs.Table(),
                users=users,
                externals=tuple(busy),
                steady=tuple(busy),
                unlisted=(),
            ),
        )

    def tick(
        self,
        after: float = 0.0,
        *,
        jump: float = 0.0,
        helpers: Sequence[tuple[int, int, int, int]] = (),
        busy: Sequence[keyuse.External] = (),
        locked: Sequence[tuple[int, int]] = (),
        no_waiter: Sequence[int] = (),
    ) -> None:
        """`after` seconds pass on both clocks; `jump` steps only the wall clock."""
        self.clock.t += after + jump
        self.mono.t += after
        self.session.tick(
            self.world(helpers=helpers, busy=busy, locked=locked, no_waiter=no_waiter)
        )

    def states(self) -> list[tuple[object, object]]:
        return [(m["state"], m["reason"]) for m in self.out]

    def entry(self) -> turns.PolkitEntry:
        e = self.tl.get(self.session.seq)
        assert e is not None
        assert e["kind"] == "polkit"
        return e


MINE = (7000, 5000, 41, AGENT)  # pid, start, counter, agent pid


def test_ready_at_once_is_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    assert h.states() == [("turn", "ready")]
    assert h.entry()["state"] == "turn"
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    assert h.toasts.sent == []


def test_every_message_says_bio_and_a_change_is_said_again(tmp_path: Path) -> None:
    """Spec v2.2: the card hears the plugged-in key's latest reading with each state."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert (h.out[-1]["state"], h.out[-1]["bio"]) == ("waiting", False)
    h.bio = True  # an ssh login read a key with a sensor
    h.tick(1.0, helpers=[MINE], busy=[BRAVE])
    assert [(m["state"], m["bio"]) for m in h.out] == [
        ("waiting", False),
        ("waiting", True),
    ]
    h.tick(0.1, helpers=[MINE])
    assert (h.out[-1]["state"], h.out[-1]["bio"]) == ("turn", True)


def test_message_reports_unknown_requesting_process_without_a_pkexec_link(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.session.show("test")
    assert h.out[-1]["requestingProcess"] is None


def test_message_reports_a_live_linked_pkexec_process(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    requester = "Terminal"
    linked = h.tl.register("pkexec", os.getpid(), "pkexec /usr/bin/true", requester)
    assert h.tl.update(linked["seq"], state="active")
    h.session.entry = {**h.session.entry, "links": linked["seq"]}
    proc = procs.stat(os.getpid())
    assert proc is not None

    h.session.show("test")

    assert h.out[-1]["requestingProcess"] == {
        "pid": proc.pid,
        "start": proc.start,
        "program": proc.comm,
        "requester": requester,
        "source": "local process",
    }


def test_message_relays_snapshotted_agent_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = Harness(tmp_path)

    def current_context(_proc: procs.Proc, _name: str) -> tuple[bool, str | None]:
        return True, '{"agent":"Codex","session":"ui"}'

    monkeypatch.setattr(turns.procs, "environ_value_current", current_context)
    linked = h.tl.register("pkexec", os.getpid(), "pkexec /usr/bin/true", "codex")
    assert h.tl.update(linked["seq"], state="active")
    h.session.entry = {**h.session.entry, "links": linked["seq"]}

    h.session.show("test")

    proc = procs.stat(os.getpid())
    assert proc is not None
    requesting_process = h.out[-1]["requestingProcess"]
    assert isinstance(requesting_process, dict)
    assert requesting_process == {
        "pid": proc.pid,
        "start": proc.start,
        "program": proc.comm,
        "requester": "codex",
        "source": "local process",
        "agentContext": {"agent": "Codex", "session": "ui"},
    }


def test_message_rejects_a_linked_pkexec_entry_after_its_pid_is_reused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = Harness(tmp_path)
    linked = h.tl.register("pkexec", os.getpid(), "pkexec /usr/bin/true", "Terminal")
    assert h.tl.update(linked["seq"], state="active")
    h.session.entry = {**h.session.entry, "links": linked["seq"]}
    proc = procs.stat(os.getpid())
    assert proc is not None

    def reused_pid(_pid: int) -> procs.Proc:
        return procs.Proc(
            proc.pid, proc.ppid, proc.state, proc.start + 1, proc.comm, proc.tty_nr
        )

    monkeypatch.setattr(procs, "stat", reused_pid)

    h.session.show("test")

    assert h.out[-1]["requestingProcess"] is None


def test_helpers_of_another_agent_are_not_claimed(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[(7001, 5001, 42, 999)], busy=[BRAVE])
    assert h.entry()["helpers"] == []
    assert h.states() == [
        ("starting", SHOWN)
    ]  # not confirmed until its own helper is claimed


SHOWN = "no helper with a running waiter claimed yet"


def test_shown_until_claimed_then_the_turn_for_good_after_the_claim_wait(
    tmp_path: Path,
) -> None:
    """Spec v2.3: `starting` until claimed (the card holds back 1 s, then shows), then the turn."""
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.tick(1.0, busy=[BRAVE])
    assert h.states() == [("starting", SHOWN)]
    h.tick(1.1, busy=[BRAVE])
    assert h.states() == [("starting", SHOWN), ("turn", "no helper claimed")]
    h.tick(0.5, helpers=[MINE], busy=[BRAVE])  # a claim now never hides it again
    assert h.states()[-1] == ("turn", "no helper claimed")


def test_shown_then_hidden_once_the_helper_and_its_waiter_are_seen(
    tmp_path: Path,
) -> None:
    """Spec v2.3: `starting` (the card holds its window back), then `waiting` once the claim and
    the waiter arrive (measured ≈ 0.1 s: within the card's 1 s hold-back, so it never appears)."""
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.tick(
        0.1, helpers=[MINE], busy=[BRAVE], no_waiter=[7000]
    )  # claimed; pam_exec not started yet
    assert h.states() == [("starting", SHOWN)]
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert [m["state"] for m in h.out] == ["starting", "waiting"]


def test_a_waiter_that_stops_running_shows_the_card_for_good(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("waiting", "")]
    h.tick(
        2.5, helpers=[MINE], busy=[BRAVE], no_waiter=[7000]
    )  # it crashed, or its alarm fired
    assert h.states()[-1] == ("turn", "the PAM waiter is not running")


def test_no_claim_in_the_turn_without_a_restart(tmp_path: Path) -> None:
    """Plan review F9/F-2: a finishing companion must not take the next request's helper."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    assert h.states() == [("turn", "ready")]
    nxt = (7100, 6000, 42, AGENT)  # the next request's helper, EOF not read yet
    h.tick(0.2, helpers=[MINE, nxt])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]


def test_a_restart_lets_the_turn_claim_its_new_helper(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.line("restart")  # a wrong password: PAM starts over
    again = (7100, 6000, 42, AGENT)
    h.tick(0.2, helpers=[MINE, again])
    assert h.entry()["helpers"] == [[7000, 5000, 41], [7100, 6000, 42]]
    h.tick(
        3.0, helpers=[MINE, again, (7200, 7000, 43, AGENT)]
    )  # long after: not any more
    assert len(h.entry()["helpers"]) == 2


def test_a_failure_shows_the_card_and_leaves_the_entry_for_the_fallback(
    tmp_path: Path,
) -> None:
    """Controller ruling 4: an internal error or SIGTERM is not the end of the flow."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.fail("error: LockTimeout")
    assert h.states()[-1] == ("turn", "error: LockTimeout")
    e = h.entry()
    assert not turns.is_tombstone(e)
    assert e["state"] == "waiting"  # the waiter falls back once we are gone


def test_never_hides_without_the_waiter(tmp_path: Path) -> None:
    h = Harness(tmp_path, may_hide=(False, "the PAM waiter is not installed"))
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("turn", "the PAM waiter is not installed")]


def test_without_the_waiter_our_own_helper_on_the_key_never_cancels(
    tmp_path: Path,
) -> None:
    """Asus, 2 December: no root waiter, so the companion says `turn` at once and pam_u2f opens the
    key before the helper is claimed. That scan names the helper "an earlier authorization"; the same
    tick claims it. It is this request's own helper, so the request goes on."""
    own = keyuse.External(
        pid=MINE[0],
        start=MINE[1],
        comm="polkit-agent-he",
        use="lock",
        name=keyuse.EARLIER_REQUEST,
        long_name=f"{keyuse.EARLIER_REQUEST} (polkit-agent-he, pid 7000)",
    )
    h = Harness(tmp_path, may_hide=(False, "the PAM waiter is not installed"))
    h.tick(busy=[own], locked=[MINE[:2]])  # before the helper is listed
    h.tick(0.3, helpers=[MINE], busy=[own], locked=[MINE[:2]], no_waiter=[MINE[0]])
    h.tick(0.3, helpers=[MINE], busy=[own], locked=[MINE[:2]], no_waiter=[MINE[0]])
    assert all(state != "cancelled" for state, _ in h.states())
    h.tick(
        0.3, helpers=[MINE], busy=[own, BRAVE], locked=[MINE[:2]], no_waiter=[MINE[0]]
    )
    assert h.states()[-1] == (
        "cancelled",
        "taken",
    )  # anyone else on the key still cancels
    assert h.out[-1]["blockedBy"] == "Brave"


def test_waiting_card_then_turn_without_toast(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.out == [
        {
            "state": "waiting",
            "place": 1,
            "blockedBy": "Brave (brave, pid 4120)",
            "waitedMs": 0,
            "reason": "",
            "bio": False,
            "pinRetries": -1,
            "token": "auth-0b1c",
            "requestingProcess": None,
            "host": ps.HOST,
        }
    ]
    h.tick(1.0, helpers=[MINE], busy=[BRAVE])
    assert h.toasts.sent == []  # within the 1.5 s grace
    assert len(h.out) == 1  # nothing changed: nothing said
    h.tick(0.6, helpers=[MINE], busy=[BRAVE])
    assert h.toasts.sent == []
    h.tick(1.0, helpers=[MINE])
    assert h.states()[-1] == ("turn", "ready")


def test_a_pam_message_while_waiting_is_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("pam\n")
    assert h.states() == [("waiting", ""), ("turn", "pam")]
    assert h.entry()["state"] == "turn"


def test_a_pam_word_promotes_a_hidden_request_behind_a_busy_key_so_the_approve_line_needs_quiet(
    tmp_path: Path,
) -> None:
    """A `pam` word promotes a hidden request even while another program holds the key. pam_exec
    without `quiet` sends a pam_error on every non-zero exit (approve-pam's step-aside), and the card
    turns any PAM event into `pam`. So only the approve-pam line with `quiet` may count as silent:
    the line without it still sets `talker_first`, which keeps `may_hide` false."""
    import pam_edit

    waiter = pam_waiter.waiter_line(1)
    tail = f"{waiter}\nauth sufficient pam_u2f.so cue\nauth required pam_unix.so\n"
    loud = "auth [success=done default=ignore] pam_exec.so /usr/local/lib/remote-approval/approve-pam\n"
    quiet = "auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam\n"
    assert pam_edit.analyse(loud + tail).talker_first
    assert not pam_edit.analyse(quiet + tail).talker_first
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("waiting", "")]
    assert h.entry()["state"] == "waiting"
    h.session.line("pam\n")
    assert h.states()[-1] == ("turn", "pam")
    assert h.entry()["state"] == "turn"  # promoted, although the key is still busy
    assert h.out[-1]["state"] == "turn"


def test_our_helper_holding_the_lock_while_waiting_is_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(0.2, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)])
    assert h.states()[-1] == ("turn", "the key is in use by this request")


def test_the_limit_cancels_the_card_first_then_marks_the_entry(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(2.0, helpers=[MINE], busy=[BRAVE])
    assert not h.toasts.sent
    h.tick(58.0, helpers=[MINE], busy=[BRAVE])
    assert h.states()[-1] == ("cancelled", "limit")
    assert h.entry()["cancelled"] is False  # the card cancels the flow first
    log = [
        json.loads(x) for x in (tmp_path / "state/events.log").read_text().splitlines()
    ]
    assert (log[-1]["kind"], log[-1]["action"]) == ("polkit-limit", LABEL)
    h.session.notice.join()  # the dismiss runs in the background
    assert not h.toasts.dismissed
    h.tick(0.5, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["cancelled"] is False
    h.tick(0.6, helpers=[MINE], busy=[BRAVE])  # cancel_ack: the card never ended it
    assert h.entry()["cancelled"] is True
    h.session.end()
    assert turns.is_tombstone(h.entry())


def test_the_flow_ending_after_a_cancel_marks_the_tombstone_cancelled(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("cancel")  # Escape is impossible while hidden; the lock screen
    assert h.states()[-1] == ("cancelled", "user")
    h.session.end()  # stdin EOF
    e = h.entry()
    assert (e["cancelled"], e["state"]) == (True, "waiting")
    assert "ended" in e


def test_a_notification_click_cancels(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.tl.request_cancel(h.session.seq, h.entry()["pid_start"])
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.states()[-1] == ("cancelled", "user")
    assert not (
        tmp_path / "state/events.log"
    ).exists()  # the user's own cancel is not logged


def test_mid_request_only_while_our_helper_holds_the_key(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.tick(
        0.3, helpers=[MINE], busy=[BRAVE]
    )  # pam_u2f not on the key (password prompt)
    assert h.states() == [("turn", "ready")]
    h.tick(0.3, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)])
    assert h.states()[-1] == ("cancelled", "taken")
    assert h.out[-1]["blockedBy"] == "Brave"
    log = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert log["kind"] == "polkit-taken"


def test_end_without_a_cancel_is_a_done_tombstone(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.end()
    h.session.end()
    e = h.entry()
    assert (e["state"], e["cancelled"]) == ("done", False)
    assert h.tl.live() == []


def test_a_client_giving_up_while_waiting_ends_silently(tmp_path: Path) -> None:
    """systemctl's D-Bus call times out after 25 s: polkit cancels the request, the card's flow
    ends, stdin closes. An end, not a limit: the toast goes, nothing is logged or notified."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(25.0, helpers=[MINE], busy=[BRAVE])
    assert not h.toasts.sent
    h.session.end()
    h.session.notice.join()  # the dismiss runs in the background
    assert not h.toasts.dismissed
    assert (h.entry()["state"], h.entry()["cancelled"]) == ("done", False)
    assert not (tmp_path / "state/events.log").exists()
    assert [m["state"] for m in h.out] == [
        "waiting",
        "done",
    ]  # F20: the flow really ended: done


def test_a_clock_jump_never_breaks_the_wait(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(
        jump=-3600.0, helpers=[MINE], busy=[BRAVE]
    )  # the wall clock was set back an hour
    assert h.states() == [("waiting", "")]
    assert h.toasts.sent == []
    h.tick(
        61.0, jump=3600.0, helpers=[MINE], busy=[BRAVE]
    )  # and forward again, past the deadline
    assert h.states()[-1] == ("cancelled", "limit")


def test_waits_behind_an_earlier_ssh_and_says_so(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    tl = h.tl
    s = tl.register("ssh", os.getpid(), "root@old-tower", "claude (pid 1)")
    tl.update(s["seq"], state="active")
    h.tick(helpers=[MINE])
    assert h.out[-1]["state"] == "waiting"
    assert h.out[-1]["blockedBy"] == "SSH login to root@old-tower (claude (pid 1))"


# ---- the program --------------------------------------------------------------------------


def start() -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [str(BIN), "polkit-session"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def read_line(child: subprocess.Popen[bytes], timeout: float = 10) -> dict[str, object]:
    assert child.stdout is not None
    ready_fds, _, _ = select.select([child.stdout], [], [], timeout)
    assert ready_fds, "no output"
    data: dict[str, object] = json.loads(child.stdout.readline())
    return data


def test_program_says_turn_and_tombstones_at_eof(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(
        json.dumps({"cookie": "c1", "label": LABEL, "actionId": "org.x"}).encode()
        + b"\n"
    )
    child.stdin.flush()
    assert read_line(child)["state"] == "turn"  # the key is free
    [entry] = turns.TurnList().entries()
    assert entry["kind"] == "polkit"
    assert entry["label"] == LABEL
    child.stdin.close()
    assert child.wait(timeout=10) == 0
    assert turns.TurnList().live() == []


def test_program_sigterm_leaves_the_entry_for_the_waiters_fallback(
    tmp_path: Path,
) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    read_line(child)
    seq = turns.TurnList().entries()[0]["seq"]
    child.send_signal(signal.SIGTERM)
    assert child.wait(timeout=10) == 0
    e = turns.TurnList().get(seq)
    assert e is not None
    assert e["kind"] == "polkit"
    assert not turns.is_tombstone(e)  # SIGTERM is not the end of the flow
    assert turns.TurnList().live() == []  # its companion is gone: not live


def test_program_hears_words_sent_with_the_start_line(tmp_path: Path) -> None:
    """Plan review F4/m1: the start line and `cancel` arrive in one read."""
    child = start()
    assert child.stdin is not None
    child.stdin.write(
        json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\ncancel\n"
    )
    child.stdin.flush()
    assert read_line(child)["state"] == "cancelled"
    child.stdin.close()
    assert child.wait(timeout=10) == 0


def test_program_bad_first_line_shows_the_card(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(b"not json\n")
    child.stdin.close()
    assert read_line(child)["state"] == "turn"
    assert child.wait(timeout=10) == 2
    assert turns.TurnList().entries() == []


def test_program_dismisses_toasts_of_killed_companions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shell = tmp_path / "shell"
    log = tmp_path / "shell.log"
    shell.write_text(f'#!/bin/sh\necho "$@" >> {log}\n')
    shell.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(shell))
    tl = turns.TurnList()
    dead = subprocess.Popen(["/usr/bin/sleep", "30"])
    stale = tl.register_polkit(
        dead.pid, "x", "", agent=(1, 1), token="auth-dead", limit=60
    )
    dead.kill()
    dead.wait()
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c2", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    read_line(child)
    child.stdin.close()
    child.wait(timeout=10)
    assert "notifications dismiss auth-dead" in log.read_text()
    assert tl.get(stale["seq"]) is None


def test_read_first_line_keeps_what_follows(tmp_path: Path) -> None:
    r, w = os.pipe()
    os.write(w, b'{"cookie": "c", "label": "L"}\npam\ncan')
    first, rest = ps.read_first_line(r, 1.0)
    os.close(r)
    os.close(w)
    assert first == {"cookie": "c", "label": "L"}
    assert ps.split_lines(rest) == (["pam"], b"can")


def test_split_lines() -> None:
    assert ps.split_lines(b"pam\ncan") == (["pam"], b"can")
    assert ps.split_lines(b"") == ([], b"")


def test_a_polite_libfido2_waiter_never_cancels_across_a_close_and_reopen(
    tmp_path: Path, fake: FakeSystem
) -> None:
    """System review m8 + F25: libfido2 1.17 closes and reopens after winning the lock; a waiter
    queued behind our helper is `waiting`, gone for a scan, then `waiting` again: no cancel. The
    scans go through keyuse classification on a fake /proc (open fd, no lock, fido2-token comm)."""
    node = fake.hidraw("hidraw2", FIDO)
    env = {"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}
    fake.process(os.getpid(), "pytest", env=env)
    fake.process(
        7000,
        "polkit-agent-he",
        start_ticks=5000,
        uid=1000,
        env=env,
        cgroup=f"0::/system.slice/x/polkit-agent-helper@41-81921-{AGENT}_1113947-1000.service",
    )
    h = Harness(tmp_path)
    debounce = keyuse.Debounce()
    h.session.tick(ps.read_world(h.tl, 1000, debounce))
    assert h.states() == [("turn", "ready")]
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    (fake.proc / "locks").write_text(
        f"1: FLOCK ADVISORY WRITE 7000 {fake.lock_key(node)} 0 EOF\n"
    )
    for polite_there in (True, False, True, True):
        shutil.rmtree(fake.proc / "77", ignore_errors=True)
        if polite_there:
            fake.process(77, "fido2-token", fds={"5": node}, env=env)
        h.clock.t += 0.25
        world = ps.read_world(h.tl, 1000, debounce)
        assert [u.use for u in world.look.users if u.pid == 7000] == ["lock"]
        assert [e.use for e in world.look.externals] == (
            ["waiting"] if polite_there else []
        )
        h.session.tick(world)
    assert h.states() == [("turn", "ready")]


class KeyWorld:
    """A fake /proc with our helper (pid 7000, entry's agent), the key's node and processes that count."""

    def __init__(self, tmp_path: Path, fake: FakeSystem) -> None:
        self.fake: FakeSystem = fake
        self.node: Path = fake.hidraw("hidraw2", FIDO)
        self.env: dict[str, str] = {
            "OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")
        }
        fake.process(os.getpid(), "pytest", env=self.env)
        self.cg: str = f"0::/system.slice/x/polkit-agent-helper@41-81921-{AGENT}_1113947-1000.service"
        fake.process(
            7000,
            "polkit-agent-he",
            start_ticks=5000,
            uid=1000,
            env=self.env,
            cgroup=self.cg,
            fds={"5": self.node},
        )
        self.h: Harness = Harness(tmp_path)
        self.debounce: keyuse.Debounce = keyuse.Debounce()

    def locks(self, *lines: str) -> None:
        key = self.fake.lock_key(self.node)
        (self.fake.proc / "locks").write_text(
            "".join(f"{i}: {x.format(key=key)}\n" for i, x in enumerate(lines, 1))
        )

    def scan(self, after: float = 0.25) -> ps.World:
        self.h.clock.t += after
        self.h.mono.t += after
        world = ps.read_world(self.h.tl, 1000, self.debounce)
        self.h.session.tick(world)
        return world


def test_our_helper_blocked_on_the_flock_while_brave_holds_it_is_mid_request(
    tmp_path: Path, fake: FakeSystem
) -> None:
    """F07, through keyuse on a fake /proc: our root helper's fds are unreadable in life; the scan
    sees it as a queued flock (`->`, use `waiting`) behind Brave's lock. Any classified use counts."""
    w = KeyWorld(tmp_path, fake)
    w.scan()
    assert w.h.states() == [("turn", "ready")]
    fake.process(4120, "brave", env=w.env, fds={"6": w.node})
    w.locks(
        "FLOCK ADVISORY WRITE 4120 {key} 0 EOF",
        "-> FLOCK ADVISORY WRITE 7000 {key} 0 EOF",
    )
    world = w.scan()
    assert [u.use for u in world.look.users if u.pid == 7000] == ["waiting"]
    assert w.h.states()[-1] == ("cancelled", "taken")
    assert w.h.out[-1]["blockedBy"] == "Brave"


def test_our_helper_alone_on_the_key_cancels_nothing(
    tmp_path: Path, fake: FakeSystem
) -> None:
    w = KeyWorld(tmp_path, fake)
    w.scan()
    w.locks("-> FLOCK ADVISORY WRITE 7000 {key} 0 EOF")
    w.scan()
    w.scan()
    assert w.h.states() == [("turn", "ready")]


def test_end_says_done(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.end()
    assert h.out[-1]["state"] == "done"


def test_end_after_a_cancel_says_cancelled_then_done(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("cancel")
    h.session.end()
    assert [m["state"] for m in h.out] == ["waiting", "cancelled", "done"]


def test_an_error_in_end_is_logged_and_leaves_the_entry_in_fallback_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F23: never swallowed silently."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(h.tl, "update_polkit", boom)
    h.session.end()
    log = [
        json.loads(x) for x in (tmp_path / "state/events.log").read_text().splitlines()
    ]
    assert log[-1]["kind"] == "polkit-end-failed"
    assert "disk full" in log[-1]["detail"]
    assert not turns.is_tombstone(h.entry())
    assert [m["state"] for m in h.out] == [
        "waiting"
    ]  # no "done" for an end that did not happen


def test_no_claim_after_a_cancel_is_requested_or_asked(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    assert h.tl.request_cancel(h.session.seq, h.entry()["pid_start"])
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])  # the click, and our helper appears
    assert h.states()[-1] == ("cancelled", "user")
    assert h.entry()["helpers"] == []
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == []
    h2 = Harness(tmp_path)
    h2.tick(busy=[BRAVE])
    h2.session.line("cancel")
    h2.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h2.entry()["helpers"] == []


def test_no_claim_after_eof(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.session.end()
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == []


def test_no_claim_in_the_turn_after_a_restart_while_stdin_has_unread_words(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.line("restart")
    h.session.quiet = lambda: False
    again = (7100, 6000, 42, AGENT)
    h.tick(0.2, helpers=[MINE, again])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    h.session.quiet = lambda: True
    h.tick(0.2, helpers=[MINE, again])
    assert h.entry()["helpers"] == [[7000, 5000, 41], [7100, 6000, 42]]


def test_a_pam_word_does_not_open_the_claim_window_once_a_helper_is_listed(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("pam")
    h.tick(0.1, helpers=[MINE, (7100, 6000, 42, AGENT)], busy=[BRAVE])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]


def test_a_pam_word_does_not_open_the_claim_window_after_claim_wait(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.session.line("pam")
    h.tick(2.5, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == []


def test_a_turn_reached_before_the_helper_exists_claims_it_within_claim_wait(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick()  # ready on the first tick, no helper yet
    assert h.states() == [("turn", "ready")]
    h.tick(0.5, helpers=[MINE])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    h.tick(0.2, helpers=[MINE, (7100, 6000, 42, AGENT)])  # but only the one helper
    assert len(h.entry()["helpers"]) == 1


def test_that_early_claim_keeps_the_quiet_check_and_ends_after_claim_wait(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick()
    h.session.quiet = lambda: False
    h.tick(0.5, helpers=[MINE])
    assert h.entry()["helpers"] == []
    h.session.quiet = lambda: True
    h.tick(2.0, helpers=[MINE])
    assert h.entry()["helpers"] == []


def test_a_waiter_that_stops_at_half_a_second_makes_the_turn_final_at_once(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("waiting", "")]
    h.tick(0.5, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])
    assert h.states()[-1] == ("turn", "the PAM waiter is not running")
    assert h.entry()["state"] == "turn"


def test_a_wall_clock_step_back_does_not_keep_claims_open(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick()
    h.tick(jump=-3600.0)  # wall clock set back an hour
    h.tick(2.5, helpers=[MINE])  # monotonic: claim_wait is over
    assert h.entry()["helpers"] == []


def test_cancel_is_said_to_the_card_before_the_event_is_posted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    said: list[int] = []

    def note(*_a: object, **_k: object) -> None:
        said.append(len(h.out))

    monkeypatch.setattr(ps.events, "event", note)
    h.tick(61.0, helpers=[MINE], busy=[BRAVE])
    assert h.states()[-1] == ("cancelled", "limit")
    assert said == [2]  # waiting, cancelled: both already on stdout


def test_run_reports_a_failure_while_building_the_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object, **_k: object) -> tuple[bool, str]:
        raise OSError("no pacman")

    monkeypatch.setattr(ps.system_checks, "may_hide", boom)
    r, w = os.pipe()
    out_r, out_w = os.pipe()
    os.write(w, json.dumps({"cookie": "c", "label": LABEL}).encode() + b"\n")
    old = signal.getsignal(signal.SIGTERM)
    try:
        assert ps.run(r, out_w) == 0
        os.close(out_w)
        lines = os.read(out_r, 4096).decode().splitlines()
    finally:
        signal.signal(signal.SIGTERM, old)
        for fd in (r, w, out_r):
            os.close(fd)
    assert json.loads(lines[-1])["reason"] == "error: no pacman"
    assert [json.loads(line)["bio"] for line in lines] == [False] * len(
        lines
    )  # even with no session
    [entry] = turns.TurnList().entries()
    assert entry["kind"] == "polkit"
    assert not turns.is_tombstone(entry)


def test_run_always_passes_the_running_agents_pid_to_may_hide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The version-only check (agent=None) must never be what the companion uses."""
    seen: list[dict[str, object]] = []

    def fake_may_hide(*args: object, **kwargs: object) -> tuple[bool, str]:
        seen.append({"args": args, "kwargs": kwargs})
        return False, "test"

    monkeypatch.setattr(ps.system_checks, "may_hide", fake_may_hide)
    r, w = os.pipe()
    out_r, out_w = os.pipe()
    os.write(w, json.dumps({"cookie": "c", "label": LABEL}).encode() + b"\n")
    os.close(w)
    old = signal.getsignal(signal.SIGTERM)
    try:
        assert ps.run(r, out_w) == 0
    finally:
        signal.signal(signal.SIGTERM, old)
        for fd in (r, out_r, out_w):
            os.close(fd)
    assert seen == [{"args": (), "kwargs": {"agent": os.getppid()}}]


def test_every_fallback_line_says_bio_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The card reads `bio` from every line: the no-start-line and no-entry fallbacks carry it as well."""

    def say(feed: bytes | None) -> list[dict[str, object]]:
        r, w = os.pipe()
        out_r, out_w = os.pipe()
        if feed is not None:
            os.write(w, feed)
        os.close(w)
        old = signal.getsignal(signal.SIGTERM)
        try:
            ps.run(r, out_w)
            os.close(out_w)
            return [
                json.loads(line) for line in os.read(out_r, 4096).decode().splitlines()
            ]
        finally:
            signal.signal(signal.SIGTERM, old)
            for fd in (r, out_r):
                os.close(fd)

    monkeypatch.setattr(ps, "FIRST_LINE_WAIT", 0.05)
    [no_start] = say(None)
    assert (no_start["reason"], no_start["bio"]) == ("no start line", False)

    def refuse(*_a: object, **_k: object) -> turns.PolkitEntry:
        raise OSError("full")

    monkeypatch.setattr(turns.TurnList, "register_polkit", refuse)
    [no_entry] = say(json.dumps({"cookie": "c", "label": LABEL}).encode() + b"\n")
    assert (no_entry["reason"], no_entry["bio"]) == ("no entry: full", False)


def test_bio_is_read_on_a_state_change_or_once_a_second(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    reads: list[int] = []

    def bio() -> bool:
        reads.append(1)
        return h.bio

    h.session.bio = bio
    h.tick(helpers=[MINE], busy=[BRAVE])
    n = len(reads)
    for _ in range(5):
        h.tick(
            0.1, helpers=[MINE], busy=[BRAVE]
        )  # same state, within a second: no new read
    assert len(reads) == n
    h.bio = True
    h.tick(1.0, helpers=[MINE], busy=[BRAVE])  # a second on: read, and said again
    assert h.out[-1]["bio"] is True
    h.tick(0.1, helpers=[MINE])  # a state change reads at once
    assert len(reads) > n + 1
    assert h.out[-1]["state"] == "turn"


def test_run_reads_bio_from_the_plug_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ps.keys, "plugged_bio", lambda: True)
    r, w = os.pipe()
    out_r, out_w = os.pipe()
    os.write(w, json.dumps({"cookie": "c", "label": LABEL}).encode() + b"\n")
    os.close(w)
    old = signal.getsignal(signal.SIGTERM)
    try:
        assert ps.run(r, out_w) == 0
        os.close(out_w)
        lines = os.read(out_r, 4096).decode().splitlines()
    finally:
        signal.signal(signal.SIGTERM, old)
        for fd in (r, out_r):
            os.close(fd)
    assert [json.loads(line)["bio"] for line in lines] == [True] * len(lines)
    assert json.loads(lines[-1])["state"] == "done"


def test_program_says_done_at_eof(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    assert read_line(child)["state"] == "turn"
    child.stdin.close()
    assert read_line(child)["state"] == "done"
    assert child.wait(timeout=10) == 0


def test_no_claim_while_stdin_has_unread_words(tmp_path: Path) -> None:
    """Rereview R2: an EOF (or `end`) may be waiting in the pipe: the next request's helper, seen in
    the same scan, must not be claimed before it is read."""
    h = Harness(tmp_path)
    h.session.quiet = lambda: False
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == []
    h.session.quiet = lambda: True
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]


def test_starting_is_only_said_before_anything_is_confirmed(tmp_path: Path) -> None:
    """Spec v2.3: `starting` never follows `waiting` or `turn`; a definite answer is said as such
    (`turn` shows the card at once, whatever the hold-back)."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])  # confirmed in the first scan: waiting
    h.tick(
        0.1, helpers=[MINE], busy=[BRAVE], no_waiter=[7000]
    )  # its waiter gone: the turn for good
    h.tick(0.1, busy=[BRAVE])
    assert [m["state"] for m in h.out] == ["waiting", "turn"]


# ---- spec v2.5: the polkit PIN -------------------------------------------------------------------


class Key:
    """A stand-in for the key reading (and the shared wrong-PIN re-read); records when it was read."""

    def __init__(self, h: Harness, retries: int) -> None:
        self.h: Harness = h
        self.retries: int = retries
        self.read_while: list[str] = []
        self.rereads: list[tuple[object, ...]] = []

    def read(self) -> keys.Reading:
        self.read_while.append(self.h.entry()["state"])
        return keys.Reading("/dev/hidraw2", self.retries, "/sys/usb1/1-4", "boot:1:7")

    def reread(self, *args: object) -> keys.Reading:
        self.rereads.append(args)
        return keys.Reading("/dev/hidraw2", self.retries, "/sys/usb1/1-4", "boot:1:7")


def pin_harness(tmp_path: Path, retries: int = 3) -> tuple[Harness, Key]:
    h = Harness(tmp_path)
    key = Key(h, retries)
    h.session.pin = True
    h.session.read_key = key.read
    h.session.reread = key.reread
    return h, key


def test_the_tries_are_read_at_the_turn_before_pam_u2f_runs_and_said(
    tmp_path: Path,
) -> None:
    h, key = pin_harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])  # waiting: claimed, its waiter holds pam_u2f
    h.tick(0.1, helpers=[MINE])  # the turn
    assert key.read_while == ["waiting"]  # read before "turn" reaches the waiter
    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == ("turn", 3)
    assert h.out[0]["pinRetries"] == -1


def test_a_request_ready_at_once_reads_the_tries_before_turn(tmp_path: Path) -> None:
    """The installed waiter holds pam_u2f back until the entry says `turn`, claimed or not."""
    h, key = pin_harness(tmp_path)
    h.tick()  # ready at once, no helper claimed yet
    assert key.read_while == ["waiting"]  # read before `turn` was written
    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == ("turn", 3)


def test_no_read_without_the_pin_or_without_the_waiter(tmp_path: Path) -> None:
    h, key = pin_harness(tmp_path)
    h.session.may_hide = (False, "the PAM waiter is not installed")
    h.tick(helpers=[MINE])  # no waiter: nothing holds pam_u2f back
    assert key.read_while == []
    assert h.out[-1]["pinRetries"] == -1
    h, key = pin_harness(tmp_path / "b")
    h.session.pin = False
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(0.1, helpers=[MINE])
    assert key.read_while == []


def test_a_wrong_pin_rereads_inside_the_turn_with_the_shared_rule(
    tmp_path: Path,
) -> None:
    h, key = pin_harness(tmp_path, retries=4)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(0.1, helpers=[MINE])
    key.retries = 3
    h.session.line("pin-failed")
    assert key.rereads == [(4, "boot:1:7", "polkit-wrong-pin", LABEL, "")]
    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == (
        "turn",
        3,
    )  # the card's tries line follows
    assert h.entry()["state"] == "turn"  # the turn is kept
    h.session.line("pin-failed")
    assert key.rereads[-1][0] == 3  # the new baseline


def test_pin_failed_without_a_turn_reading_does_nothing(tmp_path: Path) -> None:
    h, key = pin_harness(tmp_path)
    h.session.line("pin-failed")  # not the turn
    h.session.read_key = lambda: None  # no single key to read
    h.tick(helpers=[MINE])  # the turn, but no reading
    h.session.line("pin-failed")
    assert key.rereads == []


def test_a_failed_read_leaves_the_tries_unknown(tmp_path: Path) -> None:
    h, _ = pin_harness(tmp_path)

    def broken() -> keys.Reading:
        raise OSError("busy")

    h.session.read_key = broken
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(0.1, helpers=[MINE])
    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == ("turn", -1)
    assert "polkit-pin-read-failed" in (tmp_path / "state/events.log").read_text()


def test_every_state_line_carries_the_notice_token(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(2.0, helpers=[MINE])
    h.session.end()
    assert len(h.out) >= 3
    assert all(m["token"] == "auth-0b1c" for m in h.out)


def test_waiting_card_updates_without_toasts_after_showing(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(2.0, helpers=[MINE], busy=[BRAVE])  # past the grace
    assert not h.toasts.sent
    h.session.line("shown\n")
    h.session.notice.join()
    assert not h.toasts.dismissed
    h.tick(2.0, helpers=[MINE], busy=[BRAVE, OTHER])  # the blocker changed: no re-post
    h.tick(5.0, helpers=[MINE], busy=[BRAVE])
    assert not h.toasts.sent
    assert h.out[-1]["state"] == "waiting"  # the queue logic goes on
    h.tick(1.0, helpers=[MINE])
    assert h.states()[-1] == ("turn", "ready")


def test_shown_before_the_grace_means_no_toast_at_all(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("shown\n")
    h.tick(3.0, helpers=[MINE], busy=[BRAVE])
    assert (h.toasts.sent, h.toasts.dismissed) == ([], [])


def test_the_limit_still_cancels_after_shown(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("shown\n")
    h.tick(61.0, helpers=[MINE], busy=[BRAVE])
    assert h.out[-1]["state"] == "cancelled"


def test_a_failed_registration_line_has_no_token_because_no_notice_can_exist() -> None:
    src = Path(ps.__file__).read_text()
    assert '"reason": f"no entry: {e}"}' in src


# ---- live fix 3: a cancel (or EOF) already on stdin wins over the key coming free -----------


class Writes(turns.TurnList):
    """The harness's turn list, recording the state asked for by every write the companion makes."""

    def __init__(self, h: Harness) -> None:
        super().__init__()
        self.states: list[object] = []
        h.tl = h.session.tl = self

    @override
    def update_polkit(
        self,
        seq: int,
        *,
        state: turns.PolkitState | None = None,
        cancelled: bool | None = None,
        ended: float | None = None,
        cancel_requested: bool | None = None,
    ) -> turns.PolkitEntry | None:
        self.states.append(state)
        return super().update_polkit(
            seq,
            state=state,
            cancelled=cancelled,
            ended=ended,
            cancel_requested=cancel_requested,
        )

    @override
    def claim_helpers(
        self,
        seq: int,
        candidates: Sequence[tuple[int, int, int]],
        *,
        state: turns.PolkitState | None = None,
    ) -> turns.PolkitEntry | None:
        self.states.append(state)
        return super().claim_helpers(seq, candidates, state=state)


def waiter_view(h: Harness) -> str:
    """What the root waiter (pam_waiter.judge) makes of the entry, for our helper MINE."""
    e = h.entry()
    seen = pam_waiter.parse_entry(json.dumps(e).encode())
    assert seen is not None
    return pam_waiter.judge([seen], (MINE[0], MINE[1]), "/proc")[0]


def buffered(*batches: tuple[list[str], bool]) -> Callable[[], tuple[list[str], bool]]:
    """An inbox: each call hands out the next batch of (lines, eof); then nothing more."""
    left = list(batches)
    eof = False

    def take() -> tuple[list[str], bool]:
        nonlocal eof
        if left:
            lines, eof = left.pop(0)
            return lines, eof
        return [], eof

    return take


def hidden_behind_brave(h: Harness) -> None:
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("waiting", "")]
    assert waiter_view(h) == "wait"


def test_a_buffered_cancel_wins_over_the_key_coming_free(tmp_path: Path) -> None:
    """Live 2026-10-08 11:05:54: the lock screen's `cancel` sat on stdin while the scan saw the key
    free; the companion wrote `turn` first and the waiter ran pam_u2f for a cancelled request."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered((["cancel"], False))
    h.tick(0.1, helpers=[MINE])  # Brave let go: ready
    assert "turn" not in writes.states
    assert h.entry()["state"] == "waiting"
    assert [m["state"] for m in h.out] == ["waiting", "cancelled"]
    assert waiter_view(h) == "wait"  # holds pam_u2f back until marked
    h.session.end()  # the flow ends (stdin EOF)
    assert "turn" not in writes.states
    assert (h.entry()["state"], h.entry()["cancelled"]) == ("waiting", True)
    assert waiter_view(h) == "skip"


def test_a_buffered_eof_wins_over_the_key_coming_free(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered(([], True))
    h.tick(0.1, helpers=[MINE])
    assert "turn" not in writes.states
    assert h.session.finished
    assert (h.entry()["state"], h.entry()["cancelled"]) == ("done", False)
    assert [m["state"] for m in h.out] == ["waiting", "done"]
    assert waiter_view(h) == "skip"


def test_a_buffered_pam_then_cancel_never_writes_turn(tmp_path: Path) -> None:
    """Every unread line is handled before a promotion, also one that promotes itself (`pam`)."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered((["pam", "cancel"], False))
    h.tick(0.1, helpers=[MINE])
    assert "turn" not in writes.states
    assert h.out[-1]["state"] == "cancelled"
    assert all(m["state"] != "turn" for m in h.out)


def _set_no_waiter(h: Harness) -> None:
    h.session.may_hide = (False, "no waiter")
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])


PATHS: dict[str, Callable[[Harness], None]] = {
    "pam": lambda h: h.session.line("pam"),
    "may_hide": _set_no_waiter,
    "ours on the key": lambda h: h.tick(
        0.1, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)]
    ),
    "waiter stopped": lambda h: h.tick(
        2.5, helpers=[MINE], busy=[BRAVE], no_waiter=[7000]
    ),
    "entry gone": lambda h: (h.tl.remove(h.session.seq), h.tick(0.1))[0],
}


@pytest.mark.parametrize("path", sorted(PATHS))
def test_a_cancel_buffered_before_any_promotion_path_never_writes_turn(
    tmp_path: Path, path: str
) -> None:
    """The other paths to the turn: the PAM word, the may_hide refusal, our helper on the key, the
    waiter that stops running, and the entry gone."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered((["cancel"], False))
    PATHS[path](h)
    assert "turn" not in writes.states
    assert h.out[-1]["state"] == "cancelled"


def test_a_buffered_cancel_skips_the_pin_read_and_the_claim_to_turn(
    tmp_path: Path,
) -> None:
    h, key = pin_harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered((["cancel"], False))
    h.tick(0.1, helpers=[MINE])
    assert key.read_while == []  # the key is not read for a cancelled request
    assert "turn" not in writes.states


def test_a_cancel_arriving_during_the_pin_read_still_wins(tmp_path: Path) -> None:
    """The tries read takes time (fido2-token): stdin is checked again right before the write."""
    h, key = pin_harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered(
        ([], False), (["cancel"], False)
    )  # quiet at first, then the cancel
    h.tick(0.1, helpers=[MINE])
    assert key.read_while == ["waiting"]
    assert "turn" not in writes.states
    assert h.out[-1]["state"] == "cancelled"


def test_the_turn_still_comes_when_stdin_is_quiet(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered(([], False))
    h.tick(0.1, helpers=[MINE])
    assert "turn" in writes.states
    assert h.states()[-1] == ("turn", "ready")
    assert waiter_view(h) == "turn"


def test_a_cancel_after_the_turn_keeps_the_turn_and_marks_cancelled(
    tmp_path: Path,
) -> None:
    """Unchanged: a cancel after the turn was written leaves {"state": "turn", "cancelled": true}
    (the waiter may already have let pam_u2f run; the card cancels the flow)."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.line("cancel")
    h.session.end()
    e = h.entry()
    assert (e["state"], e["cancelled"]) == ("turn", True)
    assert "ended" in e


@pytest.mark.parametrize("data", [b"cancel\n", b""])
def test_the_real_inbox_reads_a_cancel_or_eof_waiting_in_the_pipe(
    tmp_path: Path, data: bytes
) -> None:
    """The same race through a real pipe: the word arrives after the loop's own stdin check."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    r, w = os.pipe()
    h.session.inbox = ps.Inbox(r, b"").take
    if data:
        os.write(w, data)
    else:
        os.close(w)
    h.tick(0.1, helpers=[MINE])
    assert "turn" not in writes.states
    assert waiter_view(h) == ("wait" if data else "skip")
    assert h.out[-1]["state"] == ("cancelled" if data else "done")
    os.close(r)
    if data:
        os.close(w)


def test_inbox_keeps_partial_lines_and_reports_eof() -> None:
    r, w = os.pipe()
    inbox = ps.Inbox(r, b"pam\nca")
    assert inbox.take() == (["pam"], False)
    os.write(w, b"ncel\nre")
    assert inbox.take() == (["cancel"], False)
    os.close(w)
    assert inbox.take() == ([], True)
    assert inbox.take() == ([], True)
    os.close(r)


# ---- live fix 3, round 1 -------------------------------------------------------------------


def test_a_cancel_just_after_the_turn_holds_the_waiter_until_the_mark(
    tmp_path: Path,
) -> None:
    """Review I1: the swapped order (the key frees, `turn` is written, then the lock screen's cancel
    arrives): `cancel_requested` is written at once, so the waiter waits, then skips on the mark."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    h.tick(0.1, helpers=[MINE])
    assert waiter_view(h) == "turn"
    h.session.line("cancel")
    e = h.entry()
    assert (e["state"], e.get("cancel_requested"), e["cancelled"]) == (
        "turn",
        True,
        False,
    )
    assert waiter_view(h) == "wait"
    h.tick(1.1, helpers=[MINE])  # cancel_ack: the card never ended it
    assert waiter_view(h) == "skip"


def test_a_cancel_just_after_the_turn_then_eof_skips(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    h.tick(0.1, helpers=[MINE])
    h.session.line("cancel")
    assert waiter_view(h) == "wait"
    h.session.end()
    e = h.entry()
    assert (e["state"], e.get("cancel_requested"), e["cancelled"]) == (
        "turn",
        True,
        True,
    )
    assert waiter_view(h) == "skip"


@pytest.mark.parametrize("how", ["limit", "taken", "click"])
def test_every_cancel_writes_cancel_requested_at_once(tmp_path: Path, how: str) -> None:
    h = Harness(tmp_path)
    if how == "taken":
        h.tick(helpers=[MINE])
        h.tick(0.3, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)])
    elif how == "limit":
        hidden_behind_brave(h)
        h.tick(61.0, helpers=[MINE], busy=[BRAVE])
    else:
        hidden_behind_brave(h)
        assert h.tl.request_cancel(h.session.seq, h.entry()["pid_start"])
        h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.out[-1]["state"] == "cancelled"
    e = h.entry()
    assert (e.get("cancel_requested"), e["cancelled"]) == (
        True,
        False,
    )  # not a tombstone yet
    assert not turns.is_tombstone(e)


def test_a_click_during_the_pin_read_wins_over_the_turn(tmp_path: Path) -> None:
    """Review I2: the notification's cancel lands while fido2-token reads the tries."""
    h, key = pin_harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    read = key.read

    def read_and_click() -> keys.Reading | None:
        assert h.tl.request_cancel(h.session.seq, h.entry()["pid_start"])
        return read()

    h.session.read_key = read_and_click
    h.tick(0.1, helpers=[MINE])
    assert h.entry()["state"] == "waiting"
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    assert all(m["state"] != "turn" for m in h.out)
    assert h.out[-1]["state"] == "cancelled"
    assert "turn" in writes.states  # asked, and refused by the turn list
    assert waiter_view(h) == "wait"
    log = [
        json.loads(x) for x in (tmp_path / "state/events.log").read_text().splitlines()
    ]
    assert log[-1]["kind"] == "polkit-turn-refused"


def test_a_refused_promotion_is_recorded_and_ends_the_request(tmp_path: Path) -> None:
    """Review M1: a foreign mark on the entry: no silent stall behind a refused `go`."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)

    def foreign_mark() -> tuple[
        list[str], bool
    ]:  # lands between the last stdin check and the write
        h.tl.update_polkit(h.session.seq, cancelled=True)
        return [], False

    h.session.inbox = foreign_mark
    h.tick(0.1, helpers=[MINE])
    assert h.entry()["state"] == "waiting"
    assert h.out[-1]["state"] == "cancelled"
    log = [
        json.loads(x) for x in (tmp_path / "state/events.log").read_text().splitlines()
    ]
    assert log[-1]["kind"] == "polkit-turn-refused"


class Heard:
    def __init__(self, h: Harness) -> None:
        self.words: list[tuple[str, str]] = []
        line = h.session.line

        def hear(text: str) -> None:
            self.words.append((text, h.session.state))
            line(text)

        h.session.line = hear


def test_a_nested_settle_takes_only_a_cancel_and_leaves_other_words_for_after_the_turn(
    tmp_path: Path,
) -> None:
    """Review M3: `pam, restart` in one batch: the restart is heard in the turn, not before it."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    heard = Heard(h)
    h.session.inbox = buffered((["pam", "restart", "shown"], False))
    h.session.settle()
    assert heard.words == [("pam", "waiting"), ("restart", "turn"), ("shown", "turn")]
    assert h.states()[-1] == ("turn", "pam")


def test_a_nested_settle_lets_a_later_cancel_win_and_keeps_the_rest(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    heard = Heard(h)
    h.session.inbox = buffered((["pam", "restart", "cancel", "shown"], False))
    h.session.settle()
    assert "turn" not in writes.states
    assert heard.words[0] == ("pam", "waiting")
    assert ("cancel", "waiting") in heard.words
    assert {w for w, _ in heard.words} == {"pam", "restart", "cancel", "shown"}
    assert h.out[-1]["state"] == "cancelled"


def test_a_nested_settle_with_eof_ends_without_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered((["pam", "restart"], True))
    h.session.settle()
    assert "turn" not in writes.states
    assert h.session.finished
    assert h.out[-1]["state"] == "done"


RACE_LAUNCHER = """
import os, select, sys, time
from pathlib import Path
sys.path[:0] = [{repo!r}, {lib!r}, {dialog!r}]
import pam_waiter
from authprompts.base import procs
from authprompts.polkit import polkit_session as ps, system_checks
from authprompts.turns import keyuse

busy, scanning, agent = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
brave = keyuse.External(pid=4120, start=1, comm="brave", use="open", name="Brave",
                        long_name="Brave (brave, pid 4120)", browser=True)
system_checks.may_hide = lambda *a, **k: (True, "")


def world(tl, uid, debounce):
    helpers = (keyuse.HelperProc(pid=7000, start=5000, unit=pam_waiter.HelperUnit(nr=41, peer=agent, uid=uid),
                                 waiter=True),)
    if not busy.exists() and not scanning.exists():
        # The scan that sees the key free takes time: the card's word arrives during it.
        scanning.touch()
        select.select([0], [], [], 5)
    ext = (brave,) if busy.exists() else ()
    return ps.World(helpers=helpers, look=keyuse.Look(table=procs.Table(), users=(), externals=ext,
                                                     steady=ext, unlisted=()))


ps.read_world = world
sys.exit(ps.main())
"""


@pytest.mark.parametrize("word", [b"cancel\n", b""])
def test_program_a_word_arriving_during_the_scan_wins_over_the_free_key(
    tmp_path: Path, word: bytes
) -> None:
    """Review M4: the run loop itself: the key frees, the scan that sees it is still running when the
    lock screen's `cancel` (or the flow's end) arrives: no `turn` is ever written or said."""
    launcher = tmp_path / "race.py"
    repo = Path(ps.__file__).resolve().parents[2]
    launcher.write_text(
        RACE_LAUNCHER.format(
            repo=str(repo), lib=str(repo / "lib"), dialog=str(repo / "polkit-dialog")
        )
    )
    busy, scanning = tmp_path / "busy", tmp_path / "scanning"
    busy.touch()
    child = subprocess.Popen(
        [
            "/usr/bin/python3",
            "-I",
            str(launcher),
            str(busy),
            str(scanning),
            str(os.getpid()),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    assert read_line(child)["state"] == "waiting"
    busy.unlink()  # Brave lets go
    for _ in range(100):
        if scanning.exists():
            break
        subprocess.run(["/usr/bin/sleep", "0.05"], check=True)
    assert scanning.exists()
    if word:
        child.stdin.write(word)
        child.stdin.flush()
    else:
        child.stdin.close()
    said = [read_line(child)["state"]]
    if word:
        child.stdin.close()
    while said[-1] != "done":
        said.append(read_line(child)["state"])
    assert child.wait(timeout=10) == 0
    assert "turn" not in said
    assert said == (["cancelled", "done"] if word else ["done"])
    [e] = turns.TurnList().entries()
    assert e["kind"] == "polkit"
    assert e["state"] != "turn"


def test_key_fallback_is_reported_once_only_after_request_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plug = ("/fake/key", "boot:1:10")
    reports: list[tuple[tuple[str, str] | None, bool]] = []
    monkeypatch.setattr(ps.key_recovery, "identity", lambda: plug)

    def report(plugged: tuple[str, str] | None, *, cue: bool = False) -> None:
        reports.append((plugged, cue))

    monkeypatch.setattr(ps.key_recovery, "fallback", report)
    h = Harness(tmp_path)
    h.session.line("key-fallback")
    h.session.line("key-fallback")
    assert reports == []
    h.session.end()
    h.session.end()
    assert reports == [(plug, False)]


def test_touch_cue_clears_the_silent_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plug = ("/fake/key", "boot:1:10")
    reports: list[bool] = []
    monkeypatch.setattr(ps.key_recovery, "identity", lambda: plug)

    def report(plugged: tuple[str, str] | None, *, cue: bool = False) -> None:
        reports.append(cue)

    monkeypatch.setattr(ps.key_recovery, "fallback", report)
    h = Harness(tmp_path)
    h.session.line("key-cue")
    h.session.line("key-fallback")
    h.session.end()
    assert reports == [True]


def test_the_loop_scans_fast_only_while_starting(tmp_path: Path) -> None:
    """2026-10-10: on a loaded machine the waiter appeared at 0.34 s and a 0.25 s scan saw it too late
    for the card's hold-back. Until confirmed the loop scans every 25 ms; after, every 0.25 s."""
    h = Harness(tmp_path)
    assert h.session.state == "starting"
    assert h.session.scan_every() == 0.025
    h.tick(helpers=[MINE], busy=[BRAVE])  # confirmed: waiting
    assert h.session.state == "waiting"
    assert h.session.scan_every() == 0.25


# ---- locked hold: the card holds a request hidden on a locked screen for a seat's approval ----------


def test_a_held_request_that_is_ready_never_writes_turn_and_says_waiting(
    tmp_path: Path,
) -> None:
    """`locked` before the first tick: the key is free and the request is ready, yet no `turn` is
    written by the ready path, `go` or the claim; the helper is claimed and the entry stays `waiting`."""
    h = Harness(tmp_path)
    writes = Writes(h)
    h.session.line("locked")
    for _ in range(5):
        h.tick(0.5, helpers=[MINE])
    assert "turn" not in writes.states
    assert h.entry()["state"] == "waiting"
    assert h.entry()["helpers"] == [
        [7000, 5000, 41]
    ]  # claimed: the waiter can find its entry
    assert h.states() == [("waiting", "")]  # said once
    assert waiter_view(h) == "wait"
    assert h.toasts.sent == []


def test_a_held_request_is_promoted_after_unlocked(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.session.line("locked")
    h.tick(0.5, helpers=[MINE])
    h.tick(0.5, helpers=[MINE])
    assert h.entry()["state"] == "waiting"
    h.session.line("unlocked")
    h.tick(0.5, helpers=[MINE])
    assert h.entry()["state"] == "turn"
    assert h.states()[-1] == ("turn", "ready")


@pytest.mark.parametrize(
    "promoter", ["entry gone", "no waiter running", "may not hide", "key in use by us"]
)
def test_no_other_promotion_path_writes_turn_while_held(
    tmp_path: Path, promoter: str
) -> None:
    h = Harness(
        tmp_path,
        may_hide=(False, "no cue") if promoter == "may not hide" else (True, ""),
    )
    writes = Writes(h)
    h.session.line("locked")
    if promoter == "entry gone":
        h.tl.update_polkit(h.session.seq, state="done", ended=h.clock())
        h.tick(0.5, helpers=[MINE])
    elif promoter == "no waiter running":
        h.tick(2.5, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])
        h.tick(2.5, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])
    elif promoter == "key in use by us":
        h.tick(0.5, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)])
    else:
        h.tick(0.5, helpers=[MINE], busy=[BRAVE])
    assert "turn" not in writes.states
    assert h.session.state != "turn"


def test_a_held_request_behind_another_stays_waiting_and_a_pam_word_does_not_promote(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    writes = Writes(h)
    hidden_behind_brave(h)
    h.session.line("locked")
    h.session.line("pam")
    h.tick(0.5, helpers=[MINE])  # Brave let go
    assert "turn" not in writes.states
    assert h.session.state == "waiting"
    assert h.entry()["state"] == "waiting"


def test_a_buffered_locked_wins_over_the_key_coming_free(tmp_path: Path) -> None:
    """Live fix 3 for `locked`: it is on stdin when the scan sees the key free."""
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    h.session.inbox = buffered((["locked"], False))
    h.tick(0.1, helpers=[MINE])
    assert "turn" not in writes.states
    assert h.entry()["state"] == "waiting"
    assert waiter_view(h) == "wait"


def test_a_nested_settle_takes_locked_out_of_order_so_pam_does_not_promote(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    writes = Writes(h)
    heard = Heard(h)
    h.session.inbox = buffered((["pam", "restart", "locked", "shown"], False))
    h.session.settle()
    assert "turn" not in writes.states
    assert heard.words[0] == ("pam", "waiting")
    assert ("locked", "waiting") in heard.words
    assert h.session.locked
    assert h.out[-1]["state"] == "waiting"


def test_a_nested_settle_takes_locked_then_unlocked_in_order(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    hidden_behind_brave(h)
    h.session.inbox = buffered((["pam", "locked", "unlocked"], False))
    h.session.settle()
    assert not h.session.locked
    assert h.out[-1]["state"] == "turn"


def test_locked_after_the_turn_changes_nothing(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    assert h.entry()["state"] == "turn"
    before = list(h.out)
    h.session.line("locked")
    h.tick(0.5, helpers=[MINE])
    assert not h.session.locked
    assert h.session.state == "turn"
    assert h.entry()["state"] == "turn"
    assert h.out == before


def test_locked_dismisses_a_waiting_notice_already_posted(tmp_path: Path) -> None:
    """The companion posts no waiting notice itself (nothing calls `notice.update` in it), so there is
    no post path to drive while held; this covers the dismiss of one that is up."""
    h = Harness(tmp_path)
    h.session.notice.update(5.0, "Waiting", "behind Brave")  # one already up
    assert len(h.toasts.sent) == 1
    h.session.line("locked")
    h.session.notice.join()
    assert h.toasts.dismissed == ["auth-0b1c"]


def test_a_held_request_reads_no_key_tries(tmp_path: Path) -> None:
    reads: list[int] = []
    h = Harness(tmp_path)
    h.session.pin = True
    h.session.read_key = lambda: reads.append(1)
    h.session.line("locked")
    h.tick(0.5, helpers=[MINE])
    assert reads == []
    h.session.line("unlocked")
    h.tick(0.5, helpers=[MINE])
    assert reads == [1]


def test_a_held_request_whose_card_is_gone_still_hits_the_deadline(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    h.session.line("locked")
    h.tick(0.5, helpers=[MINE])
    h.tick(61.0, helpers=[MINE])
    assert h.out[-1]["state"] == "cancelled"
    assert h.out[-1]["reason"] == "limit"
    assert h.entry()["state"] != "turn"


def test_a_cancel_while_held_marks_the_entry_and_the_waiter_skips(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path)
    writes = Writes(h)
    h.session.line("locked")
    h.tick(0.5, helpers=[MINE])
    h.session.line("cancel")
    h.session.end()
    assert "turn" not in writes.states
    assert (h.entry()["state"], h.entry()["cancelled"]) == ("waiting", True)
    assert waiter_view(h) == "skip"


def test_the_locked_hold_setting_is_30_seconds_and_under_the_polkit_limit() -> None:
    from authprompts.base import settings

    assert settings.TIMINGS["locked_hold"] == (30.0, "OMARCHY_AUTH_TURN_LOCKED_HOLD")
    assert settings.seconds("locked_hold") < settings.seconds("polkit_limit")


@pytest.mark.parametrize(
    "may_hide", [(True, ""), (False, "the running Quickshell is not the patched build")]
)
def test_a_companion_started_locked_never_writes_turn_whatever_may_hide_says(
    tmp_path: Path, may_hide: tuple[bool, str]
) -> None:
    """On today's targets may_hide is False (approve-pam is a talker above the waiter; the running
    Quickshell is not in PATCHED_QUICKSHELL), so the first tick would promote: the start line's
    `locked: true` must already hold it."""
    h = Harness(tmp_path, may_hide=may_hide, locked=True)
    writes = Writes(h)
    for after in (0.0, 0.3, 2.5, 5.0):
        h.tick(after, helpers=[MINE])
        h.tick(after, helpers=[MINE], busy=[BRAVE])
        h.tick(after)  # no helper claimed yet either
    assert "turn" not in writes.states
    assert h.entry()["state"] == "waiting"
    assert {m["state"] for m in h.out} == {"waiting"}
    assert h.toasts.sent == []


@pytest.mark.parametrize(
    "may_hide", [(True, ""), (False, "the running Quickshell is not the patched build")]
)
def test_a_companion_started_locked_promotes_after_unlocked(
    tmp_path: Path, may_hide: tuple[bool, str]
) -> None:
    h = Harness(tmp_path, may_hide=may_hide, locked=True)
    h.tick(0.3, helpers=[MINE])
    assert h.entry()["state"] == "waiting"
    h.session.line("unlocked")
    h.tick(0.3, helpers=[MINE])
    assert h.entry()["state"] == "turn"
    assert h.out[-1]["state"] == "turn"


def test_program_started_locked_says_starting_not_turn_and_promotes_on_unlocked(
    tmp_path: Path,
) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(
        json.dumps(
            {"cookie": "c1", "label": LABEL, "actionId": "org.x", "locked": True}
        ).encode()
        + b"\n"
    )
    child.stdin.flush()
    assert (
        read_line(child)["state"] == "starting"
    )  # the key is free, yet no turn (no helper claimed)
    [entry] = turns.TurnList().entries()
    assert entry["state"] == "waiting"
    child.stdin.write(b"unlocked\n")
    child.stdin.flush()
    assert read_line(child)["state"] == "turn"
    child.stdin.close()
    assert child.wait(timeout=10) == 0


def test_program_started_unlocked_or_unknown_promotes_as_before(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(
        json.dumps({"cookie": "c1", "label": LABEL, "locked": False}).encode() + b"\n"
    )
    child.stdin.flush()
    assert read_line(child)["state"] == "turn"
    child.stdin.close()
    assert child.wait(timeout=10) == 0


def test_a_held_request_says_starting_until_a_helper_is_claimed_then_waiting(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path, locked=True)
    writes = Writes(h)
    h.tick(0.1)  # no helper yet
    h.tick(0.1)
    assert h.states() == [
        ("starting", "held on a locked screen: no helper claimed yet")
    ]
    assert h.session.state == "starting"
    h.tick(0.1, helpers=[MINE])
    assert h.states()[-1] == ("waiting", "")
    assert h.session.state == "waiting"
    assert "turn" not in writes.states

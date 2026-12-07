"""auth-turn polkit-session: the companion of one polkit request, started by the polkit card.

The card starts one per request cookie, from beginFlow, and it lives until the request ends. It
registers the request's entry, claims its helpers by unit instance name (agent pid = our
Quickshell, uid ours, newer than the high-water mark and than the agent's last tombstone),
decides `waiting` / `turn` with the one ready rule, and tells the card. The root waiter only
obeys what it writes.

stdin (from the card):  first line  {"cookie": "...", "label": "Authorize running '...'", "actionId": "...",
                                    "locked": true|false}
                                    "locked" is the card's first lock reading for this request (unknown
                                    counts as false): the companion starts held, so it cannot promote
                                    before a `locked` word could reach it
                        pam         a PAM conversation event: the card is shown, so this is the turn
                        restart     PAM restarted on this request (a wrong password): a new helper
                        pin-failed  PAM moved on after a PIN answer (spec v2.5): re-read the tries
                        shown       the card is up for this request: the waiting toast is dismissed now
                                    and none is posted afterwards (the queue logic is unchanged; ending
                                    notices, such as the limit, still go out)
                        cancel      the card cancelled the flow (Escape, the lock screen)
                        locked      the screen is locked and the card holds the request hidden for a
                                    seat's approval (see "Locked hold" below): never write `turn`
                        unlocked    the hold ended (unlock): the normal rules again
                        EOF         the flow ended
stdout (to the card), one JSON line per change ("done" once, at EOF, when the flow really ended):
                        {"state": "starting"|"waiting"|"turn"|"cancelled"|"done", "place": 2,
                         "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 1800, "reason": "...",
                         "token": "auth-0b1c"}
                        "token" is the request's waiting-notice token (`auth-` + 4 hex digits) on every
                        line a Session says (not on the failure lines before a notice can exist); the
                        card also dismisses that toast when it appears
                        (`omarchy-shell notifications dismiss <token>`), the backstop for a stuck companion.

Rules:
- until this request's current helper is claimed and its root waiter (auth-turn-pam) is seen
  running under it, the companion says `starting` (spec v2.3: the card holds its window back for
  up to 1 s, then shows); only then may it say `waiting` (the card stays hidden), and only if
  `system_checks.may_hide` holds (the waiter installed right above a known shape, with `cue` on a
  pam_u2f, no talking module first, the running Quickshell is the patched build, the helper sandbox
  lets the waiter see the list). `turn` shows the card at once; with nothing claimed after
  `claim_wait`, or a waiter that stops running, the turn is for good;
- while waiting: after `notice_grace` a critical notification, replaced on change, dismissed at
  the turn, the end or a cancel; a click (auth-turn cancel) cancels;
- at the deadline (`polkit_limit` of total waiting): cancel, notify, log;
- in its turn, while one of its helpers holds the key's flock, an outside program taking the key
  (`lock` or `open`, debounced) cancels it; once pam_u2f is over, nothing outside cancels it;
- a cancel is asked of the card first ("cancelled" on stdout); `cancelled: true` is written when
  the flow has ended (stdin EOF), or after `cancel_ack` at the latest;
- live fix 3: stdin wins over the key coming free. The companion does not write `turn` while
  input it can see sits unread on its stdin: right before every promotion (`go`, and the claim
  that writes `turn` in the same write, `_claim(state="turn")`; the ready path also checks before
  the PIN tries read) `Session.settle` reads what stdin holds now (zero-timeout select, up to 64
  reads of 4 KiB: a flood the card never writes may leave some unread), hands every line to `line`
  and an EOF to `end`, and promotes only if the request is still starting or waiting. A settle
  nested inside a word's own promotion (`pam` -> `go`) takes only a `cancel` (and an EOF) out of
  order; every other word is heard after the promotion, in the turn. So a `cancel` already sent
  (the lock screen) leaves the entry `waiting` and, once marked, `cancelled: true`; an EOF leaves
  a `done` tombstone: the waiter skips pam_u2f;
- every cancel (the card's `cancel`, a notification click, the limit, a taker mid-request) writes
  `cancel_requested: true` to the entry at once, before it tells the card (not a tombstone: the
  claim floor and pruning do not change). The turn list refuses `turn` over a cancelled, ended
  or cancel-requested entry (TurnList.update_polkit, claim_helpers: the claim still happens); a
  refused promotion is logged (`polkit-turn-refused`) and cancels the request. The waiter treats
  `turn` with `cancel_requested` as `wait`, and skips once `cancelled: true` is marked (at EOF, or
  after `cancel_ack`). A cancel after the turn therefore ends as
  {"state": "turn", "cancel_requested": true, "cancelled": true, "ended": ...};
- what is left: a cancel processed after the waiter has read `turn` and exited (exit 1: the
  stack, pam_u2f included, runs) cannot be called back; the same as a cancel during pam_u2f
  (the card cancels the flow).
  The `turn` lines said only to the card (`pin-failed`'s re-said tries, `fail`) write nothing to
  the turn list;
- only stdin EOF (the flow really ended) leaves a tombstone. An internal error, or SIGTERM, shows
  the card and exits leaving the entry as it is: the waiter sees the companion gone and runs
  pam_u2f. At start, toasts of companions and waiters that were killed are dismissed.

Locked hold (docs/plans/2026-12-02-locked-host-seat-approval.md): after `locked` (or a start line
with `"locked": true`, which the card writes after its first lock reading, because on today's targets
`may_hide` is False and the companion would say `turn` on its first tick, before any word arrives) the companion never
writes `turn`, whether by `go`, by `_claim(state="turn")` or on the ready path (all of them go through
`settle`, which then says the request may not be promoted); it claims helpers, stays or becomes
`waiting`, reads no key tries, and dismisses a waiting toast already posted (it posts none while
locked). `locked` and `unlocked` are taken out of order, like `cancel`, so a `locked` already on stdin
wins over a promotion. A `locked` that arrives in the turn changes nothing: the card sees `turn` and
cancels. The card, not the companion, ends a hold (its `locked_hold` expiry); the entry's deadline
(`polkit_limit`) stays above it, and the deadline still cancels a hold whose card is gone.

Spec v2.5 (the polkit PIN): with `pinverification=1` on the pam_u2f line (`pin`), at the turn of a
request whose waiter holds pam_u2f back, the companion reads the one plugged-in key's tries
(fido2-token -I, no PIN, no touch) before it lets pam_u2f run, records the reading (keys.check_replug:
the plug record, whose `client_pin` the plugin's PIN setting checks), and says them as `pinRetries`
(-1: unknown). After `pin-failed` it re-reads them, still inside its turn, with the watchdog's rule
(wrong_pin.reread: same plug-in, the wrong-PIN notification, the replug reminder at 3 or fewer).

Every stdout line also carries `"bio": true|false` (spec v2.2): the one plugged-in key's latest gate
reading (keys.plugged_bio, read from the state file: the companion never opens the key) says it has
a fingerprint sensor with fingers enrolled; the card then asks for a finger.
"""

from __future__ import annotations

import contextlib
import json
import os
import select
import signal
import socket
import sys
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, NotRequired, TypedDict, cast

import pam_edit
from pam_waiter import current_key

from authprompts.base import events, procs, settings
from authprompts.polkit import key_recovery, system_checks
from authprompts.turns import keys, keyuse, notices, wrong_pin
from authprompts.turns.keywatch import KeyWatch
from authprompts.turns.turns import (
    PolkitEntry,
    PolkitState,
    TurnList,
    Verdict,
    is_tombstone,
    ready,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

    from authprompts.turns.agent_context import AgentContext

ENTRY = Path(__file__).resolve().parents[2] / "bin/auth-turn"
FIRST_LINE_WAIT = 2.0
# Words the card sends that settle() takes out of stdin's order, even inside a word's own promotion.
OUT_OF_ORDER = ("cancel", "locked", "unlocked")
# This machine's name, for the card's "on <host>" (the remote card names the host it approves on).
HOST = socket.gethostname()


@dataclass(frozen=True)
class World:
    """One poll's view of the helpers and the key."""

    helpers: tuple[keyuse.HelperProc, ...]
    look: keyuse.Look


class RequestingProcess(TypedDict):
    """Display-only process facts from a live pkexec turn-list entry."""

    pid: int
    start: int
    program: str
    requester: str
    source: str
    agentContext: NotRequired[AgentContext]


def read_world(tl: TurnList, uid: int, debounce: keyuse.Debounce) -> World:
    look = keyuse.look(tl.entries(), uid, debounce=debounce)
    return World(helpers=tuple(keyuse.helper_procs(look.table, uid)), look=look)


class Session:
    """One request's decisions. States: "starting" (not confirmed yet: the card holds back for up
    to 1 s, then shows; it may still hide), "waiting" (hidden), "turn" (shown for good),
    "cancelled" (asked the card to cancel); `done` is only said at EOF."""

    def __init__(
        self,
        tl: TurnList,
        entry: PolkitEntry,
        *,
        may_hide: tuple[bool, str],
        notice: notices.WaitingNotice,
        emit: Callable[[dict[str, object]], None],
        now: Callable[[], float] = time.time,
        claim_wait: float | None = None,
        cancel_ack: float | None = None,
        quiet: Callable[[], bool] | None = None,
        mono: Callable[[], float] = time.monotonic,
        bio: Callable[[], bool] | None = None,
        pin: bool = False,
        read_key: Callable[[], keys.Reading | None] | None = None,
        reread: Callable[..., keys.Reading | None] = wrong_pin.reread,
        inbox: Callable[[], tuple[list[str], bool]] | None = None,
        locked: bool = False,
    ) -> None:
        self.tl: TurnList = tl
        # stdin as it is now: the complete lines that arrived, and whether it has ended (Inbox.take).
        self.inbox: Callable[[], tuple[list[str], bool]] = inbox or (
            lambda: ([], False)
        )
        self.backlog: deque[str] = deque()
        self.eof_seen: bool = False
        self.depth: int = 0  # > 0 while a word from stdin is being handled
        self.bio: Callable[[], bool] = bio or keys.plugged_bio
        self.pin: bool = pin  # the pam_u2f line has pinverification=1
        self.read_key: Callable[[], keys.Reading | None] = (
            read_key or keys.single_device_reading
        )
        self.reread: Callable[..., keys.Reading | None] = reread
        self.reading: keys.Reading | None = (
            None  # the turn's reading: the tries line and the wrong-PIN baseline
        )
        self.bio_seen: bool = False
        self.bio_at: float | None = None
        # stdin has nothing unread: checked after the scan, right before a claim. Quickshell ends a
        # flow (our EOF) before it starts the next one, so a helper seen in a scan taken while
        # stdin was still quiet cannot be the next request's.
        self.quiet: Callable[[], bool] = quiet or (lambda: True)
        self.entry: PolkitEntry = entry
        self.may_hide: tuple[bool, str] = may_hide
        self.notice: notices.WaitingNotice = notice
        self.emit: Callable[[dict[str, object]], None] = emit
        self.now: Callable[[], float] = (
            now  # wall time: the entry's since/deadline, reports
        )
        # claim_wait and cancel_ack are timed on a monotonic clock from construction, so a wall-clock
        # step cannot keep claims open or hold a cancel back.
        self.mono: Callable[[], float] = mono
        self.born: float = mono()
        self.claim_wait: float = (
            settings.seconds("claim_wait") if claim_wait is None else claim_wait
        )
        self.cancel_ack: float = (
            settings.seconds("cancel_ack") if cancel_ack is None else cancel_ack
        )
        self.state: str = "starting"
        self.shown: (
            tuple[str, int, str, str, bool, int, RequestingProcess | None] | None
        ) = None
        self.cancel_at: float | None = None
        self.restart_at: float | None = None
        self.marked: bool = False
        self.locked: bool = (
            locked  # the card holds the request on a locked screen: no turn
        )
        self.muted: bool = False  # the card is up: no waiting toast any more
        self.finished: bool = False
        self.key_fallback: tuple[str, str] | None = None
        self.key_cue: bool = False

    @property
    def seq(self) -> int:
        return self.entry["seq"]

    def _age(self) -> float:
        return self.mono() - self.born

    def scan_every(self) -> float:
        """How long the main loop sleeps between scans: `confirm_scan` while the request is still
        `starting` (the card holds its window back only until its hold-back ends, so the waiter must
        be seen within milliseconds of starting, even on a loaded machine), `key_scan` after."""
        return settings.seconds(
            "confirm_scan" if self.state == "starting" else "key_scan"
        )

    def _waited(self) -> float:
        return max(0.0, self.now() - self.entry["since"])

    def _bio(self, state: str) -> bool:
        """The plug record's `bio`, read on a state change or at most once a second (not per tick)."""
        at = self.mono()
        if (
            self.bio_at is None
            or (self.shown is not None and self.shown[0] != state)
            or at - self.bio_at >= 1.0
        ):
            self.bio_seen = self.bio()
            self.bio_at = at
        return self.bio_seen

    def _requesting_process(self) -> RequestingProcess | None:
        link = self.entry["links"]
        if link is None:
            return None
        entry = self.tl.get(link)
        if entry is None or entry["kind"] != "pkexec" or not self.tl.is_alive(entry):
            return None
        proc = procs.stat(entry["pid"])
        if proc is None or proc.start != entry["pid_start"] or proc.state == "Z":
            return None
        result: RequestingProcess = {
            "pid": proc.pid,
            "start": proc.start,
            "program": proc.comm,
            "requester": entry["requester"],
            "source": "local process",
        }
        if "agent_context" in entry:
            result["agentContext"] = entry["agent_context"]
        return result

    def _say(
        self, state: str, *, place: int = 0, blocked_by: str = "", reason: str = ""
    ) -> None:
        bio = self._bio(state)
        tries = self.reading.retries if self.reading is not None else -1
        requesting_process = self._requesting_process()
        if self.shown == (
            state,
            place,
            blocked_by,
            reason,
            bio,
            tries,
            requesting_process,
        ):
            return
        self.shown = (state, place, blocked_by, reason, bio, tries, requesting_process)
        self.emit(
            {
                "state": state,
                "place": place,
                "blockedBy": blocked_by,
                "waitedMs": round(self._waited() * 1000),
                "reason": reason,
                "bio": bio,
                "pinRetries": tries,
                "token": self.notice.token,
                "requestingProcess": requesting_process,
                "host": HOST,
            }
        )

    def _own_helpers(self) -> frozenset[tuple[int, int]]:
        return frozenset((pid, start) for pid, start, _ in self.entry["helpers"])

    def _ours_use_the_key(self, world: World) -> bool:
        """The scan classifies any key use for one of this request's listed helpers (F07): its flock,
        a queued flock, or an open node, whatever the label (a root helper's fds are not readable;
        keyuse labels a polkit helper `waiting` as a libfido2 program)."""
        mine = {(pid, start) for pid, start, _ in self.entry["helpers"]}
        return any((u.pid, u.start) in mine for u in world.look.users)

    def _current_waiter_runs(self, world: World) -> bool:
        """The request's current helper (newest by pam_waiter.current_key) is alive and its root
        waiter runs under it: only then can a hidden card be sure the key does not prompt."""
        if not self.entry["helpers"]:
            return False
        pid, start, nr = max(
            self.entry["helpers"], key=lambda h: current_key((h[0], h[1], h[2]))
        )
        return any(
            h.pid == pid and h.start == start and h.unit.nr == nr and h.waiter
            for h in world.helpers
        )

    def _may_claim(self) -> bool:
        """Only while this request can still have new helpers of its own: before the turn; in the
        turn while no helper is listed yet and `claim_wait` has not passed (a turn reached before its
        helper existed); or in it for `claim_wait` after a PAM restart (a wrong password). Never after
        a cancel or the end, so a finishing companion cannot take the next request's helper."""
        if self.state in ("starting", "waiting"):
            return True
        if self.state != "turn":
            return False
        if not self.entry["helpers"] and self._age() < self.claim_wait:
            return True
        return (
            self.restart_at is not None
            and self._age() - self.restart_at < self.claim_wait
        )

    def settle(self) -> bool:
        """Handle whatever stdin holds now: every unread line through `line`, in order, then an EOF
        through `end`. Nested inside a word's own promotion (`pam` -> `go`), only a `cancel` and an
        EOF are taken now; the other words stay queued for the outer settle, after the promotion.
        True while the request may still be promoted (starting or waiting, and not held on a locked
        screen). Called by the main
        loop before each tick and right before every write of `turn` (live fix 3)."""
        lines, eof = self.inbox()
        self.backlog.extend(lines)
        self.eof_seen = self.eof_seen or eof
        if self.depth:
            for word in [w for w in self.backlog if w.strip() in OUT_OF_ORDER]:
                self.backlog.remove(word)
                self.line(word)
        else:
            while self.backlog and not self.finished:
                self.depth += 1
                try:
                    self.line(self.backlog.popleft())
                finally:
                    self.depth -= 1
        if self.eof_seen:
            self.end()
        return (
            not self.finished
            and not self.locked
            and self.state in ("starting", "waiting")
        )

    def go(self, reason: str) -> None:
        """The turn for good: the card shows (the waiter sees state "turn" and runs pam_u2f).
        Not when stdin, read first, cancels or ends the request (or already made it the turn), and
        never while the card holds it on a locked screen."""
        if not self.settle():
            return
        written = self.tl.update_polkit(self.seq, state="turn")
        if written is not None and written["state"] != "turn":
            # The turn list refused: a cancel (a click) or a mark landed first. Never a silent stall.
            events.record(
                "polkit-turn-refused",
                self.entry["label"],
                self.entry["requester"],
                f"turn refused ({reason}): the entry is cancelled, ended or a cancel is requested",
            )
            self.cancel("user")
            return
        self.state = "turn"
        self._say("turn", reason=reason)
        self.notice.close(wait=False)

    def show(self, reason: str) -> None:
        """Not confirmed yet (not claimed, or its waiter not seen yet): `starting`, which the card
        holds back for up to 1 s and then shows (spec v2.3); it may still hide."""
        self.state = "starting"
        self._say("starting", reason=reason)
        self.notice.close(wait=False)

    def cancel(self, reason: str, v: Verdict | None = None, taker: str = "") -> None:
        """Ask the card to cancel the flow; `cancelled: true` follows when the flow has ended."""
        if self.state in ("cancelled", "done"):
            return
        self.state = "cancelled"
        self.cancel_at = self._age()
        try:  # at once, before the card hears it: a waiter that reads `turn` now waits for the mark
            self.tl.update_polkit(self.seq, cancel_requested=True)
        except Exception as e:
            events.record(
                "polkit-cancel-request-failed",
                self.entry["label"],
                self.entry["requester"],
                f"{type(e).__name__}: {e}",
            )
        label, requester = self.entry["label"], self.entry["requester"]
        self._say(
            "cancelled",
            blocked_by=notices.blocker(v) if v is not None else taker,
            reason=reason,
        )
        if reason == "limit" and v is not None:
            events.event(
                "polkit-limit",
                notices.limit_summary(self.entry, v, self._waited()),
                label,
                requester,
            )
        elif reason == "taken":
            events.event(
                "polkit-taken",
                notices.taken_summary(self.entry, taker),
                label,
                requester,
            )
        self.notice.close(wait=False)

    def _mark_cancelled(self) -> None:
        if not self.marked:
            self.marked = True
            self.tl.update_polkit(self.seq, cancelled=True, ended=self.now())

    def _claim(self, world: World, state: PolkitState | None = None) -> None:
        if (
            not self._may_claim()
            or (state == "turn" and not self.settle())
            or not self.quiet()
        ):
            return
        agent = self.entry["agent"][0]
        found = self.tl.claim_helpers(
            self.seq,
            [
                (h.pid, h.start, h.unit.nr)
                for h in world.helpers
                if h.unit.peer == agent
            ],
            state=state,
        )
        if found is not None:
            self.entry = found

    def _cancel_requested(self) -> bool:
        """A click on the waiting notice (auth-turn cancel) marked this entry."""
        current = self.tl.get(self.seq)
        return (
            current is not None
            and current["kind"] == "polkit"
            and current.get("cancel_requested", False)
        )

    def tick(self, world: World) -> None:
        if self.finished:
            return
        if self.state == "cancelled":
            if (
                self.cancel_at is not None
                and self._age() - self.cancel_at >= self.cancel_ack
            ):
                self._mark_cancelled()
            return
        if self._cancel_requested():
            self.cancel("user")
            return
        if self.state == "turn":
            self._claim(world)
            taken = world.look.taken(self._own_helpers())
            if taken and self._ours_use_the_key(world):
                self.cancel("taken", taker=taken[0].name)
            return
        live = self.tl.live()
        me = next((e for e in live if e["seq"] == self.seq), None)
        if me is None or me["kind"] != "polkit" or is_tombstone(me):
            self.go("entry gone")
            return
        v = ready(me, live, busy=world.look.busy())
        if self.locked:
            self._hold(world, v)
            return
        if v.ready:
            if not self.settle():  # a cancel or EOF already sent wins over the free key
                return
            if self.pin and (self.may_hide[0] or self._current_waiter_runs(world)):
                # The installed waiter holds pam_u2f back until this entry says `turn` (and waits for
                # its claim), even for a request ready at once: the key is ours alone.
                self._read_tries()
            self._claim(world, state="turn")
            self.go("ready")
            return
        self._claim(world)
        if self._ours_use_the_key(world):
            self.go("the key is in use by this request")
        elif not self.may_hide[0]:
            self.go(self.may_hide[1])
        elif not self._current_waiter_runs(world):
            if self.state != "waiting" and self._age() < self.claim_wait:
                self.show("no helper with a running waiter claimed yet")
            else:
                self.go(
                    "no helper claimed"
                    if not self.entry["helpers"]
                    else "the PAM waiter is not running"
                )
        elif self.now() >= self.entry["deadline"]:
            self.cancel("limit", v)
        else:
            self._wait(v)

    def _hold(self, world: World, v: Verdict) -> None:
        """The card holds the request on a locked screen: claim its helpers (so the waiter finds the
        entry), never say `turn`, and read no key. It says `waiting` only once a helper is claimed
        (the card cancels a hold that never gets there); until then it stays `starting`. The deadline
        still ends a hold whose card is gone."""
        self._claim(world)
        if self.now() >= self.entry["deadline"]:
            self.cancel("limit", v)
        elif self.entry["helpers"]:
            self._wait(v)
        else:
            self.show("held on a locked screen: no helper claimed yet")

    def _wait(self, v: Verdict) -> None:
        self.state = "waiting"
        self._say("waiting", place=v.place, blocked_by=notices.blocker(v))

    def _read_tries(self) -> None:
        """Spec v2.5: the one plugged-in key's tries, read at the turn before pam_u2f runs (never
        fails the request: an error leaves the tries unknown)."""
        try:
            self.reading = self.read_key()
            if self.reading is not None:
                keys.check_replug(self.reading)
        except Exception as e:
            self.reading = None
            events.record(
                "polkit-pin-read-failed",
                self.entry["label"],
                self.entry["requester"],
                f"{type(e).__name__}: {e}",
            )

    def _pin_failed(self) -> None:
        """PAM moved on after a PIN answer: re-read the tries inside the turn (the watchdog's rule)."""
        if self.state != "turn" or self.reading is None:
            return
        try:
            new = self.reread(
                self.reading.retries,
                self.reading.plug,
                "polkit-wrong-pin",
                self.entry["label"],
                self.entry["requester"],
            )
        except Exception as e:
            events.record(
                "polkit-wrong-pin-error",
                self.entry["label"],
                self.entry["requester"],
                f"wrong-PIN check failed: {type(e).__name__}: {e}",
            )
            return
        if new is not None:
            self.reading = new
            self._say("turn", reason="pin-failed")

    def line(self, text: str) -> None:
        word = text.strip()
        if word == "pam" and self.state in ("starting", "waiting"):
            self.go("pam")
        elif word == "shown":
            self.muted = True
            self.notice.close(wait=False)
        elif word == "restart":
            self.restart_at = self._age()
        elif word == "cancel":
            self.cancel("user")
        elif word == "locked":
            if self.state in (
                "starting",
                "waiting",
            ):  # in the turn nothing changes: the card cancels
                self.locked = True
                self.notice.close(wait=False)
        elif word == "unlocked":
            self.locked = False
        elif word == "key-fallback" and not self.key_cue:
            self.key_fallback = key_recovery.identity()
        elif word == "key-cue":
            self.key_cue = True
            self.key_fallback = key_recovery.identity()
        elif word == "pin-failed":
            self._pin_failed()

    def end(self) -> None:
        """stdin EOF: the flow really ended. A tombstone, the toast gone, `done` to the card.
        Idempotent. An error is logged and leaves the entry as it is (the waiter's fallback)."""
        if self.finished:
            return
        self.finished = True
        try:
            self.notice.close()
            self.notice.join()
            if self.state == "cancelled":
                self._mark_cancelled()
            else:
                self.tl.update_polkit(self.seq, state="done", ended=self.now())
        except (
            Exception
        ) as e:  # never silent: the entry stays as it is, the waiter falls back
            events.record(
                "polkit-end-failed",
                self.entry["label"],
                self.entry["requester"],
                f"{type(e).__name__}: {e}",
            )
            return
        self._say("done")
        if self.key_fallback is not None:
            try:
                key_recovery.fallback(self.key_fallback, cue=self.key_cue)
            except Exception as error:
                events.record(
                    "key-fallback-notice-failed", self.entry["label"], "", str(error)
                )

    def fail(self, reason: str) -> None:
        """An internal error, or SIGTERM, while the flow may still be live: show the card and stop,
        leaving the entry as it is (not a tombstone). The companion then exits; its waiter sees a
        dead companion and runs pam_u2f (exit 1); readers prune the entry once its helpers are gone."""
        if self.finished:
            return
        self.finished = True
        if reason:
            self._say("turn", reason=reason)
        with contextlib.suppress(Exception):
            self.notice.close()
            self.notice.join()


def prune_stale(tl: TurnList) -> None:
    """Toasts of companions that died without cleaning up (a plugin reload SIGKILLs them), and any
    other waiter's leftover toast (notices.sweep)."""
    for e in tl.entries():
        if (
            e["kind"] == "polkit"
            and not is_tombstone(e)
            and not procs.alive(e["pid"], e["pid_start"])
        ):
            events.dismiss(e["token"])
    notices.sweep()
    tl.live()


def read_first_line(fd: int, timeout: float) -> tuple[dict[str, str] | None, bytes]:
    """The start line, and whatever followed it in the same reads (the card may write `pam` or
    `cancel` right after it)."""
    deadline = time.monotonic() + timeout
    buf = b""
    while b"\n" not in buf and len(buf) < 8192:
        left = deadline - time.monotonic()
        if left <= 0:
            return None, b""
        ready_fds, _, _ = select.select([fd], [], [], left)
        if not ready_fds:
            return None, b""
        chunk = os.read(fd, 8192)
        if not chunk:
            break
        buf += chunk
    first, _, rest = buf.partition(b"\n")
    try:
        data: object = json.loads(first)
    except ValueError:
        return None, b""
    if not isinstance(data, dict):
        return None, b""
    fields = {str(k): str(v) for k, v in cast("dict[object, object]", data).items()}
    return (fields if fields.get("cookie") and fields.get("label") else None), rest


def split_lines(data: bytes) -> tuple[list[str], bytes]:
    """Complete lines, and what is left of an unfinished one."""
    *complete, rest = data.split(b"\n")
    return [c.decode(errors="replace") for c in complete], rest


class Inbox:
    """The card's words on stdin, read without blocking."""

    def __init__(self, fd: int, pending: bytes) -> None:
        self.fd: int = fd
        self.pending: bytes = (
            pending  # what followed the start line, and any unfinished line
        )
        self.eof: bool = False

    def take(self) -> tuple[list[str], bool]:
        """The complete lines readable now, and whether stdin has ended."""
        lines, self.pending = split_lines(self.pending)
        for _ in range(64):  # the card writes a few words; never spin on a flood
            if self.eof or not select.select([self.fd], [], [], 0)[0]:
                break
            chunk = os.read(self.fd, 4096)
            if not chunk:
                self.eof = True
                break
            more, self.pending = split_lines(self.pending + chunk)
            lines += more
        return lines, self.eof


def _emitter(out: int) -> Callable[[dict[str, object]], None]:
    def emit(message: dict[str, object]) -> None:
        with contextlib.suppress(OSError):
            os.write(
                out,
                (
                    json.dumps({**message, "bio": message.get("bio") is True}) + "\n"
                ).encode(),
            )

    return emit


class Terminated(BaseException):
    """SIGTERM (the shell or the plugin going away): not the end of the flow."""


def _term(_signum: int, _frame: FrameType | None) -> None:
    raise Terminated


def run(stdin: int = 0, stdout: int = 1) -> int:
    emit = _emitter(stdout)
    first, pending = read_first_line(stdin, FIRST_LINE_WAIT)
    if first is None:
        emit(
            {
                "state": "turn",
                "place": 0,
                "blockedBy": "",
                "waitedMs": 0,
                "reason": "no start line",
            }
        )
        return 2
    signal.signal(signal.SIGTERM, _term)
    session: Session | None = None
    watch: KeyWatch | None = None
    inbox = Inbox(stdin, pending)
    try:
        tl = TurnList()
        agent = procs.stat(os.getppid())
        if agent is None:
            emit(
                {
                    "state": "turn",
                    "place": 0,
                    "blockedBy": "",
                    "waitedMs": 0,
                    "reason": "no process",
                }
            )
            return 1
        prune_stale(tl)
        token = notices.new_token()
        try:
            entry = tl.register_polkit(
                os.getpid(),
                first["label"],
                "",
                agent=(agent.pid, agent.start),
                token=token,
                limit=settings.seconds("polkit_limit"),
            )
        except Exception as e:  # a companion that cannot register shows the card
            emit(
                {
                    "state": "turn",
                    "place": 0,
                    "blockedBy": "",
                    "waitedMs": 0,
                    "reason": f"no entry: {e}",
                }
            )
            return 1
        click = [
            str(ENTRY),
            "cancel",
            "--seq",
            str(entry["seq"]),
            "--start",
            str(entry["pid_start"]),
        ]

        def quiet() -> bool:
            # Only the pipe is checked: a partial line in `pending` is ignored (the card writes whole lines).
            return not select.select([stdin], [], [], 0)[0]

        session = Session(
            tl,
            entry,
            may_hide=system_checks.may_hide(agent=agent.pid),
            notice=notices.WaitingNotice(token, click),
            emit=emit,
            quiet=quiet,
            bio=keys.plugged_bio,
            pin=pam_edit.pin_of(
                system_checks.pam_text(), system_checks.system_auth_text()
            )
            == "required",
            inbox=inbox.take,
            locked=first.get("locked", "").lower() == "true",
        )
        uid = os.getuid()
        debounce = keyuse.Debounce()
        watch = KeyWatch()
        while not session.finished:
            # stdin first: an EOF (the flow ended) must be seen before any helper is looked at, so
            # a finishing companion never claims the next request's helper. The scan below takes
            # time: every promotion to `turn` reads stdin again (Session.settle).
            session.settle()
            if session.finished:
                break
            session.tick(read_world(tl, uid, debounce))
            watch.ensure(keys.watch_paths())
            fds = [stdin] + ([watch.fd] if watch.fd >= 0 else [])
            readable: list[int] = select.select(fds, [], [], session.scan_every())[0]
            if watch.fd in readable:
                watch.wait(0)
    except Terminated:
        _failed(session, emit, "")
    except Exception as e:  # show the card; leave the entry for the waiter's fallback
        _failed(session, emit, f"error: {e}")
    finally:
        if inbox.eof and session is not None:
            session.end()
        if watch is not None:
            watch.close()
    return 0


def _failed(
    session: Session | None, emit: Callable[[dict[str, object]], None], reason: str
) -> None:
    if session is not None:
        session.fail(reason)
    elif reason:
        emit(
            {
                "state": "turn",
                "place": 0,
                "blockedBy": "",
                "waitedMs": 0,
                "reason": reason,
            }
        )


def main() -> int:
    try:
        return run()
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())

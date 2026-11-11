"""The one wait loop of the ssh gate and `auth-turn wait`: the shared ready rule with the key scan,
a terminal line once per change, the critical notification after the grace, and an early wake-up
when a FIDO node is opened."""

from __future__ import annotations

import os
import sys
import time
from typing import TYPE_CHECKING

import events
import keys
import keyuse
import notices
from diagnostics import DiagnosticRelay
from keywatch import KeyWatch

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from turns import AnyEntry, KeyBusy, Outcome, TurnList, Verdict

    Ready = Callable[[AnyEntry, list[AnyEntry], Sequence[KeyBusy], Sequence[KeyBusy]], Verdict]


def wait_for_turn(tl: TurnList, seq: int, *, token: str, click: list[str], timeout: float,
                  line: Callable[[Verdict], str], ready: Ready, wait_turn: Callable[..., Outcome],
                  cancelled: Callable[[], bool] | None = None
                  ) -> tuple[Outcome, Verdict | None]:
    """Wait for `seq`'s turn (`ready` and `wait_turn` are the caller's, so its tests can wrap them);
    the outcome and the last "not ready" verdict (for the limit text)."""
    uid = os.getuid()
    if cancelled is None:
        notices.sweep()
    debounce = keyuse.Debounce()
    def bounded_send(summary: str, body: str, *, urgency: str = "normal",
                     click: Sequence[str] = (), body_max: int = 400) -> int | None:
        return events.send(summary, body, urgency=urgency, click=click, body_max=body_max, timeout=0.1)

    notice = (notices.WaitingNotice(token, click) if cancelled is None else
              notices.WaitingNotice(token, click, send=bounded_send,
                                   dismiss=lambda token: events.dismiss(token, timeout=0.1),
                                   sleep=lambda interval: time.sleep(min(0.02, interval))))
    watch = KeyWatch()
    said: list[str] = []
    last: list[Verdict] = []

    def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
        look = keyuse.look(tl.entries(), uid, debounce=debounce)
        return ready(me, live, look.busy(), look.unlisted)

    relay: DiagnosticRelay | None = None

    def waiting(v: Verdict, waited: float) -> None:
        nonlocal relay
        last[:] = [v]
        text = line(v)
        if not said or said[-1] != text:
            said.append(text)
            if cancelled is None:
                print(text, file=sys.stderr)
            else:
                if relay is None:
                    relay = DiagnosticRelay()
                relay.write(text)
        entry = tl.get(seq)
        if entry is not None:
            body = notices.waiting_body(entry, v)
            labelled = entry["kind"] == "ssh" and ("seat_context" in entry or "outer_context" in entry)
            if labelled:
                body = body.split("\n", 1)[0] + "\n" + entry["label"]
            notice.update(waited, notices.waiting_summary(entry, v.place, ahead=v.ahead), body,
                          body_max=2400 if labelled else 400)

    def sleep(interval: float) -> None:
        if relay is not None:
            relay.check()
        watch.ensure(keys.watch_paths())
        watch.wait(interval)

    try:
        options = {} if cancelled is None else {"cancelled": cancelled}
        outcome = wait_turn(tl, seq, timeout=timeout, verdict=verdict, on_wait=waiting, sleep=sleep, **options)
    finally:
        if relay is not None:
            relay.close()
        notice.close()
        watch.close()
    return outcome, (last[0] if last else None)

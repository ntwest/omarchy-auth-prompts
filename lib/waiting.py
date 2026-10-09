"""The one wait loop of the ssh gate and `auth-turn wait`: the shared ready rule with the key scan,
a terminal line once per change, the critical notification after the grace, and an early wake-up
when a FIDO node is opened."""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING

import keys
import keyuse
import notices
from keywatch import KeyWatch

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from turns import AnyEntry, KeyBusy, Outcome, TurnList, Verdict

    Ready = Callable[[AnyEntry, list[AnyEntry], Sequence[KeyBusy], Sequence[KeyBusy]], Verdict]


def wait_for_turn(tl: TurnList, seq: int, *, token: str, click: list[str], timeout: float,
                  line: Callable[[Verdict], str], ready: Ready, wait_turn: Callable[..., Outcome]
                  ) -> tuple[Outcome, Verdict | None]:
    """Wait for `seq`'s turn (`ready` and `wait_turn` are the caller's, so its tests can wrap them);
    the outcome and the last "not ready" verdict (for the limit text)."""
    uid = os.getuid()
    notices.sweep()
    debounce = keyuse.Debounce()
    notice = notices.WaitingNotice(token, click)
    watch = KeyWatch()
    said: list[str] = []
    last: list[Verdict] = []

    def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
        look = keyuse.look(tl.entries(), uid, debounce=debounce)
        return ready(me, live, look.busy(), look.unlisted)

    def waiting(v: Verdict, waited: float) -> None:
        last[:] = [v]
        text = line(v)
        if not said or said[-1] != text:
            said.append(text)
            print(text, file=sys.stderr)
        entry = tl.get(seq)
        if entry is not None:
            notice.update(waited, notices.waiting_summary(entry, v.place), notices.waiting_body(entry, v))

    def sleep(interval: float) -> None:
        watch.ensure(keys.watch_paths())
        watch.wait(interval)

    try:
        outcome = wait_turn(tl, seq, timeout=timeout, verdict=verdict, on_wait=waiting, sleep=sleep)
    finally:
        notice.close()
        watch.close()
    return outcome, (last[0] if last else None)

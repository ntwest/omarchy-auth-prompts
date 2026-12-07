"""The wrong-PIN check after a PIN answer, inside the turn: shared by the ssh watchdog and the
polkit companion (spec v2.5: "as the SSH watchdog does"; one copy of the rule)."""

from __future__ import annotations

from authprompts.base import events
from authprompts.turns import keys, notices


def reread(
    retries: int, plug: str, event: str, action: str, requester: str
) -> keys.Reading | None:
    """Read the tries again (keys.single_device_reading: one key only). For the same plug-in, a drop
    below `retries` logs `Wrong PIN for your security key: N tries left`, with the replug reminder
    at REPLUG_AT tries or fewer. The new reading, or None (no single key, no answer, or another
    plug-in: then nothing is said)."""
    reading = keys.single_device_reading()
    if reading is None or reading.plug != plug:
        return None
    if reading.retries < retries:
        events.event(
            event,
            notices.wrong_pin_summary(reading.retries),
            action,
            requester,
            detail=notices.replug_detail(reading.retries),
        )
    return reading

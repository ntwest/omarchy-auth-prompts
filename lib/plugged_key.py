"""Which enrolled owner key is plugged in, so ordinary SSH asks the seat for the right one.

The answer comes from the latest key reading during this plug-in (pin-retries.json), which the SSH
gate and polkit companion record inside their turns. Its AAGUID is matched against
~/.ssh/yubikey-aaguids, the map yk-has-cred uses, and the enrolled identity file of each key.
Without a reading for this plug-in, one reading is taken inside a short authentication turn, never
outside one, and never while another prompt is using the key. Two
keys plugged in, no key, a busy queue, an unknown model, or two enrolled keys of the same model all
give None: the caller keeps its default.
"""

from __future__ import annotations

import contextlib
import os
from typing import TYPE_CHECKING

import keys
import turns
import yk_has_cred

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

READ_TURN_SECONDS = 2.0  # the queue's own ready rule decides; a busy queue is not waited out


def keyfiles_for(aaguid: str) -> frozenset[Path]:
    """Key files that ~/.ssh/yubikey-aaguids lists for this AAGUID."""
    return frozenset(path for model, path, _serial in yk_has_cred.map_entries()
                     if model.lower() == aaguid.lower())


def _read_in_turn() -> str | None:
    """Take one short turn, read the one plugged-in key, record the reading, give its AAGUID.

    The turn waits at most READ_TURN_SECONDS under the usual ready rule (no entry ahead or holding
    the key, no outside program using it), so a key another prompt is using is never read."""
    tl = turns.TurnList()
    try:
        seq = tl.register("ssh", os.getpid(), "check which security key is plugged in", "ssh")["seq"]
    except (OSError, ValueError):
        return None
    try:
        if turns.wait_turn(tl, seq, timeout=READ_TURN_SECONDS) != "turn":
            return None
        reading = keys.single_device_reading()
        if reading is None:
            return None
        keys.check_replug(reading)
        return reading.aaguid
    finally:
        with contextlib.suppress(OSError):
            tl.remove(seq)


def plugged_aaguid() -> str | None:
    """The one plugged-in key's AAGUID: recorded for this plug-in, else read inside a turn."""
    if len(keys.devices()) != 1:
        return None
    return keys.plugged_aaguid() or _read_in_turn()


def plugged_label(identity_files: Mapping[str, Path]) -> str | None:
    """The one label whose enrolled identity file belongs to the plugged-in key, or None.

    `identity_files` maps each enrolled key label to its identity file on this route."""
    aaguid = plugged_aaguid()
    if aaguid is None:
        return None
    files = keyfiles_for(aaguid)
    labels = [label for label, path in identity_files.items() if path.expanduser() in files]
    return labels[0] if len(labels) == 1 else None

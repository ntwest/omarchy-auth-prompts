"""Which enrolled owner key is plugged in, so ordinary SSH asks the seat for the right one.

A key is identified the way yk-has-cred identifies it: by its YubiKey serial where
~/.ssh/yubikey-aaguids lists one, and by its AAGUID (the model) otherwise. The serial tells two
keys of the same model apart; the AAGUID alone cannot. An unreadable serial falls back to the
AAGUID, as in yk-has-cred.

The plug record (pin-retries.json) keeps this plug-in's AAGUID and serial. Without both, one
reading is taken inside a short authentication turn, never outside one and never while another
prompt is using the key, and recorded. Two keys plugged in, no key, a busy queue, an unlisted key,
or a match for both enrolled labels all give None: the caller keeps its default.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
from typing import TYPE_CHECKING

import keys
import turns
import yk_has_cred
import yk_serial

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

READ_TURN_SECONDS = 2.0  # the queue's own ready rule decides; a busy queue is not waited out


def keyfiles_for(identity: keys.PluggedIdentity) -> frozenset[Path]:
    """Key files that ~/.ssh/yubikey-aaguids lists for this key: same AAGUID, and the same serial
    where the line lists one and the key's serial is known."""
    return frozenset(
        path for model, path, serial in yk_has_cred.map_entries()
        if model.lower() == identity.aaguid.lower()
        and (serial is None or identity.serial is None or serial == identity.serial)
    )


def _read_in_turn() -> keys.PluggedIdentity | None:
    """Take one short turn, read the one plugged-in key and its serial, record both.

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
        aaguid = reading.aaguid if reading is not None else None
        if reading is None or aaguid is None:
            return None
        serial = yk_serial.serial(reading.device)
        keys.check_replug(dataclasses.replace(reading, serial_checked=True, serial=serial))
        return keys.PluggedIdentity(aaguid=aaguid, serial_checked=True, serial=serial)
    finally:
        with contextlib.suppress(OSError):
            tl.remove(seq)


def plugged_identity() -> keys.PluggedIdentity | None:
    """The one plugged-in key's AAGUID and serial: recorded for this plug-in, else read in a turn."""
    if len(keys.devices()) != 1:
        return None
    recorded = keys.plugged_identity()
    if recorded is not None and recorded.serial_checked:
        return recorded
    return _read_in_turn()


def plugged_label(identity_files: Mapping[str, Path]) -> str | None:
    """The one label whose enrolled identity file belongs to the plugged-in key, or None.

    `identity_files` maps each enrolled key label to its identity file on this route."""
    identity = plugged_identity()
    if identity is None:
        return None
    files = keyfiles_for(identity)
    labels = [label for label, path in identity_files.items() if path.expanduser() in files]
    return labels[0] if len(labels) == 1 else None

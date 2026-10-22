"""The small, dependency-free protocol identity shared by reusable SSH sessions."""

from __future__ import annotations

import hashlib
from pathlib import Path

PROTOCOL = "ssh-seat-remote/1"
MAX_BOOTSTRAP = 262_144


def capability() -> str:
    """Return the immutable helper capability for a release tree.

    This module deliberately imports no transport or supervisor code.  The file
    list contains only files present in the base release, so capability lookup
    remains valid while a staged release is assembled.
    """
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256(PROTOCOL.encode())
    for name in (
        "seat_remote.py",
        "seat_profiles.py",
        "seat_policy.py",
        "settings.py",
        "diagnostics.py",
        "seat_supervisor.py",
        "waiting.py",
    ):
        digest.update(name.encode() + b"\0" + (root / name).read_bytes())
    digest.update((root.parent / "bin/ssh-seat-remote").read_bytes())
    return PROTOCOL + ":" + digest.hexdigest()


def session_frame(phase: str, token: str) -> bytes:
    """Bounded hello/ready/accept handshake used by the persistent helper."""
    import json
    import struct
    raw = json.dumps({"v": 1, "capability": capability(), "phase": phase,
                      "token": token}, separators=(",", ":")).encode()
    return struct.pack(">I", len(raw)) + raw

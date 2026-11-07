"""The small, dependency-free protocol identity shared by reusable SSH sessions."""

from __future__ import annotations

import hashlib
from pathlib import Path

PROTOCOL = "ssh-seat-remote/2"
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
        "seat_request_details.py",
        "agent_context.py",
        "seat_agent_wire.py",
        "seat_job_runtime.py",
        "seat_session.py",
        "seat_session_cli.py",
        "seat_session_protocol.py",
        "seat_session_runtime.py",
        "seat_profiles.py",
        "seat_policy.py",
        "seat_pin.py",
        "settings.py",
        "diagnostics.py",
        "seat_supervisor.py",
        "waiting.py",
    ):
        digest.update(name.encode() + b"\0" + (root / name).read_bytes())
    for name in ("ssh-seat-remote", "ssh-seat-session"):
        digest.update(name.encode() + (root.parent / "bin" / name).read_bytes())
    return PROTOCOL + ":" + digest.hexdigest()


def session_frame(phase: str, token: str) -> bytes:
    """Bounded hello/ready/accept handshake used by the persistent helper."""
    import json
    import struct

    raw = json.dumps(
        {"v": 1, "capability": capability(), "phase": phase, "token": token},
        separators=(",", ":"),
    ).encode()
    return struct.pack(">I", len(raw)) + raw


def mux_argv(ssh: str, control: Path, host: str) -> list[str]:
    """A passenger must never authenticate if its owned master disappears."""
    return [
        ssh,
        "-F",
        str(control.parent / "config"),
        "-S",
        str(control),
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPersist=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ProxyCommand=/usr/bin/false",
        "-o",
        "ProxyJump=none",
        "-o",
        "BatchMode=yes",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "HostbasedAuthentication=no",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        "IdentityAgent=none",
    ]

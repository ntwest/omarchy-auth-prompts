"""Repeated silent key fallbacks and an explicitly requested, guarded port cycle.

Discovery uses cached sysfs descriptors only. No FIDO probe runs alongside PAM.
Only the topology tested on omarchy-main is enabled for software recovery.
"""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import cast

import fido_locks

from authprompts.base import events, settings
from authprompts.turns import keys

ENTRY = Path(__file__).resolve().parents[2] / "bin/auth-turn"
QUEUE_ROOT = Path("/run/user")
TARGET = Path("/sys/bus/usb/devices/1-2.4")
PORTS = (
    Path("/sys/bus/usb/devices/1-2:1.0/1-2-port4/disable"),
    Path("/sys/bus/usb/devices/2-2:1.0/2-2-port4/disable"),
)


def identity() -> tuple[str, str] | None:
    found = keys.devices()
    return keys.plug_identity(found[0]) if len(found) == 1 else None


def supported(usb: str) -> bool:
    try:
        return (
            Path(usb).resolve() == TARGET.resolve()
            and (TARGET / "idVendor").read_text().strip() == "1050"
            and (TARGET / "idProduct").read_text().strip() == "0406"
            and (TARGET.parent / "1-2/idVendor").read_text().strip() == "2109"
            and (TARGET.parent / "1-2/idProduct").read_text().strip() == "2811"
            and (TARGET.parent / "2-2/idVendor").read_text().strip() == "2109"
            and (TARGET.parent / "2-2/idProduct").read_text().strip() == "8110"
            and not (TARGET.parent / "2-2.4").exists()
            and all(p.exists() for p in PORTS)
        )
    except OSError:
        return False


def fallback(plugged: tuple[str, str] | None, *, cue: bool = False) -> None:
    """Once per ended request; two failures per plug, at most one record per 5 minutes."""
    if plugged is None or identity() != plugged:
        return
    directory = settings.state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "key-fallback.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = directory / "key-fallback.json"
        try:
            data = cast("dict[str, object]", json.loads(path.read_text()))
        except OSError, ValueError:
            data = {}
        plug = plugged[1]
        count = int(str(data.get("count", 0))) if data.get("plug") == plug else 0
        notified = (
            float(str(data.get("notified", 0))) if data.get("plug") == plug else 0.0
        )
        count = 0 if cue else count + 1
        now = time.time()
        show = not cue and count >= 2 and now - notified >= 300
        path.write_text(
            json.dumps(
                {"plug": plug, "count": count, "notified": now if show else notified}
            )
        )
    if show:
        events.record(
            "key-silent-fallback",
            "Security key authentication",
            "",
            "Repeated fallback on the same plug-in",
        )


def idle() -> bool:
    nodes, unreadable = fido_locks.fido_nodes()
    # This process never opens hidraw. Its transient /proc/self/fd directory
    # descriptor disappears during enumeration and must not count as unreadable.
    openers, inaccessible = fido_locks.openers(nodes, exclude=frozenset({os.getpid()}))
    if unreadable or inaccessible or fido_locks.parse_locks(nodes) or openers:
        return False
    for proc in Path(fido_locks.PROC).iterdir():
        if proc.name.isdigit():
            try:
                if (proc / "comm").read_text().strip().startswith("polkit-agent-he"):
                    return False
            except OSError:
                continue
    return True


def cycle(usb: str, plug: str) -> None:
    """Root phase: hold the pkexec queue lock, recheck identity and idleness, restore in finally."""
    if os.geteuid() != 0:
        raise RuntimeError("Port cycling requires root")
    uid = int(os.environ["PKEXEC_UID"])
    with (QUEUE_ROOT / str(uid) / "omarchy-auth-prompts/pkexec.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # The just-completed authentication helper may need a moment to exit.
        for _ in range(20):
            if idle():
                break
            time.sleep(0.1)
        if not idle():
            raise RuntimeError(
                "Authentication or another program is still using a security key"
            )
        if identity() != (usb, plug) or not supported(usb):
            raise RuntimeError(
                "Key changed or its hub port is not supported; replug it manually"
            )
        if any(p.read_text().strip() != "0" for p in PORTS):
            raise RuntimeError("Port is already disabled")
        before = (TARGET / "devnum").read_text().strip()
        try:
            for port in PORTS:
                port.write_text("1\n")
            time.sleep(2)
        finally:
            errors: list[OSError] = []
            for port in reversed(PORTS):
                try:
                    port.write_text("0\n")
                except OSError as error:
                    errors.append(error)
            if errors:
                raise errors[0]
        for _ in range(50):
            try:
                if (TARGET / "devnum").read_text().strip() != before:
                    return
            except OSError:
                pass
            time.sleep(0.2)
        raise RuntimeError("Port restored but key did not return; replug it manually")


def reset(usb: str, plug: str) -> int:
    if settings.test_flag():
        raise RuntimeError("Port recovery is disabled in test mode")
    if identity() != (usb, plug) or not supported(usb):
        print(
            "The security key changed or its port is unsupported. Replug it manually.",
            file=sys.stderr,
        )
        return 1
    queued = Path.home() / ".local/bin/pkexec-queued"
    command = [
        str(queued) if queued.exists() else "/usr/bin/pkexec",
        str(ENTRY),
        "reset-key-port-root",
        "--usb",
        usb,
        "--plug",
        plug,
    ]
    try:
        done = subprocess.run(command, check=False, timeout=660)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"Security key reset failed: {error}", file=sys.stderr)
        return 1
    if done.returncode == 0:
        print("Security key reconnected.")
    else:
        print(
            "The port could not be cycled safely. Replug the key manually.",
            file=sys.stderr,
        )
    return done.returncode

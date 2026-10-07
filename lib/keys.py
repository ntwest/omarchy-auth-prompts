"""FIDO devices from sysfs (opens nothing), fido2-token -I (one locking read, inside a turn), and
the replug notice's memory of PIN tries per plug-in.

Three wrong PINs in a row block a key's PIN until it is unplugged, but ssh tries one PIN per
login, so the drop shows only across turns: pin-retries.json keeps, per USB device (its sysfs
path), the plug-in identity (busnum:devnum, new on every replug) and the highest count seen during
that plug-in. A count 3 or more below it means the key wants a replug.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import fido_locks
import procs
import settings

_PIN = re.compile(r"^pin retries: (\d+)$", re.M)
_AAGUID = re.compile(r"^aaguid: ([0-9a-f]{32})$", re.M)


@dataclass(frozen=True)
class Reading:
    device: str
    retries: int
    usb: str   # sysfs path of the USB device: the same key in the same port
    plug: str  # boot id + busnum:devnum: changes on every replug and every reboot


def devices() -> list[str]:
    nodes, _ = fido_locks.fido_nodes()
    return sorted(nodes.values())


def watch_paths() -> list[str]:
    """The FIDO nodes to watch with inotify (keywatch); none while the test flag is set and the
    nodes are the real /dev ones, so a test never watches the real key."""
    if settings.test_flag() and fido_locks.DEV_DIR == "/dev":
        return []
    return devices()


def token_info(device: str) -> str | None:
    tool = settings.tool("fido2-token")
    if tool is None:
        return None
    try:
        done = subprocess.run([tool, "-I", device], capture_output=True, text=True,
                              timeout=5, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def parse_pin_retries(info: str) -> int | None:
    m = _PIN.search(info)
    return int(m.group(1)) if m else None


def parse_aaguid(info: str) -> str | None:
    m = _AAGUID.search(info)
    return m.group(1) if m else None


def _boot_id() -> str:
    try:
        return (Path(procs.PROC) / "sys/kernel/random/boot_id").read_text().strip()
    except (OSError, ValueError):
        return ""


def plug_identity(device: str) -> tuple[str, str] | None:
    """(sysfs path of the USB device above this hidraw node, "bootid:busnum:devnum"), or None.

    The boot id is part of the plug-in: a record from a previous boot is never the same plug-in."""
    current = (Path(fido_locks.SYSFS_HIDRAW) / Path(device).name / "device").resolve()
    for _ in range(8):
        try:
            bus = (current / "busnum").read_text().strip()
            dev = (current / "devnum").read_text().strip()
        except OSError:
            if current.parent == current:
                return None
            current = current.parent
            continue
        return str(current), f"{_boot_id()}:{bus}:{dev}"
    return None


def single_device_reading() -> Reading | None:
    """PIN tries of the only FIDO device; None with no device, two or more, or no answer."""
    found = devices()
    if len(found) != 1:
        return None
    info = token_info(found[0])
    retries = parse_pin_retries(info) if info else None
    identity = plug_identity(found[0])
    if retries is None:
        return None
    usb, plug = identity if identity is not None else ("", "")
    return Reading(device=found[0], retries=retries, usb=usb, plug=plug)


def _store() -> Path:
    return settings.state_dir() / "pin-retries.json"


def check_replug(reading: Reading) -> bool:
    """Record this reading; True when the key's PIN is blocked until it is replugged."""
    if not reading.usb:
        return False
    path = _store()
    records: dict[str, object] = {}
    try:
        data: object = json.loads(path.read_text())
        if isinstance(data, dict):
            found = cast("dict[str, object]", data).get("devices")
            if isinstance(found, dict):
                records = cast("dict[str, object]", found)
    except (OSError, ValueError):
        pass
    rec = records.get(reading.usb)
    baseline = reading.retries
    if isinstance(rec, dict):
        fields = cast("dict[str, object]", rec)
        old = fields.get("baseline")
        if fields.get("plug") == reading.plug and type(old) is int and old > reading.retries:
            baseline = old
    records[reading.usb] = {"plug": reading.plug, "baseline": baseline}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".pin-retries.{os.getpid()}")
        tmp.write_text(json.dumps({"v": 1, "devices": records}))
        tmp.replace(path)
    except OSError:
        pass
    return baseline - reading.retries >= 3

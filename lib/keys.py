"""FIDO devices from sysfs (opens nothing), fido2-token -I (one locking read, inside a turn), and
the replug notice's memory of PIN tries per plug-in.

Three wrong PINs in a row block a key's PIN until it is unplugged, but ssh tries one PIN per
login, so the drop shows only across turns: pin-retries.json keeps, per USB device (its sysfs
path), the plug-in identity (busnum:devnum, new on every replug) and the highest count seen during
that plug-in. A count 3 or more below it means the key wants a replug.

The same record keeps the latest reading's fingerprint facts (spec v2.2): `bio` (the key reports
`bioEnroll`: a fingerprint sensor with fingers enrolled, e.g. a YubiKey Bio) and `uv_retries` (its
fingerprint tries). The polkit companion, which never opens the key, reads `bio` back for the one
plugged-in key (plugged_bio).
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
_UV = re.compile(r"^uv retries: (\d+)$", re.M)
_OPTIONS = re.compile(r"^options: (.*)$", re.M)
_AAGUID = re.compile(r"^aaguid: ([0-9a-f]{32})$", re.M)


@dataclass(frozen=True)
class Reading:
    device: str
    retries: int
    usb: str   # sysfs path of the USB device: the same key in the same port
    plug: str  # boot id + busnum:devnum: changes on every replug and every reboot
    bio: bool = False                # `bioEnroll` among the options: fingers enrolled on the key
    uv_retries: int | None = None    # fingerprint tries left ("uv retries: N"); None: undefined


REAL_SYSFS_HIDRAW = "/sys/class/hidraw"


def devices() -> list[str]:
    """The FIDO nodes (from sysfs). None while the test flag is set and sysfs is the real one, so a
    test never sees, reads the identity of, or counts the real key."""
    if settings.test_flag() and fido_locks.SYSFS_HIDRAW == REAL_SYSFS_HIDRAW:
        return []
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


def parse_uv_retries(info: str) -> int | None:
    m = _UV.search(info)
    return int(m.group(1)) if m else None


def parse_bio(info: str) -> bool:
    """`bioEnroll` among the options (fido2-token prints a false option as `no<name>`: `nobioEnroll`
    is a sensor with no finger enrolled, which cannot verify the user)."""
    m = _OPTIONS.search(info)
    return m is not None and "bioEnroll" in (o.strip() for o in m.group(1).split(","))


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
    """PIN tries (and the fingerprint facts) of the only FIDO device; None with no device, two or
    more, or no answer."""
    found = devices()
    if len(found) != 1:
        return None
    info = token_info(found[0])
    retries = parse_pin_retries(info) if info else None
    identity = plug_identity(found[0])
    if info is None or retries is None:
        return None
    usb, plug = identity if identity is not None else ("", "")
    return Reading(device=found[0], retries=retries, usb=usb, plug=plug, bio=parse_bio(info),
                   uv_retries=parse_uv_retries(info))


def _store() -> Path:
    return settings.state_dir() / "pin-retries.json"


def _records() -> dict[str, object]:
    """pin-retries.json's per-device records ({} when it is missing or not ours)."""
    try:
        data: object = json.loads(_store().read_text())
    except (OSError, ValueError):
        return {}
    if isinstance(data, dict):
        found = cast("dict[str, object]", data).get("devices")
        if isinstance(found, dict):
            return cast("dict[str, object]", found)
    return {}


def plugged_bio() -> bool:
    """Whether the one plugged-in FIDO device's latest gate reading, during this plug-in, said `bio`.
    Opens no device (sysfs and the state file). False with no device or two or more (the tries
    line's single-key rule), no reading for this plug-in, or anything unreadable."""
    found = devices()
    identity = plug_identity(found[0]) if len(found) == 1 else None
    if identity is None:
        return False
    rec = _records().get(identity[0])
    if not isinstance(rec, dict):
        return False
    fields = cast("dict[str, object]", rec)
    return fields.get("plug") == identity[1] and fields.get("bio") is True


def check_replug(reading: Reading) -> bool:
    """Record this reading; True when the key's PIN is blocked until it is replugged."""
    if not reading.usb:
        return False
    path = _store()
    records = _records()
    rec = records.get(reading.usb)
    baseline = reading.retries
    if isinstance(rec, dict):
        fields = cast("dict[str, object]", rec)
        old = fields.get("baseline")
        if fields.get("plug") == reading.plug and type(old) is int and old > reading.retries:
            baseline = old
    record: dict[str, object] = {"plug": reading.plug, "baseline": baseline, "bio": reading.bio}
    if reading.uv_retries is not None:
        record["uv_retries"] = reading.uv_retries
    records[reading.usb] = record
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".pin-retries.{os.getpid()}")
        tmp.write_text(json.dumps({"v": 1, "devices": records}))
        tmp.replace(path)
    except OSError:
        pass
    return baseline - reading.retries >= 3

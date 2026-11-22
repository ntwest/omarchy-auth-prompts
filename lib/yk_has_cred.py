"""yk-has-cred KEYFILE [CONTROL_PATH]: exit 0 if KEYFILE's authenticator is plugged in.

For ~/.ssh/config `Match exec`, so ssh offers only the key whose authenticator is present.
Authenticators are told apart by FIDO AAGUID and optional YubiKey serial
(~/.ssh/yubikey-aaguids: "<aaguid> <keyfile> [serial]"). AAGUID is read with one locking
`fido2-token -I` per device; a requested serial is read through locked FIDO CTAPHID. Devices are listed from sysfs, never with
`fido2-token -L` (it opens devices without the libfido2 lock). Opens nothing when the calling ssh
never authenticates (-G, -O, -V, -Q), explicitly excludes security keys, or has a live ControlMaster.
"""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path

import keys
import procs
import settings
import ssh_args
import yk_serial


def map_path() -> Path:
    return Path.home() / ".ssh/yubikey-aaguids"


def _calling_ssh_skips_key() -> bool:
    for p in procs.ancestors(os.getpid())[1:]:
        if p.comm == "ssh":
            argv = procs.cmdline(p.pid)
            return ssh_args.short_circuit(argv) or ssh_args.excludes_security_keys(argv)
    return False


def _socket_alive(path: str) -> bool:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(1)
    try:
        s.connect(path)
    except TimeoutError:
        return True  # a busy master (full backlog) is still a master: do not read the key
    except OSError:
        return False
    finally:
        s.close()
    return True


def map_entries() -> list[tuple[str, Path, int | None]]:
    """The valid (aaguid, keyfile, optional serial) lines of the map, in order; [] when unreadable."""
    try:
        lines = map_path().read_text().splitlines()
    except OSError:
        return []
    entries: list[tuple[str, Path, int | None]] = []
    for line in lines:
        parts = line.split()
        if line.lstrip().startswith("#") or len(parts) not in (2, 3):
            continue
        try:
            serial = int(parts[2]) if len(parts) == 3 else None
        except ValueError:
            continue
        if serial is not None and serial <= 0:
            continue
        entries.append((parts[0], Path(parts[1]).expanduser(), serial))
    return entries


def _wanted(keyfile: str) -> tuple[str | None, int | None, bool]:
    """(aaguid, optional serial, whether keyfile is the first entry in the map)."""
    wanted = Path(keyfile).expanduser()
    for index, (aaguid, path, serial) in enumerate(map_entries()):
        if path == wanted:
            return aaguid, serial, index == 0
    return None, None, False


def main(argv: list[str]) -> int:
    if argv == ["--version"]:
        print(settings.release_version())
        return 0
    if not argv:
        return 1
    keyfile = argv[0]
    control = argv[1] if len(argv) > 1 else ""
    if _calling_ssh_skips_key():
        return 1
    if control and Path(control).is_socket() and _socket_alive(control):
        return 1
    want, wanted_serial, first = _wanted(keyfile)
    if want is None:
        return 1
    found = keys.devices()
    if not found:
        if first:
            print("yk-has-cred: no security key plugged in", file=sys.stderr)
        return 1
    for device in found:
        info = keys.token_info(device)
        if info and keys.parse_aaguid(info) == want:
            if wanted_serial is None:
                return 0
            serial = yk_serial.serial(device)
            if serial is None or serial == wanted_serial:
                return 0
    return 1

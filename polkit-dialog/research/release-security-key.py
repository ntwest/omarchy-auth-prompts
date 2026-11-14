#!/usr/bin/env python3
"""Release security keys held by a cancelled polkit request.

RESEARCH, NOT USED by the dialog. Kept for the upstream write-up (see ../../docs/architecture/authentication-ui.md; old plans/dialog.md is in Git at ce94c33). Tested
2026-09-16: detaching the HID driver ends the helper's wait at once, but the key's firmware keeps
waiting; the USB reset added for that made the key refuse FIDO requests until its own timeout, and
the user could not confirm the blinking stopped. Touching the key is the safe way to end an orphaned
wait (polkit refuses the late result), so the dialog now only detects orphans
(security-key-status.py) and says "Key busy: touch it to clear".

Escape in the polkit dialog cancels the request, but polkit's helper keeps running: pam_u2f is
blocked in libfido2 waiting for a touch (until the key times out, about 30 s) and holds an
exclusive flock on the key's /dev/hidraw node. Meanwhile the key blinks and every later request
waits for that lock. Nothing outside the helper can cancel the wait (a CTAPHID_CANCEL on another
channel is ignored, and a USB reset leaves libfido2 waiting forever).

Detaching the kernel HID driver from the key's FIDO interface removes the hidraw node, so the
helper's read fails at once (FIDO_ERR_RX) and it gives up. This script:

  1. finds /dev/hidraw nodes flocked by polkit's helper (process name polkit-agent-he),
  2. detaches usbhid from each node's USB interface (USBDEVFS_DISCONNECT through usbfs; the
     desktop session's device ACL already allows this without root),
  3. keeps watching until those helpers exit, detaching any key they lock next (pam_u2f moves on
     to the next registered key when one fails),
  4. once those helpers have exited, resets each released key over USB: detaching frees the
     computer side, but the key's firmware keeps waiting for the touch (and blinking) until its
     own timeout, and may refuse new requests meanwhile. The reset is only safe after the helper
     has exited; on its own it leaves libfido2 waiting forever,
  5. reattaches every detached interface.

Only keys locked by polkit's helper are touched, so a browser's security key login in progress is
left alone. Prints one JSON line. Exit status 0 when nothing was held or everything was released.

  release-security-key.py [--dry-run] [--comm NAME] [--timeout SECONDS]

--comm selects another process name, for testing against a fido2-assert waiting for a touch.
"""

import argparse
import fcntl
import glob
import json
import os
import struct
import sys
import time

USBDEVFS_IOCTL = 0xC0105512  # _IOWR('U', 18, struct usbdevfs_ioctl) on 64-bit
USBDEVFS_DISCONNECT = 0x5516  # _IO('U', 22)
USBDEVFS_CONNECT = 0x5517  # _IO('U', 23)
USBDEVFS_RESET = 0x5514  # _IO('U', 20)
HELPER_COMM = "polkit-agent-he"  # polkit-agent-helper-1, truncated to 15 characters


def hidraw_nodes():
    nodes = {}
    for path in glob.glob("/dev/hidraw*"):
        try:
            st = os.stat(path)
        except OSError:
            continue
        nodes[(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)] = path
    return nodes


def process_name(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return None


def locked_hidraw(comm):
    """(pid, hidraw path, holding) for flocks on hidraw nodes by processes named comm.

    /proc/locks lines look like "1: FLOCK  ADVISORY  WRITE 1234 00:06:913 0 EOF"; a "->" before
    the type marks a process waiting for that lock rather than holding it.
    """
    nodes = hidraw_nodes()
    found = []
    try:
        with open("/proc/locks") as f:
            lines = f.readlines()
    except OSError:
        return found
    for line in lines:
        tokens = line.split()
        if tokens and tokens[0].endswith(":"):
            tokens = tokens[1:]
        waiting = bool(tokens) and tokens[0] == "->"
        if waiting:
            tokens = tokens[1:]
        if len(tokens) < 5 or tokens[0] != "FLOCK":
            continue
        try:
            pid = int(tokens[3])
            major, minor, inode = tokens[4].split(":")
            key = (int(major, 16), int(minor, 16), int(inode))
        except ValueError:
            continue
        if key in nodes and process_name(pid) == comm:
            found.append((pid, nodes[key], not waiting))
    return found


def usb_interface(hidraw):
    """(usbfs device node, interface number) for a /dev/hidrawN node."""
    path = os.path.realpath(f"/sys/class/hidraw/{os.path.basename(hidraw)}/device")
    while path != "/" and not os.path.exists(os.path.join(path, "bInterfaceNumber")):
        path = os.path.dirname(path)
    if path == "/":
        raise OSError(f"no USB interface above {hidraw}")
    with open(os.path.join(path, "bInterfaceNumber")) as f:
        interface = int(f.read(), 16)
    device = os.path.dirname(path)
    with open(os.path.join(device, "busnum")) as f:
        bus = int(f.read())
    with open(os.path.join(device, "devnum")) as f:
        number = int(f.read())
    return f"/dev/bus/usb/{bus:03d}/{number:03d}", interface


def usbfs_ioctl(node, interface, code):
    fd = os.open(node, os.O_RDWR)
    try:
        fcntl.ioctl(fd, USBDEVFS_IOCTL, bytearray(struct.pack("iiP", interface, code, 0)))
    finally:
        os.close(fd)


def usb_reset(node):
    fd = os.open(node, os.O_WRONLY)
    try:
        fcntl.ioctl(fd, USBDEVFS_RESET, 0)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--comm", default=HELPER_COMM)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--no-reset", action="store_true", help="skip the USB reset step")
    args = parser.parse_args()

    held = [(pid, path) for pid, path, holding in locked_hidraw(args.comm) if holding]
    result = {"held": sorted({path for _, path in held}), "released": [], "errors": []}
    if not held:
        print(json.dumps(result))
        return 0
    if args.dry_run:
        result["wouldDetach"] = []
        for _, path in held:
            try:
                result["wouldDetach"].append("%s interface %d" % usb_interface(path))
            except OSError as error:
                result["errors"].append(str(error))
        print(json.dumps(result))
        return 0

    pids = {pid for pid, _ in held}
    detached = {}  # (usbfs node, interface) -> hidraw path
    started = time.monotonic()
    try:
        while True:
            for pid, path, holding in locked_hidraw(args.comm):
                if pid not in pids or not holding:
                    continue
                try:
                    target = usb_interface(path)
                except OSError as error:
                    result["errors"].append(str(error))
                    continue
                if target in detached:
                    continue
                try:
                    usbfs_ioctl(*target, USBDEVFS_DISCONNECT)
                    detached[target] = path
                except OSError as error:
                    result["errors"].append(f"detach {path}: {error}")
            pids = {pid for pid in pids if os.path.exists(f"/proc/{pid}")}
            if not pids or time.monotonic() - started > args.timeout:
                break
            time.sleep(0.05)
    finally:
        result["reset"] = []
        if not pids and not args.no_reset:
            for node in sorted({node for node, _ in detached}):
                try:
                    usb_reset(node)
                    result["reset"].append(node)
                except OSError as error:
                    result["errors"].append(f"reset {node}: {error}")
        for (node, interface), path in detached.items():
            try:
                usbfs_ioctl(node, interface, USBDEVFS_CONNECT)
                result["released"].append(path)
            except OSError as error:
                result["errors"].append(f"reattach {path}: {error}")

    result["helpersExited"] = not pids
    result["ms"] = round((time.monotonic() - started) * 1000)
    print(json.dumps(result))
    return 0 if result["helpersExited"] and not result["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())

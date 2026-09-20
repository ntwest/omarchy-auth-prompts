#!/usr/bin/env python3
"""Show what pam_u2f decided for each recent polkit request. Read-only.

The dialog only draws the key once pam_u2f speaks: with `cue`, after its touch message or PIN
prompt. When pam_u2f returns before saying anything -- no registered key plugged in, the device
busy, an authfile it cannot use -- the dialog has nothing to show and drops straight to the
password field. That is correct behaviour and it is indistinguishable, from the outside, from a
bug. Nothing recorded why, so a silent failure could not be diagnosed after the fact.

This reads the journal instead, and needs `debug debug_file=syslog` on the pam_u2f line in
/etc/pam.d/polkit-1 (and /etc/pam.d/sudo, for sudo requests):

    auth      sufficient pam_u2f.so cue debug debug_file=syslog authfile=/etc/fido2/fido2

Each polkit-agent-helper-1 process is one authentication attempt, so its PID groups the lines.

    pam-u2f-trace.py [--since "-2 h"] [--all]

--all lists every attempt; the default lists only the ones that did not reach a touch, which are
the interesting ones. Exit status is 1 if any such attempt is found, so it can gate a test.
"""

import argparse
import re
import subprocess
import sys
from collections import OrderedDict

LINE = re.compile(
    r"^(?P<ts>\w{3} \d{2} [\d:]{8}) \S+ (?P<unit>polkit-agent-helper-1|sudo)\[(?P<pid>\d+)\]: "
    r"debug\(pam_u2f\): \S+ \((?P<func>\w+)\): (?P<msg>.*)$"
)

# What each attempt tells us, in the order pam_u2f emits it.
MARKERS = [
    ("authfile", re.compile(r"Using authentication file (\S+)")),
    ("devices", re.compile(r"Found (\d+) device\(s\) for user")),
    ("hidraw", re.compile(r"Authenticator path: (\S+)")),
    ("found_key", re.compile(r"Found key in authenticator (\d+)")),
    ("result", re.compile(r"done\. \[(.*)\]")),
]


def journal(since):
    cmd = ["journalctl", "--no-pager", "-o", "short", "--since", since]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    return out.splitlines()


def collect(lines):
    attempts = OrderedDict()
    for raw in lines:
        m = LINE.match(raw)
        if not m:
            continue
        pid = m.group("pid")
        a = attempts.setdefault(
            pid,
            {"pid": pid, "unit": m.group("unit"), "first": m.group("ts"), "last": m.group("ts"),
             "authfile": None, "devices": None, "hidraw": None, "found_key": None,
             "result": None, "notes": []},
        )
        a["last"] = m.group("ts")
        msg = m.group("msg")
        for key, pat in MARKERS:
            hit = pat.search(msg)
            if hit:
                a[key] = hit.group(1)
        if "Unable to" in msg or "error" in msg.lower() or "failed" in msg.lower():
            a["notes"].append(msg)
    return list(attempts.values())


def verdict(a):
    """Did this attempt get far enough for the dialog to show a key?"""
    if a["result"] is None:
        return "INCOMPLETE", "pam_u2f did not finish -- request cancelled, or it is still running"
    if a["found_key"] is not None and a["result"] == "Success":
        return "KEY OK", "touched and accepted"
    if a["found_key"] is not None:
        return "KEY SEEN", f"key found, but result was [{a['result']}] -- timeout or refusal"
    if a["devices"] == "0":
        return "NO CREDS", "the authfile lists no credentials for this user"
    if a["hidraw"] is None:
        return "NO DEVICE", (
            "pam_u2f never opened a device: no key plugged in, or another libfido2 user "
            "(ssh, ssh-keygen, systemd-cryptenroll, ykman, fido2-*) held it. "
            "The dialog correctly shows no key and falls through to the password."
        )
    return "NO MATCH", (
        f"opened {a['hidraw']} but found no registered credential on it -- "
        "an unregistered key, or the wrong one"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="-2 h")
    ap.add_argument("--all", action="store_true", help="include attempts that reached a touch")
    args = ap.parse_args()

    lines = journal(args.since)
    attempts = collect(lines)

    if not attempts:
        print("No pam_u2f debug lines found.")
        print("Is `debug debug_file=syslog` on the pam_u2f line in /etc/pam.d/polkit-1?")
        print("  grep pam_u2f /etc/pam.d/polkit-1 /etc/pam.d/sudo")
        return 0

    bad = 0
    for a in attempts:
        state, why = verdict(a)
        interesting = state not in ("KEY OK",)
        if interesting:
            bad += 1
        if not interesting and not args.all:
            continue
        print(f"{a['first']}  {a['unit']}[{a['pid']}]  {state}")
        print(f"    {why}")
        bits = []
        if a["devices"] is not None:
            bits.append(f"credentials in authfile: {a['devices']}")
        if a["hidraw"]:
            bits.append(f"device: {a['hidraw']}")
        if a["result"]:
            bits.append(f"result: [{a['result']}]")
        if a["first"] != a["last"]:
            bits.append(f"{a['first']} -> {a['last']}")
        if bits:
            print("    " + ", ".join(bits))
        for n in a["notes"]:
            print(f"    note: {n}")
        print()

    total = len(attempts)
    print(f"{total} attempt(s) since {args.since}; {bad} did not complete with a touch.")
    if not args.all and bad == 0:
        print("All of them used the key. Re-run with --all to list them.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

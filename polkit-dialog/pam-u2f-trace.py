#!/usr/bin/env python3
"""What pam_u2f decided for each polkit authentication attempt. Read-only.

The dialog only draws the key once pam_u2f speaks: with `cue`, after its touch message or PIN
prompt. When pam_u2f returns before saying anything -- nothing plugged in, the device held by
another libfido2 user, an authfile it cannot use -- the dialog has nothing to show and drops to
the password field. That is correct behaviour and, from outside, indistinguishable from a bug.
Without `debug` nothing records which it was.

Needs `debug` on the pam_u2f line in /etc/pam.d/polkit-1:

    auth      sufficient pam_u2f.so cue debug authfile=/etc/fido2/fido2

The journal is the only workable sink. `debug_file=` cannot be used here: polkit-agent-helper@
.service runs ProtectSystem=strict with no ReadWritePaths, so pam_u2f cannot create or write a log
file and silently falls back to its default stderr, which that unit sends to the journal anyway.
Volume and credential material are controlled instead by LogFilterPatterns on the helper unit --
see install-pam-u2f-logging.sh, which cuts ~32 lines per attempt to about six and drops the key
handles and public keys.

Each polkit-agent-helper-1 process is one attempt, so its PID groups the lines.

    pam-u2f-trace.py [--since "-2 h"] [--all]

--all lists every attempt; the default lists only those that never reached a touch, which are the
interesting ones. Exit status is 1 if any such attempt is found, so it can gate a test.
"""

import argparse
import re
import subprocess
import sys
from collections import OrderedDict

LINE = re.compile(
    r"^(?P<ts>\w{3} \d{2} [\d:]{8}) \S+ (?P<unit>polkit-agent-helper-1|sudo)\[(?P<pid>\d+)\]: "
    r"debug\(pam_u2f\): \S+ \(\w+\): (?P<msg>.*)$"
)

# Survives the journald filter, and is all a verdict needs.
MARKERS = [
    ("authfile", re.compile(r"Using authentication file (\S+)")),
    ("devices", re.compile(r"Found (\d+) device\(s\) for user")),
    ("hidraw", re.compile(r"Authenticator path: (\S+)")),
    ("found_key", re.compile(r"Found key in authenticator (\d+)")),
    ("result", re.compile(r"done\. \[(.*)\]")),
]


def collect(since):
    out = subprocess.run(
        ["journalctl", "--no-pager", "-o", "short", "--since", since],
        capture_output=True, text=True).stdout
    attempts = OrderedDict()
    for raw in out.splitlines():
        m = LINE.match(raw)
        if not m:
            continue
        a = attempts.setdefault(m.group("pid"), {
            "unit": m.group("unit"), "pid": m.group("pid"),
            "first": m.group("ts"), "last": m.group("ts"),
            "authfile": None, "devices": None, "hidraw": None,
            "found_key": None, "result": None, "notes": [],
        })
        a["last"] = m.group("ts")
        msg = m.group("msg")
        for key, pat in MARKERS:
            hit = pat.search(msg)
            if hit:
                a[key] = hit.group(1)
        low = msg.lower()
        if "unable to" in low or "error" in low or "failed" in low:
            a["notes"].append(msg)
    return list(attempts.values())


def verdict(a):
    if a["result"] is None:
        return "KEY_OK" if a["found_key"] else "INCOMPLETE", \
               "pam_u2f did not finish -- cancelled, or still running"
    if a["found_key"] is not None and a["result"] == "Success":
        return "KEY_OK", "touched and accepted"
    if a["found_key"] is not None:
        return "KEY_SEEN", f"key found, result [{a['result']}] -- timeout or refusal"
    if a["devices"] == "0":
        return "NO_CREDS", "the authfile lists no credentials for this user"
    if a["hidraw"] is None:
        return "NO_DEVICE", ("pam_u2f never opened a device: nothing plugged in, or another "
                             "libfido2 user (ssh, ssh-keygen, systemd-cryptenroll, ykman, "
                             "fido2-*) held it. The dialog correctly shows no key and falls "
                             "through to the password field.")
    return "NO_MATCH", f"opened {a['hidraw']} but found no registered credential on it"


def summary(a):
    bits = []
    if a["devices"] is not None:
        bits.append(f"creds={a['devices']}")
    if a["hidraw"]:
        bits.append(f"device={a['hidraw']}")
    if a["result"]:
        bits.append(f"result=[{a['result']}]")
    if a["first"] != a["last"]:
        bits.append(f"{a['first']} -> {a['last']}")
    return ", ".join(bits)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="-2 h")
    ap.add_argument("--all", action="store_true", help="include attempts that ended in a touch")
    args = ap.parse_args()

    attempts = collect(args.since)
    if not attempts:
        print(f"No pam_u2f debug lines in the journal since {args.since}.")
        print("Is `debug` on the pam_u2f line?  grep pam_u2f /etc/pam.d/polkit-1")
        return 0

    bad = 0
    for a in attempts:
        state, why = verdict(a)
        interesting = state != "KEY_OK"
        bad += interesting
        if not interesting and not args.all:
            continue
        print(f"{a['first']}  {a['unit']}[{a['pid']}]  {state}")
        print(f"    {why}")
        line = summary(a)
        if line:
            print(f"    {line}")
        for n in a["notes"]:
            print(f"    note: {n}")
        print()

    print(f"{len(attempts)} attempt(s) since {args.since}; {bad} never reached a touch.")
    if not args.all and bad == 0:
        print("All of them used the key. Re-run with --all to list them.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

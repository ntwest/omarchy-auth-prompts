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
import datetime
import json
import re
import subprocess
import sys
from collections import OrderedDict

# Rendered text is spoofable: any local user can `logger -t polkit-agent-helper-1 '...'` and
# manufacture an attempt, flipping the exit status this tool's docstring says can gate a test.
# So read JSON, scope to the helper unit, and require the record to come from root.
BODY = re.compile(r"^debug\(pam_u2f\): \S+ \(\w+\): (?P<msg>.*)$")
# Always the first line of an attempt, so it also marks where one attempt ends and the next begins.
FIRST = re.compile(r"Using authentication file")

# Survives the journald filter, and is all a verdict needs.
MARKERS = [
    ("authfile", re.compile(r"Using authentication file (\S+)")),
    ("devices", re.compile(r"Found (\d+) device\(s\) for user")),
    ("hidraw", re.compile(r"Authenticator path: (\S+)")),
    ("found_key", re.compile(r"Found key in authenticator (\d+)")),
    ("result", re.compile(r"done\. \[(.*)\]")),
]


def stamp(rec):
    us = rec.get("__REALTIME_TIMESTAMP")
    if not us:
        return "?"
    return datetime.datetime.fromtimestamp(int(us) / 1e6).strftime("%Y-%m-%d %H:%M:%S")


def collect(since):
    cmd = ["journalctl", "--no-pager", "-o", "json", "--since", since,
           "-u", "polkit-agent-helper@*"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        print("journalctl not found", file=sys.stderr)
        sys.exit(2)
    if proc.returncode:
        print(proc.stderr.strip() or f"journalctl exited {proc.returncode}", file=sys.stderr)
        sys.exit(2)

    attempts = OrderedDict()
    order = []
    for raw in proc.stdout.splitlines():
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        # Only records the kernel attributes to a root process in this unit.
        if rec.get("_UID") != "0":
            continue
        msg = rec.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        m = BODY.match(msg)
        if not m:
            continue
        body = m.group("msg")
        # PIDs are reused across boots, and the journal here is persistent across several, so a
        # --since window spanning a reboot would otherwise merge unrelated attempts into one.
        key = (rec.get("_BOOT_ID", "?"), rec.get("_PID", "?"))
        a = attempts.get(key)
        # A second "Using authentication file" under the same key is a new attempt.
        if a is None or (FIRST.search(body) and a["authfile"] is not None):
            if a is not None:
                attempts[key] = None  # retire; the finished one stays in `order`
            a = {"pid": rec.get("_PID", "?"), "boot": rec.get("_BOOT_ID", "?")[:8],
                 "first": stamp(rec), "last": stamp(rec), "authfile": None, "devices": None,
                 "hidraw": None, "found_key": None, "result": None, "notes": []}
            attempts[key] = a
            order.append(a)
        a["last"] = stamp(rec)
        for name, pat in MARKERS:
            hit = pat.search(body)
            if hit:
                a[name] = hit.group(1)
        low = body.lower()
        if ("unable to" in low or "error" in low or "failed" in low) \
                and "authentication started" not in low:
            a["notes"].append(body)
    return order


def verdict(a):
    if a["result"] is None:
        # Never KEY_OK: without `done. [...]` the attempt did not finish, whatever it reached.
        if a["found_key"] is not None:
            return "INCOMPLETE", "key found, but pam_u2f did not finish -- cancelled, or running"
        return "INCOMPLETE", "pam_u2f did not finish before it opened a device"
    if a["result"] == "Success":
        # A window that cut off the head of an attempt would otherwise diagnose a success as
        # NO_DEVICE, contradicting its own result line.
        if a["authfile"] is None:
            return "KEY_OK", "touched and accepted (partial record: window began mid-attempt)"
        return "KEY_OK", "touched and accepted"
    if a["found_key"] is not None:
        return "KEY_SEEN", f"key found, result [{a['result']}] -- timeout or refusal"
    if a["authfile"] is None:
        return "PARTIAL", "record begins mid-attempt; re-run with a wider --since"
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
        print(f"{a['first']}  helper[{a['pid']}] boot {a['boot']}  {state}")
        print(f"    {why}")
        line = summary(a)
        if line:
            print(f"    {line}")
        for n in a["notes"]:
            print(f"    note: {n}")
        print()

    print(f"{len(attempts)} attempt(s) since {args.since}; {bad} did not end in an accepted touch.")
    if not args.all and bad == 0:
        print("All of them used the key. Re-run with --all to list them.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

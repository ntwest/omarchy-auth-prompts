"""auth-turn ssh-gate: run from ssh's config parse (Match exec), before any key is touched.

Always returns 1 ("no match"), so the Match block never applies settings; any error, Ctrl-C
included, also returns 1, so a broken gate leaves ssh exactly as without it. An entry registered
before an error is removed again.
"""

from __future__ import annotations

import contextlib
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

import busy
import events
import keys
import procs
import settings
import ssh_args
from requester import describe
from turns import AnyEntry, KeyBusy, TurnList, Verdict, ready, wait_turn

SSH = "/usr/bin/ssh"
PYTHON = "/usr/bin/python3"
ENTRY = Path(__file__).resolve().parent.parent / "bin/auth-turn"
OTHER_KEY_USE = KeyBusy("a polkit prompt or another security-key login",
                        "a polkit prompt or another security-key login")
SHELLS = frozenset({"sh", "bash", "dash", "zsh", "fish", "nu", "auth-turn", "python3", "ksh", "mksh",
                    "ash", "csh", "tcsh", "xonsh", "elvish", "pwsh"})


def find_ssh(pid: int) -> procs.Proc | None:
    """The ssh this gate runs for: the nearest ancestor (not `pid` itself) named ssh, when only
    shells sit between the gate and it (ssh runs Match exec through `sh -c`); else None."""
    # ssh runs Match exec through $SHELL -c, so the user's own shell may sit in between
    users = Path(os.environ.get("SHELL", "")).name[:15]
    for p in procs.ancestors(pid)[1:]:
        if p.comm == "ssh":
            return p
        if p.comm not in SHELLS and not (users and p.comm == users):
            return None
    return None


def resolve(argv: list[str]) -> dict[str, str]:
    """`ssh -G` with the ssh's own arguments (its -F, -o, -l, -p...): the final config, lower-case keys.

    Safe to run from the gate: the gate and yk-has-cred exit at once for -G."""
    try:
        done = subprocess.run([SSH, "-G", *argv[1:]], capture_output=True, text=True,
                              timeout=5, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if done.returncode != 0:
        return {}
    resolved: dict[str, str] = {}
    for line in done.stdout.splitlines():
        key, _, value = line.partition(" ")
        resolved.setdefault(key.lower(), value)
    return resolved


def label_for(resolved: dict[str, str], fallback: str) -> str:
    user, host = resolved.get("user"), resolved.get("hostname")
    return f"{user}@{host}" if user and host else fallback


def control_master_alive(resolved: dict[str, str]) -> bool:
    """True when this ssh will be a mux client of a live master: it never authenticates."""
    path = resolved.get("controlpath", "none")
    if path in ("", "none") or resolved.get("controlmaster", "false") in ("true", "ask"):
        return False  # no ControlPath, or ControlMaster yes/ask: ssh never tries an existing master
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(1)
    try:
        s.connect(path)
    except OSError:
        return False
    finally:
        s.close()
    return True


def ancestor_holds_turn(tl: TurnList, ssh: procs.Proc) -> bool:
    """ProxyJump's inner `ssh -W` is a child of the outer ssh, which already has the turn."""
    return any(p.comm == "ssh" and tl.find_pid(p.pid, p.start) is not None
               for p in procs.ancestors(ssh.ppid))


def _spawn_watchdog(seq: int, ssh: procs.Proc) -> None:
    subprocess.Popen([PYTHON, "-I", str(ENTRY), "watchdog", str(seq), str(ssh.pid), str(ssh.start)],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)


def _stop_ssh(pid: int, start: int) -> None:
    if procs.alive(pid, start):  # the pid may have been reused while we waited
        os.kill(pid, signal.SIGTERM)


def _log(seq: int, ssh: procs.Proc, label: str) -> None:
    log = settings.gate_log()  # test mode only
    if log is not None:
        with log.open("a") as fh:
            fh.write(f"register {seq} {ssh.pid} {label}\n")


def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
    ssh = find_ssh(os.getpid())
    if ssh is None:
        return
    argv = procs.cmdline(ssh.pid)
    if ssh_args.short_circuit(argv):
        return
    if tl.find_pid(ssh.pid, ssh.start) is not None or ancestor_holds_turn(tl, ssh):
        return
    resolved = resolve(argv)
    if control_master_alive(resolved):
        return
    label = label_for(resolved, fallback_label)
    who = describe(ssh.ppid)
    seq = tl.register("ssh", ssh.pid, label, who)["seq"]
    try:
        _log(seq, ssh, label)
        uid = os.getuid()

        def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
            return ready(me, live, helpers=[OTHER_KEY_USE] if busy.for_ssh(uid, ssh.pid) else [])

        announced: list[str] = []

        def waiting(v: Verdict, waited: float) -> None:
            if announced:
                return
            what = v.ahead["label"] if v.ahead else (v.busy.long_name if v.busy else OTHER_KEY_USE.long_name)
            announced.append(what)
            print(f"auth-turn: ssh {label} waits for {what}", file=sys.stderr)

        outcome = wait_turn(tl, seq, timeout=turn_timeout, verdict=verdict, on_wait=waiting)
        if outcome == "gone":
            return
        if outcome == "turn" and control_master_alive(resolved):
            tl.remove(seq)  # a master came up while we queued: this ssh is a mux client, no auth
            return
        if outcome == "timeout":
            tl.remove(seq)
            events.event("ssh-turn-timeout", "SSH login stopped", f"SSH {label}", who,
                         detail=f"Another authentication prompt was open for {int(turn_timeout)} s.")
            print(f"auth-turn: gave up after {int(turn_timeout)} s; stopping ssh {label}", file=sys.stderr)
            _stop_ssh(ssh.pid, ssh.start)
            return
        reading = keys.single_device_reading()
        if reading is not None:
            tl.update(seq, pin_retries=reading.retries)
            if keys.check_replug(reading):
                events.event("ssh-pin-blocked", "Unplug and replug the security key", f"SSH {label}",
                             who, detail="Three wrong PINs in a row: the key refuses PINs until it is "
                             "unplugged and plugged in again.", urgency="critical")
        _spawn_watchdog(seq, ssh)
    except BaseException:
        with contextlib.suppress(Exception):
            tl.remove(seq)
        raise


def ssh_gate(fallback_label: str, original_host: str, port: str, *,
             tl: TurnList | None = None, turn_timeout: float | None = None) -> int:
    """Always 1. `original_host` and `port` are first-pass values, kept for the record only."""
    del original_host, port
    with contextlib.suppress(BaseException):  # a broken gate, even Ctrl-C, leaves ssh as it was
        _gate(fallback_label, tl or TurnList(),
              settings.seconds("turn_timeout") if turn_timeout is None else turn_timeout)
    return 1

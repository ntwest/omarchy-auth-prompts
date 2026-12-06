"""auth-turn ssh-gate: run from ssh's config parse (Match exec), before any key is touched.

Always returns 1 ("no match"), so the Match block never applies settings; any error, Ctrl-C
included, also returns 1, so a broken gate leaves ssh exactly as without it. An entry registered
before an error is removed again.

An ssh whose server does not accept a direct TCP connect (host down or asleep, port closed) takes
no turn: it cannot touch the key, and it would otherwise hold every other prompt behind it until
its ConnectTimeout. The probe is skipped for ProxyCommand and ProxyJump routes.

It waits until the ready rule (turns.ready) lets its entry go: no live entry ahead or holding its
turn, no outside program holding the key's lock or having it open (keyuse), no unlisted polkit
helper. While it waits, the terminal says why, and after `notice_grace` a critical notification
does; a click on it (auth-turn cancel) stops the ssh. At `turn_timeout` of total waiting the ssh is
stopped and the user told who had the key. The gate records itself in the entry's `owners`, so its
own fido2-token read is never mistaken for another program's.
"""

from __future__ import annotations

import contextlib
import os
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING

from authprompts.base import events, procs, settings
from authprompts.base.requester import describe
from authprompts.turns import keys, notices, ssh_args, waiting
from authprompts.turns.turns import TurnList, Verdict, ready, wait_turn

if TYPE_CHECKING:
    from collections.abc import Mapping

SSH = "/usr/bin/ssh"
PYTHON = "/usr/bin/python3"
ENTRY = Path(__file__).resolve().parents[2] / "bin/auth-turn"
SHELLS = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "nu",
        "auth-turn",
        "python3",
        "ksh",
        "mksh",
        "ash",
        "csh",
        "tcsh",
        "xonsh",
        "elvish",
        "pwsh",
    }
)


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

    Safe to run from the gate: the gate exits at once for -G."""
    try:
        done = subprocess.run(
            [SSH, "-G", *argv[1:]],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except OSError, subprocess.TimeoutExpired:
        return {}
    if done.returncode != 0:
        return {}
    resolved: dict[str, str] = {}
    for line in done.stdout.splitlines():
        key, _, value = line.partition(" ")
        resolved.setdefault(key.lower(), value)
    return resolved


def label_for(resolved: Mapping[str, str], fallback: str) -> str:
    user, host = resolved.get("user"), resolved.get("hostname")
    return f"{user}@{host}" if user and host else fallback


def control_master_alive(resolved: Mapping[str, str]) -> bool:
    """True when this ssh will be a mux client of a live master: it never authenticates."""
    path = resolved.get("controlpath", "none")
    if path in ("", "none") or resolved.get("controlmaster", "false") in (
        "true",
        "ask",
    ):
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


PROBE_CAP = 10.0  # seconds; ssh's own ConnectTimeout when shorter


def probe_timeout(resolved: Mapping[str, str]) -> float:
    """The ssh's ConnectTimeout, so the probe gives up only where ssh itself would; at most the cap."""
    try:
        configured = float(resolved.get("connecttimeout", ""))
    except ValueError:
        return PROBE_CAP
    return min(configured, PROBE_CAP) if configured > 0 else PROBE_CAP


def server_unreachable(resolved: Mapping[str, str]) -> bool:
    """True only when a direct TCP connect to the ssh server's port fails within its timeout.

    An ssh that cannot reach its server never touches the key, so it must not hold the queue (and
    show "SSH connection pending") while it times out. The probe waits as long as the ssh's own
    ConnectTimeout (at most PROBE_CAP), under one deadline for name lookup and every address. A
    ProxyCommand or ProxyJump route cannot be probed from here, and a missing or malformed host or
    port proves nothing: all count as reachable, as before the probe existed. A host that comes up
    between the probe and ssh's own connect logs in without a turn; that window is accepted.
    """
    if (
        resolved.get("proxycommand", "none") != "none"
        or resolved.get("proxyjump", "none") != "none"
    ):
        return False
    host, port_text = resolved.get("hostname", ""), resolved.get("port", "")
    if not host or not port_text.isdigit() or not 0 < int(port_text) < 65536:
        return False
    port, timeout = int(port_text), probe_timeout(resolved)
    outcome: list[str] = []

    def attempt() -> None:
        try:
            socket.create_connection((host, port), timeout=timeout).close()
        except ValueError:  # UnicodeError from a malformed name: proves nothing
            outcome.append("malformed")
        except OSError:
            outcome.append("failed")
        else:
            outcome.append("answered")

    prober = threading.Thread(target=attempt, name="ssh-gate-probe", daemon=True)
    prober.start()
    prober.join(timeout)
    return outcome in (
        [],
        ["failed"],
    )  # nothing yet at the deadline counts as unreachable


def ancestor_holds_turn(tl: TurnList, ssh: procs.Proc) -> bool:
    """ProxyJump's inner `ssh -W` is a child of the outer ssh, which already has the turn."""
    return any(
        p.comm == "ssh" and tl.find_pid(p.pid, p.start) is not None
        for p in procs.ancestors(ssh.ppid)
    )


def _spawn_watchdog(seq: int, ssh: procs.Proc) -> None:
    subprocess.Popen(
        [PYTHON, "-I", str(ENTRY), "watchdog", str(seq), str(ssh.pid), str(ssh.start)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def _stop_ssh(pid: int, start: int) -> None:
    if procs.alive(pid, start):  # the pid may have been reused while we waited
        os.kill(pid, signal.SIGTERM)


def _log(seq: int, ssh: procs.Proc, label: str) -> None:
    log = settings.gate_log()  # test mode only
    if log is not None:
        with log.open("a") as fh:
            fh.write(f"register {seq} {ssh.pid} {label}\n")


def _wait(
    tl: TurnList, seq: int, label: str, turn_timeout: float
) -> tuple[str, Verdict | None]:
    """Wait for the turn (the shared loop); the outcome and the last verdict for the limit."""
    return waiting.wait_for_turn(
        tl,
        seq,
        timeout=turn_timeout,
        line=lambda v: notices.gate_line(label, v),
        ready=ready,
        wait_turn=wait_turn,
    )


def _refuse_batch_mode(
    ssh: procs.Proc, resolved: Mapping[str, str], fallback_label: str
) -> None:
    """Stop an SSH that cannot present its security-key prompt."""
    label = label_for(resolved, fallback_label)
    print(
        f"auth-turn: refusing a BatchMode ssh to {label}: it cannot prompt, "
        "open the connection with plain ssh first",
        file=sys.stderr,
    )
    _stop_ssh(ssh.pid, ssh.start)


def _unsafe_batch_mode(ssh: procs.Proc) -> bool:
    """Whether this SSH could consume terminal keystrokes instead of showing its Askpass UI."""
    if ssh.tty_nr == 0:
        return False
    known, askpass_require = procs.environ_value_current(ssh, "SSH_ASKPASS_REQUIRE")
    return known and (askpass_require or "").lower() != "force"


def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
    ssh = find_ssh(os.getpid())
    if ssh is None:
        return
    argv = procs.cmdline(ssh.pid)
    if ssh_args.short_circuit(argv) or ssh_args.excludes_security_keys(argv):
        return
    if ssh_args.explicit_batch_mode_yes(argv):
        resolved = resolve(argv)
        if control_master_alive(resolved):
            return
        if _unsafe_batch_mode(ssh):
            _refuse_batch_mode(ssh, resolved, fallback_label)
            return
    if tl.find_pid(ssh.pid, ssh.start) is not None or ancestor_holds_turn(tl, ssh):
        return
    resolved = resolve(argv)
    if resolved.get("batchmode", "").lower() == "yes":
        if control_master_alive(resolved):
            return
        if _unsafe_batch_mode(ssh):
            _refuse_batch_mode(ssh, resolved, fallback_label)
            return
    if control_master_alive(resolved) or server_unreachable(resolved):
        return
    label = label_for(resolved, fallback_label)
    who = describe(ssh.ppid)
    seq = tl.register(
        "ssh", ssh.pid, label, who, requesting_machine=socket.gethostname()
    )["seq"]
    try:
        _log(seq, ssh, label)
        me = procs.stat(os.getpid())
        token = notices.new_token()
        tl.update(
            seq, token=token, add_owner=(me.pid, me.start) if me is not None else None
        )
        outcome, last = _wait(tl, seq, label, turn_timeout)
        if outcome == "gone":
            return
        if outcome == "cancelled":
            tl.remove(seq)
            print("auth-turn: cancelled", file=sys.stderr)
            _stop_ssh(ssh.pid, ssh.start)
            return
        if outcome == "turn" and control_master_alive(resolved):
            tl.remove(
                seq
            )  # a master came up while we queued: this ssh is a mux client, no auth
            return
        if outcome == "timeout":
            entry = tl.get(seq)
            tl.remove(seq)
            if entry is not None:
                summary = notices.limit_summary(
                    entry, last or Verdict(ready=False, place=1), turn_timeout
                )
                events.event("ssh-turn-timeout", summary, f"SSH login to {label}", who)
            print(notices.gave_up_line(label, turn_timeout), file=sys.stderr)
            _stop_ssh(ssh.pid, ssh.start)
            return
        reading = keys.single_device_reading()
        if reading is not None:
            tl.update(
                seq,
                pin_retries=reading.retries,
                pin_plug=reading.plug,
                bio=reading.bio,
                uv_retries=reading.uv_retries,
            )
            if keys.check_replug(reading):
                events.event(
                    "ssh-pin-blocked",
                    "Unplug and replug the security key",
                    f"SSH {label}",
                    who,
                    detail="Three wrong PINs in a row: the key refuses PINs until it is "
                    "unplugged and plugged in again.",
                    urgency="critical",
                )
        _spawn_watchdog(seq, ssh)
    except BaseException:
        with contextlib.suppress(Exception):
            tl.remove(seq)
        raise


def ssh_gate(
    fallback_label: str,
    original_host: str,
    port: str,
    *,
    tl: TurnList | None = None,
    turn_timeout: float | None = None,
) -> int:
    """Always 1. `original_host` and `port` are first-pass values, kept for the record only."""
    del original_host, port
    with contextlib.suppress(
        BaseException
    ):  # a broken gate, even Ctrl-C, leaves ssh as it was
        _gate(
            fallback_label,
            tl or TurnList(),
            settings.seconds("turn_timeout") if turn_timeout is None else turn_timeout,
        )
    return 1

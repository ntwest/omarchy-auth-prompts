"""Implicit turns: authentication work already on the key that has no turn entry.

A live polkit helper of this user (its unit instance name ends in -<uid>.service) is a polkit
request in progress, or an orphan of a cancelled one still holding the key. A live ssh-sk-helper
of this user outside the caller's own ssh is key use by another ssh (or an orphan of a killed one).
In test mode only the test's own processes count (same runtime override in their environment), so
tests neither wait for the real desktop nor depend on it.
"""

from __future__ import annotations

import procs
import settings

POLKIT_COMMS = frozenset({"polkit-agent-he", "polkit-agent-helper-1"})  # comm is cut to 15 chars
SK_HELPER_COMM = "ssh-sk-helper"


def _counts(pid: int) -> bool:
    if not settings.test_mode():
        return True
    return procs.environ_value(pid, settings.RUNTIME_VAR) == str(settings.runtime_dir())


def polkit_helpers(table: procs.Table, uid: int) -> list[procs.Proc]:
    found: list[procs.Proc] = []
    for p in table.procs.values():
        if p.comm not in POLKIT_COMMS or p.state == "Z" or not _counts(p.pid):
            continue
        cg = procs.cgroup(p.pid)
        if "polkit-agent-helper@" in cg and cg.endswith(".service"):
            if cg.endswith(f"-{uid}.service"):
                found.append(p)
        else:
            found.append(p)  # cannot tell whose: count it
    return found


def sk_helpers(table: procs.Table, uid: int, exclude: set[int]) -> list[procs.Proc]:
    return [p for p in table.procs.values()
            if p.comm == SK_HELPER_COMM and p.state != "Z" and p.pid not in exclude
            and procs.uid(p.pid) == uid and _counts(p.pid)]


def for_ssh(uid: int, ssh_pid: int) -> bool:
    """Something else is on the key: a polkit helper, or an ssh-sk-helper outside this ssh."""
    table = procs.scan()
    return bool(polkit_helpers(table, uid)) or bool(sk_helpers(table, uid, table.descendants(ssh_pid)))


def for_pkexec(uid: int) -> bool:
    return bool(sk_helpers(procs.scan(), uid, set()))

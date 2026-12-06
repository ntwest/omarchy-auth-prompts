"""The root PAM waiter: run by pam_exec just before the modules that ask the user in
/etc/pam.d/polkit-1 (pam_u2f, or Omarchy's clamshell gate and pam_fprintd, with or without pam_u2f
before or after them),
it holds them back while the polkit request's companion says "waiting", and obeys it. It decides
nothing.

RUNS AS ROOT IN EVERY POLKIT AUTHENTICATION. pam_exec returns PAM_SUCCESS only for a clean exit 0,
and the line is `auth [success=N default=ignore] pam_exec.so quiet quiet_log <waiter>`, N the
number of lines of the known shape below it (SHAPES), so:

  exit 0  skip those N lines (every module that asks the user); the stack goes on to the direct
          pam_unix fallback, or Asus's checked system-auth include, which retains its normal
          faillock, pam_systemd_home and pam_unix path. Reached from ONE line in
          main(), and only after
          decide() has seen the same answer twice: this helper's entry is cancelled or a tombstone,
          or this helper is not the newest one of its entry (an orphan), and exactly one entry
          lists it.
  exit 1  the stack runs as it would without us: the entry says "turn" (and no `cancel_requested`:
          a turn the companion is cancelling is waited on until the cancel is marked, then
          skipped), or any fallback, and every
          exception or return path. Missing, crashing or killed (SIGALRM keeps its default action,
          no handler) ends as PAM_SYSTEM_ERR, which `default=ignore` also treats as "go on".

Skipping those lines can only lead to a password prompt; it never grants anything.

It reads: /proc/self/cgroup (the agent's uid from the helper's unit name, which systemd sets from
the socket peer, not PAM_USER), the PAM file (exactly one line of ours, followed directly by a known
shape and checked password fallback: waiter_shape),
/proc/<pid>/stat, the user's runtime directory through directory fds (owner and mode 0700
checked, no symlinks; entries must be regular single-link files of the user, at most 4 KiB, at
most 256 names), and for the safety check /proc/locks, /proc/*/fd and sysfs. It writes nothing,
signals nothing and opens no device. It imports only the standard library and fido_locks, and is
installed root-owned with them under /usr/local/lib/omarchy-auth-prompts/ (install.py --system).
"""

from __future__ import annotations

import contextlib
import itertools
import json
import math
import os
import re
import signal
import stat as stat_mod
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, NoReturn, cast

import fido_locks

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

WAITER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
MARK = "auth-turn-pam"  # any line naming it that is not exactly one of our lines is an edited copy
# Omarchy's clamshell gate (omarchy-setup-security-fingerprint, migration 1784818437): directly above
# pam_fprintd, it skips the reader while the lid is shut.
GATE = "/usr/bin/omarchy-hw-laptop-closed"
GATE_LINE = f"auth      [success=1 default=ignore] pam_exec.so quiet {GATE}"
_SKIP = re.compile(r"^\[success=([1-9]) default=ignore\]$")
# auth-turn-trial: the live pamtester check (a root-made PAM service and transient unit only).
SERVICES = frozenset({"polkit-1", "auth-turn-trial"})
MAX_ENTRIES = 256
MAX_BYTES = 4096
_ENTRY_NAME = re.compile(r"^[0-9]{1,12}\.json$")
_UNIT = re.compile(
    r"^(?P<prefix>polkit-agent-helper|auth-turn-trial)@(?P<nr>\d+)-(?:\d+-)?(?P<peer>\d+)(?:_\d+)?-"
    r"(?P<uid>\d+)\.service$"
)

type Verdict = Literal["none", "wait", "turn", "skip", "release"]
type Shape = Literal[
    "fingerprint+fido2",
    "fido2+fingerprint",
    "fingerprint",
    "fido2",
    "fido2+system-auth",
]
type PamFields = tuple[str, str, str, list[str]]


class Refused(Exception):
    """The runtime directory or an entry is not what a companion writes: fall back."""


@dataclass(frozen=True)
class Config:
    proc: str = "/proc"
    run_user: str = "/run/user"
    pam_dir: str = "/etc/pam.d"
    service: str = "polkit-1"
    sys_hidraw: str = "/sys/class/hidraw"
    dev: str = "/dev"
    parent: int = 0  # 0: os.getppid(), the polkit helper
    poll: float = 0.1
    claim_wait: float = 2.0  # not listed by then: go on
    safety_max: float = (
        2.0  # a root-only lock-free opener delays the release this long at most
    )
    first_alarm: int = 90  # before the entry's deadline is known
    max_alarm: int = 600
    log: bool = True

    @classmethod
    def real(cls) -> Config:
        service = os.environ.get("PAM_SERVICE", "polkit-1")
        return cls(service=service if service in SERVICES else "polkit-1")


@dataclass(frozen=True)
class HelperUnit:
    nr: int  # the helper socket's connection counter
    peer: int  # the agent (our Quickshell)
    uid: int  # the agent's uid


@dataclass(frozen=True)
class Seen:
    """The part of a polkit entry the waiter reads (unknown fields are ignored)."""

    pid: int
    pid_start: int
    state: str
    cancelled: bool
    deadline: float
    helpers: tuple[tuple[int, int, int], ...]
    cancel_requested: bool = (
        False  # the companion is cancelling: `turn` is not the turn yet
    )


def parse_helper_unit(
    cgroup_text: str, prefix: str = "polkit-agent-helper"
) -> HelperUnit | None:
    """polkit-agent-helper@<n>-[<socket cookie>-]<peer pid>[_<pidfd id>]-<uid>.service from a
    /proc/<pid>/cgroup text (systemd 261 writes the long form, older ones the short one). The
    pamtester trial runs in a transient auth-turn-trial@... unit named the same way."""
    for line in cgroup_text.splitlines():
        leaf = line.rsplit("/", 1)[-1].strip()
        m = _UNIT.match(leaf)
        if m and m["prefix"] == prefix:
            return HelperUnit(nr=int(m["nr"]), peer=int(m["peer"]), uid=int(m["uid"]))
    return None


def pam_fields(line: str) -> PamFields | None:
    """(type, control, module, arguments) of one PAM line; None for blanks and comments."""
    text = line.split("#", 1)[0].strip()
    if not text:
        return None
    tokens = text.split()
    if len(tokens) < 3:
        return None
    if tokens[1].startswith("["):
        end = next((i for i in range(1, len(tokens)) if tokens[i].endswith("]")), None)
        if end is None or end + 1 >= len(tokens):
            return None
        control = " ".join(tokens[1 : end + 1])
        rest = tokens[end + 1 :]
    else:
        control = tokens[1]
        rest = tokens[2:]
    return tokens[0], control, rest[0], rest[1:]


def waiter_line(skip: int) -> str:
    """Our line: on exit 0 PAM skips the next `skip` lines."""
    return f"auth      [success={skip} default=ignore]  pam_exec.so quiet quiet_log {WAITER}"


WAITER_LINE = waiter_line(1)  # the FIDO2-only shape


def waiter_skip(line: str) -> int | None:
    """N of one of our lines (`[success=N default=ignore]`, otherwise exactly WAITER_LINE); None for
    any other line."""
    f = pam_fields(line)
    if f is None or (f[0], f[2], f[3]) != (
        "auth",
        "pam_exec.so",
        ["quiet", "quiet_log", WAITER],
    ):
        return None
    m = _SKIP.match(f[1])
    return int(m[1]) if m else None


def is_waiter_line(line: str) -> bool:
    return waiter_skip(line) is not None


def module(line: str) -> str:
    """The module of an auth line ("pam_u2f.so"), "" for anything else."""
    f = pam_fields(line)
    return (
        f[2].rsplit("/", 1)[-1] if f is not None and f[0] in ("auth", "-auth") else ""
    )


def names_gate(line: str) -> bool:
    return GATE in line.split("#", 1)[0]


def asks_user(line: str) -> bool:
    """A line that asks the user or uses the key: the clamshell gate, pam_fprintd or pam_u2f, any control."""
    return names_gate(line) or module(line) in ("pam_fprintd.so", "pam_u2f.so")


def has_jump(line: str) -> bool:
    """An auth line whose bracket control jumps (`success=N`, `default=done`, ...): PAM may skip lines."""
    f = pam_fields(line)
    if f is None or f[0] not in ("auth", "-auth") or not f[1].startswith("["):
        return False
    values = [t.partition("=")[2] for t in f[1].strip("[]").split()]
    return any(v.isdigit() or v == "done" for v in values)


def has_continuation(text: str) -> bool:
    """Whether an active line ends in a backslash: Linux-PAM joins it with the next one, which no
    line-by-line rule here models. As Linux-PAM does, the `#` comment is cut off first: `x \\ # y`
    continues, `x # y \\` does not."""
    return any(
        line.split("#", 1)[0].rstrip().endswith("\\") for line in stack_lines(text)
    )


def is_u2f_line(line: str) -> bool:
    return module(line) == "pam_u2f.so"


def is_u2f_shape_line(line: str) -> bool:
    """pam_u2f as a shape line: `auth sufficient` only (Omarchy's control). A `required` or
    `requisite` pam_u2f is a factor the waiter's skip must never jump over: no known shape."""
    f = pam_fields(line)
    return f is not None and f[:2] == ("auth", "sufficient") and is_u2f_line(line)


def is_gate_line(line: str) -> bool:
    return pam_fields(line) == pam_fields(GATE_LINE)


def is_fprintd_line(line: str) -> bool:
    f = pam_fields(line)
    return (
        f is not None
        and f[:2] == ("auth", "sufficient")
        and module(line) == "pam_fprintd.so"
    )


def is_unix_line(line: str) -> bool:
    f = pam_fields(line)
    return f is not None and f[0] == "auth" and module(line) == "pam_unix.so"


def is_system_auth_include(line: str) -> bool:
    """Exactly Asus's auth fallback. Other includes are unbounded, so they are never a shape."""
    return pam_fields(line) == ("auth", "include", "system-auth", [])


_SYSTEM_AUTH: tuple[PamFields, ...] = (
    (
        "auth",
        "required",
        "pam_faillock.so",
        ["preauth", "silent", "deny=10", "unlock_time=120"],
    ),
    ("-auth", "[success=2 default=ignore]", "pam_systemd_home.so", []),
    ("auth", "[success=1 default=bad]", "pam_unix.so", ["try_first_pass", "nullok"]),
    (
        "auth",
        "[default=die]",
        "pam_faillock.so",
        ["authfail", "deny=10", "unlock_time=120"],
    ),
    ("auth", "optional", "pam_permit.so", []),
    ("auth", "required", "pam_env.so", []),
    ("auth", "required", "pam_faillock.so", ["authsucc"]),
)


def is_system_auth(text: str | None) -> bool:
    """Whether system-auth has the exact Asus auth fallback sequence.

    The non-auth groups are intentionally not part of polkit authentication. The `-auth`
    pam_systemd_home line is still an auth entry and therefore must be present in its observed
    position. An unreadable or altered include is not safe to hide behind.
    """
    if text is None or has_continuation(text):
        return False
    entries: list[PamFields] = []
    for line in stack_lines(text):
        fields = pam_fields(line)
        if fields is None:
            return False
        if fields[0] in ("auth", "-auth"):
            entries.append(fields)
    return entries == list(_SYSTEM_AUTH)


# The known shapes of the lines that ask the user, longest first. Our line's N is the shape's length.
# "fido2+fingerprint" is what Omarchy's scripts write when FIDO2 is set up after the reader (its
# `sed 1i` puts pam_u2f on top); the gate's own jump then still skips only pam_fprintd.
SHAPES: dict[Shape, tuple[Callable[[str], bool], ...]] = {
    "fingerprint+fido2": (is_gate_line, is_fprintd_line, is_u2f_shape_line),
    "fido2+fingerprint": (is_u2f_shape_line, is_gate_line, is_fprintd_line),
    "fingerprint": (is_gate_line, is_fprintd_line),
    "fido2": (is_u2f_shape_line,),
    "fido2+system-auth": (is_u2f_shape_line,),
}


def stack_lines(text: str) -> list[str]:
    """Every line PAM may act on: only blanks and comments are dropped. A line pam_fields cannot
    parse (`@include x`, a truncated rule) stays: Linux-PAM includes it or makes it a failing rule."""
    return [line for line in text.splitlines() if line.split("#", 1)[0].strip()]


def shape_at(
    lines: Sequence[str], start: int, system_auth: str | None = None
) -> Shape | None:
    """The known shape at ``start``, followed by its checked password fallback."""
    for name, parts in SHAPES.items():
        end = start + len(parts)
        if end >= len(lines) or not all(
            match(lines[start + i]) for i, match in enumerate(parts)
        ):
            continue
        if name == "fido2+system-auth":
            if is_system_auth_include(lines[end]) and is_system_auth(system_auth):
                return name
        elif is_unix_line(lines[end]):
            return name
    return None


def waiter_shape(text: str, system_auth: str | None = None) -> Shape | None:
    """THE PAM rule, shared by this waiter, the installer (pam_edit.analyse) and may_hide: exactly one
    line is ours, no other line names auth-turn-pam, the lines PAM may act on right below ours are a
    known shape followed directly by pam_unix or the checked exact system-auth include, and our N
    is that shape's length. So exit 0 skips exactly the modules that ask the user and lands on the
    password fallback. None for anything else (another module in between, a second copy, an
    unrecognised include or its contents, a different N): the waiter then falls back."""
    lines = stack_lines(text)
    ours = [i for i, line in enumerate(lines) if is_waiter_line(line)]
    if (
        len(ours) != 1
        or any(MARK in line and not is_waiter_line(line) for line in lines)
        or has_continuation(text)
    ):
        return None
    shape = shape_at(lines, ours[0] + 1, system_auth)
    if shape is None or waiter_skip(lines[ours[0]]) != len(SHAPES[shape]):
        return None
    # Every line that asks the user is inside the matched shape: none above, none below.
    return (
        shape if sum(asks_user(line) for line in lines) == len(SHAPES[shape]) else None
    )


def _read_text(path: str, limit: int = 65536) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        data = os.read(fd, limit + 1)
        return None if len(data) > limit else data.decode(errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _start(proc: str, pid: int) -> int | None:
    """Start time (clock ticks) of a live, non-zombie process."""
    raw = _read_text(f"{proc}/{pid}/stat")
    if raw is None or ")" not in raw:
        return None
    fields = raw[raw.rindex(")") + 2 :].split()
    try:
        return None if fields[0] == "Z" else int(fields[19])
    except IndexError, ValueError:
        return None


def _uid(proc: str, pid: int) -> int | None:
    for line in (_read_text(f"{proc}/{pid}/status") or "").splitlines():
        if line.startswith("Uid:"):
            with contextlib.suppress(IndexError, ValueError):
                return int(line.split()[1])
    return None


def parse_entry(data: bytes) -> Seen | None:
    try:
        d: object = json.loads(data)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    e = cast("dict[str, object]", d)
    if e.get("v") != 2 or e.get("kind") != "polkit":
        return None
    pid, start, state, cancelled, deadline, helpers = (
        e.get("pid"),
        e.get("pid_start"),
        e.get("state"),
        e.get("cancelled"),
        e.get("deadline"),
        e.get("helpers"),
    )
    if (
        type(pid) is not int
        or type(start) is not int
        or not isinstance(state, str)
        or type(cancelled) is not bool
    ):
        return None
    if type(deadline) not in (int, float) or not isinstance(helpers, list):
        return None
    requested = e.get("cancel_requested", False)
    if type(requested) is not bool:
        return None
    found: list[tuple[int, int, int]] = []
    for h in cast("list[object]", helpers):
        if not isinstance(h, list):
            return None
        items = cast("list[object]", h)
        if len(items) != 3 or not all(type(x) is int for x in items):
            return None
        found.append(
            (cast("int", items[0]), cast("int", items[1]), cast("int", items[2]))
        )
    return Seen(
        pid=pid,
        pid_start=start,
        state=state,
        cancelled=cancelled,
        deadline=float(cast("float", deadline)),
        helpers=tuple(found),
        cancel_requested=requested,
    )


def open_turns(cfg: Config, uid: int) -> int | None:
    """An fd on <run_user>/<uid>/omarchy-auth-prompts/turns, both levels owned by `uid`, mode 0700,
    no symlinks. None while it does not exist yet; Refused when it is wrong."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        user = os.open(f"{cfg.run_user}/{uid}", flags)
    except OSError:
        return None
    fd = user
    try:
        for name in ("omarchy-auth-prompts", "turns"):
            try:
                nxt = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                return None
            except OSError as e:
                raise Refused(name) from e
            if fd != user:
                os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            if (
                not stat_mod.S_ISDIR(st.st_mode)
                or st.st_uid != uid
                or stat_mod.S_IMODE(st.st_mode) != 0o700
            ):
                raise Refused(name)
        turns, fd = fd, user  # handed to the caller: not closed below
        return turns
    finally:
        if fd != user:  # every path but the return: the intermediate level too
            os.close(fd)
        os.close(user)


def read_entries(turns_fd: int, uid: int) -> list[Seen]:
    """The polkit entries in the turns directory, read relative to its fd."""
    with os.scandir(turns_fd) as it:
        names = [
            d.name for d in itertools.islice(it, MAX_ENTRIES + 1)
        ]  # never the whole listing
    if len(names) > MAX_ENTRIES:
        raise Refused("too many names")
    found: list[Seen] = []
    for name in names:
        if not _ENTRY_NAME.match(name):
            continue
        try:
            fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=turns_fd,
            )
        except FileNotFoundError:
            continue  # replaced or removed between the listing and the open
        except OSError as e:
            raise Refused(name) from e
        try:
            st = os.fstat(fd)
            if (
                not stat_mod.S_ISREG(st.st_mode)
                or st.st_uid != uid
                or st.st_nlink != 1
                or st.st_size > MAX_BYTES
            ):
                raise Refused(name)
            data = os.read(fd, MAX_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_BYTES:
            raise Refused(name)
        entry = parse_entry(data)
        if entry is not None:
            found.append(entry)
    return found


def current_key(helper: tuple[int, int, int]) -> tuple[int, int]:
    """The one rule for "the request's current helper", shared with the companion's claiming
    (turns.TurnList.claim_helpers): the newest by (start ticks, connection counter), so a restart
    of the helper socket (its counter back to 0) does not make the current helper an orphan."""
    return helper[1], helper[2]


def judge(
    entries: Sequence[Seen], me: tuple[int, int], proc: str
) -> tuple[Verdict, Seen | None]:
    mine = [
        e for e in entries if any((pid, start) == me for pid, start, _ in e.helpers)
    ]
    if not mine:
        return "none", None
    if len(mine) > 1:
        return "release", None
    e = mine[0]
    if e.cancelled or e.state == "done":
        return "skip", e
    newest = max(e.helpers, key=current_key)
    if (newest[0], newest[1]) != me:
        return "skip", e  # an orphan: a wrong password or identity switch left it
    if _start(proc, e.pid) != e.pid_start:
        return "release", e  # the companion died without a tombstone
    if e.state == "turn" and not e.cancel_requested:
        return "turn", e
    return "wait", e  # waiting, or a turn being cancelled: the mark decides


def alarm_seconds(cfg: Config, deadline: float, now: float) -> int:
    """alarm(deadline - now + 15), at least 1 s and at most `max_alarm`. alarm() counts relative
    time, so a later wall-clock jump does not move it; it is armed again only when the entry's
    deadline changes."""
    return min(cfg.max_alarm, max(1, math.ceil(deadline - now + 15)))


def _set_alarm(cfg: Config, deadline: float) -> None:
    signal.alarm(alarm_seconds(cfg, deadline, time.time()))


def safety_check(cfg: Config, uid: int, skip: set[int]) -> None:
    """Root sees every process; the user's companion sees only the user's. A lock-free opener of
    the key that the user cannot see (another uid) delays the release by at most safety_max."""
    end = time.monotonic() + cfg.safety_max
    while time.monotonic() < end:
        nodes, _ = fido_locks.fido_nodes()
        if not nodes:
            return
        locking = {(pid, path) for pid, path, _ in fido_locks.parse_locks(nodes)}
        found, _ = fido_locks.openers(nodes, skip, locking)
        if not [
            o for o in found if not o["locked"] and _uid(cfg.proc, o["pid"]) != uid
        ]:
            return
        time.sleep(cfg.poll)


def _log(cfg: Config, message: str) -> None:
    if not cfg.log:
        return
    with contextlib.suppress(Exception):
        import syslog

        syslog.openlog("auth-turn-pam", 0, syslog.LOG_AUTHPRIV)
        syslog.syslog(syslog.LOG_INFO, message)
        syslog.closelog()


def decide(cfg: Config) -> bool:
    """True only when the lines that ask the user must be skipped (seen twice); False goes on."""
    signal.alarm(cfg.first_alarm)
    fido_locks.PROC, fido_locks.LOCKS_PATH = cfg.proc, f"{cfg.proc}/locks"
    fido_locks.SYSFS_HIDRAW, fido_locks.DEV_DIR = cfg.sys_hidraw, cfg.dev
    pam = _read_text(f"{cfg.pam_dir}/{cfg.service}") or ""
    system_auth = _read_text(f"{cfg.pam_dir}/system-auth")
    if waiter_shape(pam, system_auth) is None:
        _log(cfg, "the lines below ours are not a known shape: not waiting")
        return False
    prefix = (
        "auth-turn-trial" if cfg.service == "auth-turn-trial" else "polkit-agent-helper"
    )
    unit = parse_helper_unit(_read_text(f"{cfg.proc}/self/cgroup") or "", prefix)
    if unit is None:
        _log(cfg, "not in a polkit helper unit: not waiting")
        return False
    parent = cfg.parent or os.getppid()
    start = _start(cfg.proc, parent)
    if start is None:
        return False
    me = (parent, start)
    began = time.monotonic()
    turns_fd: int | None = None
    seen = False
    armed_for: float | None = None
    try:
        while True:
            if turns_fd is None:
                turns_fd = open_turns(cfg, unit.uid)
            entries = read_entries(turns_fd, unit.uid) if turns_fd is not None else []
            verdict, entry = judge(entries, me, cfg.proc)
            if verdict == "none" and seen and turns_fd is not None:
                verdict, entry = judge(read_entries(turns_fd, unit.uid), me, cfg.proc)
                if verdict == "none":
                    _log(cfg, "entry vanished: not skipping")
                    return False
            if entry is not None:
                seen = True
                if entry.deadline != armed_for:
                    armed_for = entry.deadline
                    _set_alarm(cfg, entry.deadline)
            if verdict == "skip" and turns_fd is not None:
                again, _ = judge(read_entries(turns_fd, unit.uid), me, cfg.proc)
                if again == "skip":
                    _log(
                        cfg,
                        "request cancelled or superseded: skipping the modules that ask the user",
                    )
                    return True
            elif verdict == "turn":
                safety_check(cfg, unit.uid, {os.getpid(), parent})
                return False
            elif verdict == "release":
                _log(cfg, "ambiguous entry or companion gone: not skipping")
                return False
            elif verdict == "none" and time.monotonic() - began >= cfg.claim_wait:
                _log(cfg, "no entry lists this helper: not skipping")
                return False
            time.sleep(cfg.poll)
    except Refused as e:
        _log(cfg, f"runtime directory refused ({e}): not skipping")
        return False
    finally:
        if turns_fd is not None:
            os.close(turns_fd)


def main(cfg: Config | None = None) -> NoReturn:
    try:
        if decide(cfg or Config.real()):
            os._exit(0)  # the only exit 0: skip the modules that ask the user
    except BaseException:  # every failure, signal exception or exit request goes on
        pass
    os._exit(1)

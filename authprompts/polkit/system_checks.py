"""Read-only facts about the machine that decide whether a polkit card may hide, and whether
install.py --system may install: the patched Quickshell (installed AND running), the socket-
activated helper and its sandbox (the waiter must see /run/user and its own cgroup), the PAM file.
"""

from __future__ import annotations

import os
import re
import stat as stat_mod
import subprocess
import tomllib
from pathlib import Path
from typing import Literal, cast

import pam_edit

from authprompts.base import procs, settings
from authprompts.turns import busy

# Quickshell builds carrying the local polkit queue fix (handoffs/2026-10-05-quickshell-polkit-
# queue-patch.md). The next official release replaces it on a normal update: cards then stop hiding.
# 0.3.1-1.1: v0.3.1 + the queue patch.
# 0.3.1-1.4: upstream master 11ca60b + the queue and flow-order patch (0001) + the cancellation-
#            handler patch (0002).
# 0.3.2-1.1: upstream v0.3.2 (4f508be) + 0001 and 0002 rebased + the session-lock patch (0003).
# 0.3.2.r7.g2b4501a-3.1, -8.1, -16.1: Omarchy's package (upstream 2b4501a) + the same 0001 and 0002,
#            from quickshell-arch ace1349 (-3.1), cdb34ff (-8.1), and 43bbf38 (-16.1). 0003 is
#            dropped there: upstream since 18c95fa, which is an ancestor of 2b4501a.
PATCHED_QUICKSHELL = frozenset(
    {
        "0.3.1-1.1",
        "0.3.1-1.4",
        "0.3.2-1.1",
        "0.3.2.r7.g2b4501a-3.1",
        "0.3.2.r7.g2b4501a-8.1",
        "0.3.2.r7.g2b4501a-16.1",
    }
)
_QS_DIR = re.compile(r"^quickshell-(\d[^/]*)$")


def quickshell_version(local: Path | None = None) -> str | None:
    """The installed quickshell's version, from pacman's local database (no subprocess)."""
    root = local if local is not None else settings.file("pacman-local")
    try:
        for d in sorted(root.iterdir()):
            m = _QS_DIR.match(d.name)
            if m and (d / "desc").is_file():
                return m.group(1)
    except OSError:
        return None
    return None


def quickshell_patched(local: Path | None = None) -> bool:
    return quickshell_version(local) in PATCHED_QUICKSHELL


def quickshell_install_time(local: Path | None = None) -> int | None:
    """%INSTALLDATE% (epoch seconds) of the installed quickshell package."""
    root = local if local is not None else settings.file("pacman-local")
    version = quickshell_version(local)
    if version is None:
        return None
    try:
        lines = (root / f"quickshell-{version}" / "desc").read_text().splitlines()
        return int(lines[lines.index("%INSTALLDATE%") + 1])
    except OSError, ValueError, IndexError:
        return None


def process_start_time(pid: int) -> float | None:
    """When a process started, in epoch seconds (boot time plus its start ticks)."""
    p = procs.stat(pid)
    try:
        btime = next(
            int(line.split()[1])
            for line in (Path(procs.PROC) / "stat").read_text().splitlines()
            if line.startswith("btime ")
        )
    except OSError, StopIteration, ValueError, IndexError:
        return None
    return None if p is None else btime + p.start / os.sysconf("SC_CLK_TCK")


START_TOLERANCE = 2.0


def agent_problem(agent: int, local: Path | None = None) -> str:
    """Why the running Quickshell `agent` may not be the patched build ("" when it is): the
    installed package must be on the allowlist, the agent started after that package was
    installed, and its binary not replaced since (/proc/<pid>/exe "… (deleted)")."""
    if not quickshell_patched(local):
        return f"Quickshell {quickshell_version(local) or '?'} is not the patched build"
    installed = quickshell_install_time(local)
    started = process_start_time(agent)
    # /proc/stat's btime is truncated to whole seconds (and moves if the clock is stepped): allow 2 s.
    # The safe direction does not depend on it: a replaced binary reads "(deleted)" below.
    if installed is None or started is None or started + START_TOLERANCE < installed:
        return "the running Quickshell started before the patched build was installed: restart the shell"
    try:
        exe = str((Path(procs.PROC) / str(agent) / "exe").readlink())
    except OSError:
        return "cannot read the running Quickshell's binary"
    if exe.endswith(" (deleted)"):
        return "the running Quickshell's binary was replaced: restart the shell"
    return ""


def quickshell_agents() -> list[int]:
    """This user's running Quickshell processes (the polkit agent is one of them)."""
    me = os.getuid()
    return sorted(
        p.pid
        for p in procs.scan().procs.values()
        if p.comm == "quickshell"
        and p.state != "Z"
        and procs.uid(p.pid) == me
        and busy.counts(p.pid)
    )


SANDBOX_WANTED: dict[str, frozenset[str]] = {
    "ProtectHome": frozenset(
        {"read-only", "no"}
    ),  # /run/user readable (pam-u2f's drop-in)
    "ProtectControlGroups": frozenset(
        {"yes", "no"}
    ),  # no cgroup namespace: the unit name shows
    "ProtectProc": frozenset({"default"}),  # every /proc/<pid> visible to root
}


def helper_sandbox_problems() -> list[str]:
    """What in the polkit helper unit's effective sandbox would blind the root waiter (it then falls
    back on every request: safe, but the queue silently stops working)."""
    tool = settings.tool("systemctl")
    if tool is None:
        return ["cannot read the polkit helper unit (no systemctl)"]
    try:
        done = subprocess.run(
            [
                tool,
                "show",
                "polkit-agent-helper@0-0-0-0.service",
                *(f"-p{k}" for k in SANDBOX_WANTED),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except OSError, subprocess.TimeoutExpired:
        return ["cannot read the polkit helper unit"]
    values: dict[str, str] = {}
    for line in done.stdout.splitlines():
        key, _, value = line.partition("=")
        values[key] = value
    return [
        f"polkit helper unit: {k}={values.get(k, '?')} (needs {' or '.join(sorted(v))}; "
        "pam-u2f's drop-in polkit-agent-helper@.service.d/pam-u2f.conf sets ProtectHome=read-only)"
        for k, v in SANDBOX_WANTED.items()
        if values.get(k) not in v
    ]


def _polkit_setting(key: str, allowed: tuple[str, ...]) -> str:
    """[polkit] `key` in the user's own ~/.config/omarchy/shell.toml: one of `allowed`, or "" (unset
    or anything else: the file is left as it is)."""
    try:
        data = tomllib.loads((Path.home() / ".config/omarchy/shell.toml").read_text())
    except OSError, ValueError:
        return ""
    polkit: object = data.get("polkit")
    value = (
        cast("dict[str, object]", polkit).get(key) if isinstance(polkit, dict) else None
    )
    return value if isinstance(value, str) and value in allowed else ""


def auth_order_setting() -> str:
    """[polkit] auth-order (spec v2.4): "key-first", "finger-first", or ""."""
    return _polkit_setting("auth-order", ("key-first", "finger-first"))


def security_key_pin_setting() -> str:
    """[polkit] security-key-pin (spec v2.5): "required", "off", or ""."""
    return _polkit_setting("security-key-pin", ("required", "off"))


def approval_verification_setting(path: Path) -> Literal["pin", "touch"]:
    """[privilege] approval in the target shell file. Only the exact string touch selects touch.

    This is not security_key_pin_setting. A missing file, a bad file, or any other value means
    the target still requires a PIN plus touch.
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return "pin"
    privilege = data.get("privilege")
    if not isinstance(privilege, dict):
        return "pin"
    value = cast("dict[str, object]", privilege).get("approval")
    return "touch" if value == "touch" else "pin"


def pam_text() -> str:
    try:
        return settings.file("pam-polkit").read_text(errors="replace")
    except OSError:
        return ""


def system_auth_text() -> str | None:
    """The password fallback that polkit-1 includes on Asus, or None when it cannot be read."""
    try:
        return (
            settings.file("pam-polkit")
            .with_name("system-auth")
            .read_text(errors="replace")
        )
    except OSError:
        return None


def helper_setuid() -> bool | None:
    """The polkit helper binary has the setuid bit (a polkit without socket activation)."""
    try:
        mode = settings.file("polkit-helper").stat().st_mode
    except OSError:
        return None
    return bool(mode & stat_mod.S_ISUID)


def helper_socket_active() -> bool:
    tool = settings.tool("systemctl")
    if tool is None:
        return False
    try:
        done = subprocess.run(
            [tool, "is-active", "polkit-agent-helper.socket"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except OSError, subprocess.TimeoutExpired:
        return False
    return done.stdout.strip() == "active"


def may_hide(
    text: str | None = None,
    local: Path | None = None,
    agent: int | None = None,
    system_auth: str | None = None,
) -> tuple[bool, str]:
    """Whether a polkit card may stay hidden while its request waits: the waiter is installed right
    above a known shape (pam_waiter.waiter_shape), nothing else in the file asks the user, a pam_u2f
    has `cue` (PAM speaks before the key blinks, and the card shows), no module that talks to the
    user (nor the clamshell gate, nor an included stack) runs before our line, Quickshell is the
    patched build and the running agent is that build, and the helper's sandbox lets the waiter see
    the turn list. The reason when not. (The companion also needs its helper claimed and its waiter
    running.)"""
    state = pam_edit.analyse(
        pam_text() if text is None else text,
        system_auth_text() if system_auth is None else system_auth,
    )
    if state.shape is None:
        return False, "the PAM waiter is not installed"
    if problems := pam_edit.shape_problems(state, state.shape):
        return False, problems[0]
    if state.talker_first:
        return False, (
            "a module that talks to the user (pam_fprintd, pam_u2f), the clamshell gate or an "
            "included stack runs before our line"
        )
    problem = (
        agent_problem(agent, local)
        if agent is not None
        else (
            ""
            if quickshell_patched(local)
            else f"Quickshell {quickshell_version(local) or '?'} is not the patched build"
        )
    )
    if problem:
        return False, problem
    sandbox = helper_sandbox_problems()
    if sandbox:
        return False, sandbox[0]
    return True, ""

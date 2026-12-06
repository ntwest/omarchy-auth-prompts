"""C2: the user-side driver of the root PAM waiter (`install.py ... --system`).

Plans, checks and runs the one pkexec-queued that installs or removes the root half; the root half
itself is lib/system_apply.py and its file list is not changed from here. Imports install_core.
"""

from __future__ import annotations

import difflib
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import pam_edit
import system_apply

from authprompts.base import procs, settings
from authprompts.install.install_core import (
    PYTHON,
    InstallError,
    Layout,
    active_release,
)
from authprompts.polkit import system_checks
from authprompts.turns import busy

if TYPE_CHECKING:
    from collections.abc import Callable

SYSTEM_TARGET = (
    system_apply.TARGET
)  # the one list of system files is system_apply.FILES (F14)
EMERGENCY = f"sudo /usr/bin/python3 -I /{SYSTEM_TARGET}/lib/system_apply.py uninstall"
C1_SUBCOMMANDS = frozenset({"ssh-gate", "watchdog", "wait"})


def system_half_installed() -> bool:
    """The root half (install.py --system) is installed: its root-owned directory exists."""
    target = settings.file("system-root") / SYSTEM_TARGET
    return target.exists() or target.is_symlink()


def has_companion(release: Path) -> bool:
    """A release with C2's polkit companion and waiter (what the root half talks to). A release from
    before the package layout keeps the companion in lib/."""
    companion = (release / "authprompts/polkit/polkit_session.py").is_file() or (
        release / "lib/polkit_session.py"
    ).is_file()
    return companion and (release / "bin/auth-turn-pam").is_file()


def system_half_text() -> str:
    return (
        f"the root PAM waiter is installed (/{SYSTEM_TARGET} and a line in /etc/pam.d/polkit-1); "
        "remove it first with:\n    install.py uninstall --system\n  and if polkit itself fails:\n"
        f"    {EMERGENCY}"
    )


def auth_turn_processes() -> list[str]:
    """Running auth-turn gates, watchdogs and waits: a C1 one ignores polkit entries, and any of
    them may hold an entry across the change (in test mode only the test's own processes count)."""
    found: list[str] = []
    for p in procs.scan().procs.values():
        argv = procs.cmdline(p.pid)
        at = next((i for i, a in enumerate(argv[:3]) if a.endswith("/auth-turn")), None)
        if at is None or p.state == "Z" or not busy.counts(p.pid):
            continue
        if at + 1 < len(argv) and argv[at + 1] in C1_SUBCOMMANDS:
            found.append(f"auth-turn {argv[at + 1]} (pid {p.pid})")
    return found


def refuse_while_auth_turn_runs() -> None:
    running = auth_turn_processes()
    if running:
        raise InstallError(
            f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}"
        )


def agent_problems() -> list[str]:
    agents = system_checks.quickshell_agents()
    if not agents:
        return ["no running Quickshell (the polkit agent) found"]
    return [
        f"Quickshell pid {a}: {why}"
        for a in agents
        if (why := system_checks.agent_problem(a))
    ]


def system_problems(lay: Layout) -> list[str]:
    found: list[str] = []
    release = active_release(lay)
    if release is None or not has_companion(release):
        found.append(
            "install the user side first (install.py install), then restart the shell"
        )
    if not system_checks.helper_socket_active():
        found.append(
            "polkit-agent-helper.socket is not active: polkit runs its helper setuid here"
        )
    if system_checks.helper_setuid() is not False:
        found.append(
            "the polkit helper is setuid (or missing): the waiter needs the socket-activated helper"
        )
    found += system_checks.helper_sandbox_problems()
    if not system_checks.quickshell_patched():
        found.append(
            f"Quickshell {system_checks.quickshell_version() or '?'} is not the patched build "
            f"({', '.join(sorted(system_checks.PATCHED_QUICKSHELL))})"
        )
    else:
        found += agent_problems()
    if (why := system_apply.pam_file_problem(settings.file("pam-polkit"))) is not None:
        found.append(f"/etc/pam.d/polkit-1: {why}")
    found += [
        f"/etc/pam.d/polkit-1: {p}"
        for p in pam_edit.install_problems(
            pam_edit.analyse(system_checks.pam_text(), system_checks.system_auth_text())
        )
    ]
    running = auth_turn_processes()
    if running:
        found.append(
            f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}"
        )
    return found


def _root_step(applier: Path, args: list[str], out: Callable[[str], None]) -> None:
    """Run `applier` (a release's or the root-owned system_apply.py) as root, one pkexec-queued."""
    tool = settings.tool("pkexec-queued")
    if tool is None:
        raise InstallError("test mode needs a pkexec-queued stub")
    root = settings.file("system-root")
    extra = [] if root == Path("/") else ["--root", str(root)]
    out(
        f"A polkit card for pkexec appears now ({PYTHON} -I {applier} {' '.join(args)}): approve it "
        "to change /etc/pam.d/polkit-1."
    )
    done = subprocess.run(
        [tool, PYTHON, "-I", str(applier), *args, *extra], check=False
    )
    if done.returncode != 0:
        raise InstallError(
            f"the root step failed (exit {done.returncode}); see its lines above"
        )


def _applier(lay: Layout, release: Path) -> Path:
    """The root-owned copy when one is installed (a reinstall runs what root already trusts), else the
    release's (a first install trusts the user's release)."""
    root = settings.file("system-root")
    if (root / SYSTEM_TARGET / "lib/system_apply.py").is_file():
        return (
            Path("/") / SYSTEM_TARGET / "lib/system_apply.py"
            if root == Path("/")
            else root / SYSTEM_TARGET / "lib/system_apply.py"
        )
    return release / "lib/system_apply.py"


def system_trial(
    *, home: Path | None = None, out: Callable[[str], None] = print
) -> None:
    lay = Layout(home or Path.home())
    found = system_problems(lay)
    if found:
        raise InstallError("--trial refused:\n  " + "\n  ".join(found))
    release = active_release(lay)
    assert release is not None
    _root_step(_applier(lay, release), ["trial", "--release", str(release)], out)


# What each polkit action allows, in the plan the user approves (final review 2 M-7).
ACTION_PLAN: dict[str, str] = {
    system_apply.APPLY_ACTION: (
        "lets any program of yours in the active session run {helper} as root without a "
        "password (it can only change the order or turn the PIN on)"
    ),
    system_apply.PIN_OFF_ACTION: "{helper} as root, only with an administrator's approval (turning the PIN off)",
}


def system_install(
    *,
    home: Path | None = None,
    dry_run: bool = False,
    out: Callable[[str], None] = print,
) -> None:
    lay = Layout(home or Path.home())
    found = system_problems(lay)
    if found:
        raise InstallError("--system refused:\n  " + "\n  ".join(found))
    release = active_release(lay)
    assert release is not None
    text = system_checks.pam_text()
    system_auth = system_checks.system_auth_text()
    diff = difflib.unified_diff(
        text.splitlines(keepends=True),
        pam_edit.insert(text, system_auth).splitlines(keepends=True),
        "/etc/pam.d/polkit-1",
        "/etc/pam.d/polkit-1 (new)",
    )
    out(
        "Dry run: /etc/pam.d/polkit-1 would change like this:"
        if dry_run
        else "Planned change to /etc/pam.d/polkit-1:"
    )
    for line in diff:
        out("  " + line.rstrip("\n"))
    out(
        f"and {', '.join(system_apply.FILES)} would be installed root-owned under /{SYSTEM_TARGET}/ "
        f"from {release}."
    )
    wanted = system_apply.wanted_actions(
        pam_edit.insert(text, system_auth), system_auth
    )
    if wanted:
        out("and these polkit actions (/usr/share/polkit-1/actions):")
    for action, (helper, active, _) in system_apply.ACTIONS.items():
        if action in wanted:
            out(
                f"  /{system_apply.policy_path(action)} (allow_active {active}): {ACTION_PLAN[action].format(helper=helper)}"
            )
    out(
        f"Ways back: `install.py rollback` (no polkit needed; `--force` to a release without the companion: "
        f"the waiter then finds no companion and runs pam_u2f after 2 s), `install.py uninstall --system`, "
        f"and if polkit itself fails: {EMERGENCY}"
    )
    if dry_run:
        return
    _root_step(_applier(lay, release), ["install", "--release", str(release)], out)
    if system_check(home=home, out=out) != 0:
        raise InstallError("installed, but the check found problems (above)")


def system_uninstall(
    *, home: Path | None = None, trial: bool = False, out: Callable[[str], None] = print
) -> None:
    """Prefer the root-owned copy installed with the waiter; else the active release's. Never a
    working tree's file."""
    installed = settings.file("system-root") / SYSTEM_TARGET / "lib/system_apply.py"
    release = active_release(Layout(home or Path.home()))
    if installed.is_file():
        applier = (
            Path("/") / SYSTEM_TARGET / "lib/system_apply.py"
            if settings.file("system-root") == Path("/")
            else installed
        )
    elif release is not None and (release / "lib/system_apply.py").is_file():
        applier = release / "lib/system_apply.py"
    else:
        raise InstallError(
            "no installed system_apply.py (nothing installed?); the release is gone too"
        )
    _root_step(applier, ["trial-remove" if trial else "uninstall"], out)


def system_check(
    *, home: Path | None = None, out: Callable[[str], None] = print
) -> int:
    """Report drift: the waiter files and directories against the active release, the helper's
    sandbox, the PAM line, the installed and the running Quickshell."""
    lay = Layout(home or Path.home())
    bad = 0
    root = settings.file("system-root")
    target = root / SYSTEM_TARGET
    release = active_release(lay)
    expected = {target / rel for rel in system_apply.FILES} | {target / "VERSION"}
    for d in (target, target / "bin", target / "lib"):
        try:
            st = d.stat()
        except OSError:
            continue
        if (st.st_uid != 0 and not settings.test_mode()) or st.st_mode & 0o022:
            out(f"FAIL {d}: not root-owned or writable by others")
            bad += 1
    if target.is_dir():
        known_dirs = {
            target,
            target / "bin",
            target / "lib",
            target / "bin/__pycache__",
            target / "lib/__pycache__",
        }
        stems = {Path(rel).stem for rel in system_apply.FILES if rel.endswith(".py")}
        for path in sorted(target.rglob("*")):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                out(f"FAIL {path}: not installed by install.py --system")
                bad += 1
            elif path.is_dir():
                if path not in known_dirs:
                    out(f"FAIL {path}: unexpected directory")
                    bad += 1
            elif path.parent.name == "__pycache__":
                stem = path.name.split(".cpython-", 1)[0]
                if not (
                    path.name.endswith(".pyc")
                    and ".cpython-" in path.name
                    and stem in stems
                ):
                    out(f"FAIL {path}: not installed by install.py --system")
                    bad += 1
            elif path not in expected:
                out(f"FAIL {path}: not installed by install.py --system")
                bad += 1
    if (root / system_apply.TRIAL).exists():
        out(
            f"warn {root / system_apply.TRIAL}: the trial service is present "
            "(install.py uninstall --system --trial, or a full uninstall, removes it)"
        )
    for rel, (src, _mode) in system_apply.FILES.items():
        path = target / rel
        try:
            st = path.stat()
            same = (
                release is not None
                and path.read_bytes() == (release / src).read_bytes()
            )
        except OSError:
            out(f"FAIL {path}: missing")
            bad += 1
            continue
        owner_ok = st.st_uid == 0 or settings.test_mode()
        writable = bool(st.st_mode & 0o022)
        if not same or not owner_ok or writable:
            why = (
                "differs from the active release: run install.py install --system (it asks for root) "
                "to replace it"
                if not same
                else "not root-owned or writable by others"
            )
            out(f"FAIL {path}: {why}")
            bad += 1
        else:
            out(f"ok   {path}")
    for problem in system_checks.helper_sandbox_problems():
        out(f"FAIL {problem}")
        bad += 1
    state = pam_edit.analyse(system_checks.pam_text(), system_checks.system_auth_text())
    problems = (
        pam_edit.shape_problems(state, state.shape) if state.shape is not None else []
    )
    if state.shape is not None and state.shape == state.planned and not problems:
        out(f"ok   /etc/pam.d/polkit-1: {pam_edit.describe(state.shape)}")
    else:
        out(
            "FAIL /etc/pam.d/polkit-1: our line is missing or not directly above a known shape "
            f"({pam_edit.KNOWN}){': ' + '; '.join(problems) if problems else ''} (after an "
            "omarchy-remove-security-* or a new omarchy-setup-security-*: run install.py uninstall --system, "
            "then install --system)"
        )
        bad += 1
    if state.talker_first:
        out(
            "warn /etc/pam.d/polkit-1: a module that talks to the user, the clamshell gate or an included "
            "stack runs before our line: polkit cards never hide"
        )
    bad += _check_apply(
        root, system_checks.pam_text(), system_checks.system_auth_text(), out
    )
    if system_checks.quickshell_patched():
        out(f"ok   Quickshell {system_checks.quickshell_version()} (patched)")
        for problem in agent_problems():
            out(
                f"warn {problem}: polkit cards do not hide until the shell runs the patched build"
            )
    else:
        out(
            f"warn Quickshell {system_checks.quickshell_version() or '?'} is not the patched build: "
            "polkit cards no longer hide while they wait"
        )
    return 1 if bad else 0


def _check_apply(
    root: Path, text: str, system_auth: str | None, out: Callable[[str], None]
) -> int:
    """Spec v2.4, v2.6: each root helper's polkit action (present exactly while its helper has
    something to do in polkit-1) and the [polkit] settings against the file. The number of failures."""
    bad = 0
    wanted = system_apply.wanted_actions(text, system_auth)
    order = pam_edit.order_of(text, system_auth)
    for action in system_apply.ACTIONS:
        policy = root / system_apply.policy_path(action)
        try:
            written = policy.read_text(encoding="utf-8")
        except OSError, UnicodeDecodeError:
            written = None
        if action not in wanted:
            if written is not None:
                out(
                    f"warn {policy}: present, but its helper has nothing to change in polkit-1"
                )
        elif written == system_apply.policy_text(action):
            out(
                f"ok   {policy} (order now: {order or 'n/a'}, PIN: {pam_edit.pin_of(text, system_auth) or 'n/a'})"
            )
        else:
            out(
                f"FAIL {policy}: {'missing' if written is None else 'differs'} (install.py install --system "
                "writes it; until then the polkit plugin ignores the [polkit] settings)"
            )
            bad += 1
    setting = system_checks.auth_order_setting()
    if setting and order is not None and setting != order:
        out(
            f"warn [polkit] auth-order is {setting} but /etc/pam.d/polkit-1 is {order} (the polkit plugin "
            "applies it when no request is active)"
        )
    pin, file_pin = (
        system_checks.security_key_pin_setting(),
        pam_edit.pin_of(text, system_auth),
    )
    if pin == "required" and file_pin == "off":
        out(
            "warn [polkit] security-key-pin is required but the pam_u2f line is off (the polkit plugin "
            "applies it when no request is active)"
        )
    elif pin == "off" and file_pin == "required":
        out(
            f"warn [polkit] security-key-pin is off but the pam_u2f line requires the PIN: turning it off needs "
            f"an administrator: pkexec-queued {system_apply.PIN_OFF_HELPER}"
        )
    return bad

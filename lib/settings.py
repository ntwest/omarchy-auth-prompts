"""Paths, timings and outside tools, and the only place that reads the test-mode variables.

Test mode is on only when OMARCHY_AUTH_PROMPTS_TEST=1 **and** OMARCHY_AUTH_PROMPTS_RUNTIME is an
absolute path outside /run/user/. Only then are the overrides honoured: the runtime and state
directories, the timings, the gate's registration log, the system files read (the polkit PAM file,
pacman's database, the polkit helper, the root `install --system` writes under), and stub paths for
fido2-token, the notifier, omarchy-shell, the shell restart, systemctl and pkexec-queued. Outside
test mode a leaked variable changes nothing, so it cannot split the queue, change timings or write
to arbitrary files.

Whenever OMARCHY_AUTH_PROMPTS_TEST=1 is set at all (even with a bad runtime override), the outside
tools are used only through a stub a test names: with none, key reads return "unknown",
notifications and shell calls are skipped; system files then name a path that does not exist. A
test can never reach the real key, desktop or system files.
"""

from __future__ import annotations

import os
from pathlib import Path

TEST_VAR = "OMARCHY_AUTH_PROMPTS_TEST"
RUNTIME_VAR = "OMARCHY_AUTH_PROMPTS_RUNTIME"
STATE_VAR = "OMARCHY_AUTH_PROMPTS_STATE"
GATE_LOG_VAR = "OMARCHY_AUTH_TURN_LOG"

# name: (production path, test-mode stub variable)
TOOLS: dict[str, tuple[str, str]] = {
    "seat-session": (str(Path(__file__).resolve().parent.parent / "bin/ssh-seat-session"),
                     "OMARCHY_AUTH_PROMPTS_SEAT_SESSION"),
    "seat-agent": (str(Path(__file__).resolve().parent.parent / "ssh/seat-agent/production/run-seat-agent"),
                   "OMARCHY_AUTH_PROMPTS_SEAT_AGENT"),
    "seat-ssh-add": ("/usr/bin/ssh-add", "OMARCHY_AUTH_PROMPTS_SEAT_SSH_ADD"),
    "seat-remote": ("/home/ntw/.local/bin/ssh-seat-remote", "OMARCHY_AUTH_PROMPTS_SEAT_REMOTE"),
    "seat-ssh": ("/usr/bin/ssh", "OMARCHY_AUTH_PROMPTS_SEAT_SSH"),
    "seat-askpass": (str(Path(__file__).resolve().parent.parent / "bin/omarchy-ssh-askpass"),
                     "OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS"),
    "fido2-token": ("/usr/bin/fido2-token", "OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN"),
    "notify": ("/usr/share/omarchy/bin/omarchy-notification-send", "OMARCHY_AUTH_PROMPTS_NOTIFY"),
    "omarchy-shell": ("/usr/share/omarchy/bin/omarchy-shell", "OMARCHY_AUTH_PROMPTS_SHELL"),
    "restart-shell": ("/usr/share/omarchy/bin/omarchy-restart-shell", "OMARCHY_AUTH_PROMPTS_RESTART_SHELL"),
    "systemctl": ("/usr/bin/systemctl", "OMARCHY_AUTH_PROMPTS_SYSTEMCTL"),
    "pkexec-queued": (str(Path(__file__).resolve().parent.parent / "bin/pkexec-queued"),
                      "OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED"),
}

# name: (production seconds, test-mode override variable)
TIMINGS: dict[str, tuple[float, str]] = {
    "grace": (10.0, "OMARCHY_AUTH_TURN_GRACE"),          # no key use, no prompt: release after
    "idle": (2.0, "OMARCHY_AUTH_TURN_IDLE"),             # key used, now quiet: release after
    "cap": (600.0, "OMARCHY_AUTH_TURN_CAP"),             # absolute: release whatever the state
    "kill_cap": (180.0, "OMARCHY_AUTH_TURN_KILL_CAP"),   # key use since the first helper: kill
    "turn_timeout": (120.0, "OMARCHY_AUTH_TURN_TIMEOUT"),  # ssh waiting for a turn: stop it
    "lock_wait": (2.0, "OMARCHY_AUTH_TURN_LOCK_WAIT"),   # turns/.lock busy: fail open
    "askpass_reply": (120.0, "OMARCHY_AUTH_ASKPASS_REPLY"),  # askpass waiting for the dialog's answer
    "touch_delay": (1.0, "OMARCHY_AUTH_ASKPASS_TOUCH_DELAY"),  # touch card held back: no flash for a doomed try
    "poll": (0.1, "OMARCHY_AUTH_TURN_POLL"),             # watchdog
    "waiter_poll": (0.25, "OMARCHY_AUTH_TURN_WAITER_POLL"),  # gate and pkexec-queued waiting
    "key_scan": (0.25, "OMARCHY_AUTH_TURN_KEY_SCAN"),    # periodic key scan (an inotify open scans at once)
    "confirm_scan": (0.025, "OMARCHY_AUTH_TURN_CONFIRM_SCAN"),  # companion, still starting: scan this often
    "notice_grace": (1.5, "OMARCHY_AUTH_TURN_NOTICE_GRACE"),  # waiting this long: notification
    "polkit_limit": (60.0, "OMARCHY_AUTH_TURN_POLKIT_LIMIT"),  # polkit total waiting time: cancel
    "claim_wait": (2.0, "OMARCHY_AUTH_TURN_CLAIM_WAIT"),  # companion: no helper claimed: show the card
    "tombstone_max": (30.0, "OMARCHY_AUTH_TURN_TOMBSTONE_MAX"),  # a tombstone outlives its helpers at most this
    "cancel_ack": (1.0, "OMARCHY_AUTH_TURN_CANCEL_ACK"),  # companion: wait for the flow to end after a cancel
}

# name: (production path, test-mode override variable). In test mode without an override the path
# is a file in the test runtime that does not exist, so no test depends on the machine.
FILES: dict[str, tuple[str, str]] = {
    "pam-polkit": ("/etc/pam.d/polkit-1", "OMARCHY_AUTH_PROMPTS_PAM_FILE"),
    "pacman-local": ("/var/lib/pacman/local", "OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL"),
    "polkit-helper": ("/usr/lib/polkit-1/polkit-agent-helper-1", "OMARCHY_AUTH_PROMPTS_POLKIT_HELPER"),
    "system-root": ("/", "OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT"),
}


def test_flag() -> bool:
    return os.environ.get(TEST_VAR) == "1"


def _test_runtime() -> Path | None:
    value = os.environ.get(RUNTIME_VAR, "")
    if not value.startswith("/"):
        return None
    resolved = Path(value).resolve()
    if resolved == Path("/run/user") or resolved.is_relative_to("/run/user"):
        return None
    return Path(value)


def test_mode() -> bool:
    return test_flag() and _test_runtime() is not None


def runtime_dir() -> Path:
    override = _test_runtime() if test_flag() else None
    if override is not None:
        return override
    return Path(f"/run/user/{os.getuid()}/omarchy-auth-prompts")


def state_dir() -> Path:
    if test_mode():
        override = os.environ.get(STATE_VAR, "")
        if override.startswith("/"):
            return Path(override)
        return runtime_dir() / "state"
    return Path.home() / ".local/state/omarchy-auth-prompts"


def seconds(name: str) -> float:
    default, var = TIMINGS[name]
    if not test_mode():
        return default
    try:
        value = float(os.environ[var])
    except (KeyError, ValueError):
        return default
    return value if value > 0 else default


def tool(name: str) -> str | None:
    """The program to run for `name`, or None when it must not run (test flag without a stub)."""
    production, var = TOOLS[name]
    if not test_flag():
        return production
    stub = os.environ.get(var, "") if test_mode() else ""
    return stub if stub.startswith("/") else None


def file(name: str) -> Path:
    """A system file or directory this code reads (and, for system-root, install --system writes under)."""
    production, var = FILES[name]
    if not test_flag():
        return Path(production)
    value = os.environ.get(var, "") if test_mode() else ""
    if value.startswith("/"):
        return Path(value)
    return runtime_dir() / f"no-such-{name}"


def gate_log() -> Path | None:
    value = os.environ.get(GATE_LOG_VAR, "") if test_mode() else ""
    return Path(value) if value.startswith("/") else None


def release_version() -> str:
    """The installed release's version (its VERSION file), or "dev" when run from a checkout."""
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text().strip() or "dev"
    except OSError:
        return "dev"


def seat_roster() -> Path:
    """Explicit owner configuration; test flag can never read the owner's roster."""
    if test_flag():
        value = (
            os.environ.get("OMARCHY_AUTH_PROMPTS_SEAT_ROSTER", "")
            if test_mode()
            else ""
        )
        return (
            Path(value)
            if value.startswith("/")
            else runtime_dir() / "no-such-seat-roster"
        )
    config = os.environ.get("XDG_CONFIG_HOME", "")
    root = Path(config) if config.startswith("/") else Path.home() / ".config"
    return root / "omarchy-auth-prompts/ssh-seats.json"

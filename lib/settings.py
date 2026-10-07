"""Paths, timings and outside tools, and the only place that reads the test-mode variables.

Test mode is on only when OMARCHY_AUTH_PROMPTS_TEST=1 **and** OMARCHY_AUTH_PROMPTS_RUNTIME is an
absolute path outside /run/user/. Only then are the overrides honoured: the runtime and state
directories, the timings, the gate's registration log, and stub paths for fido2-token, the
notifier, omarchy-shell and the shell restart. Outside test mode a leaked variable changes nothing,
so it cannot split the queue, change timings or write to arbitrary files.

Whenever OMARCHY_AUTH_PROMPTS_TEST=1 is set at all (even with a bad runtime override), the outside
tools are used only through a stub a test names: with none, key reads return "unknown",
notifications and shell calls are skipped. A test can never reach the real key or desktop.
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
    "fido2-token": ("/usr/bin/fido2-token", "OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN"),
    "notify": ("/usr/share/omarchy/bin/omarchy-notification-send", "OMARCHY_AUTH_PROMPTS_NOTIFY"),
    "omarchy-shell": ("/usr/share/omarchy/bin/omarchy-shell", "OMARCHY_AUTH_PROMPTS_SHELL"),
    "restart-shell": ("/usr/share/omarchy/bin/omarchy-restart-shell", "OMARCHY_AUTH_PROMPTS_RESTART_SHELL"),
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


def gate_log() -> Path | None:
    value = os.environ.get(GATE_LOG_VAR, "") if test_mode() else ""
    return Path(value) if value.startswith("/") else None


def release_version() -> str:
    """The installed release's version (its VERSION file), or "dev" when run from a checkout."""
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text().strip() or "dev"
    except OSError:
        return "dev"

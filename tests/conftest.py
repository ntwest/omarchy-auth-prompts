"""Shared fixtures: test mode for every test, a fake /sys, /dev and /proc tree, script loaders."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, is_dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator
    from types import ModuleType

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DIALOG = REPO / "polkit-dialog"
LIB = REPO / "lib"
sys.path[:0] = [str(LIB), str(DIALOG), str(REPO), str(REPO / "tools")]

import fido_locks  # noqa: E402

from authprompts.base import procs  # noqa: E402

FIDO_DESCRIPTOR = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
KEYBOARD_DESCRIPTOR = bytes([0x05, 0x01, 0x09, 0x06])

# Every variable settings.py reads in test mode; cleared before each test so a stub or a timing
# from the developer's shell never leaks in.
TEST_VARS = (
    "OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN",
    "OMARCHY_AUTH_PROMPTS_NOTIFY",
    "OMARCHY_AUTH_PROMPTS_SHELL",
    "OMARCHY_AUTH_PROMPTS_RESTART_SHELL",
    "OMARCHY_AUTH_TURN_LOG",
    "OMARCHY_AUTH_TURN_GRACE",
    "OMARCHY_AUTH_TURN_IDLE",
    "OMARCHY_AUTH_TURN_CAP",
    "OMARCHY_AUTH_TURN_KILL_CAP",
    "OMARCHY_AUTH_TURN_TIMEOUT",
    "OMARCHY_AUTH_TURN_LOCK_WAIT",
    "OMARCHY_AUTH_TURN_POLL",
    "OMARCHY_AUTH_TURN_WAITER_POLL",
    "OMARCHY_AUTH_ASKPASS_REPLY",
    "OMARCHY_AUTH_ASKPASS_TOUCH_DELAY",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "NOTIFY_SOCKET",
    "OMARCHY_AUTH_PROMPTS_SYSTEMCTL",
    "OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED",
    "OMARCHY_AUTH_TURN_KEY_SCAN",
    "OMARCHY_AUTH_TURN_NOTICE_GRACE",
    "OMARCHY_AUTH_TURN_POLKIT_LIMIT",
    "OMARCHY_AUTH_TURN_CLAIM_WAIT",
    "OMARCHY_AUTH_TURN_TOMBSTONE_MAX",
    "OMARCHY_AUTH_TURN_CANCEL_ACK",
    "OMARCHY_AUTH_PROMPTS_PAM_FILE",
    "OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL",
    "OMARCHY_AUTH_PROMPTS_POLKIT_HELPER",
    "OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT",
)


@pytest.fixture
def host_tmp_path(tmp_path: Path) -> Iterator[Path]:
    """Use /tmp for tests that need short socket paths or host filesystem behavior."""
    if not os.environ.get("AUTH_PROMPTS_TEST_SCRATCH"):
        yield tmp_path
        return
    with tempfile.TemporaryDirectory(prefix="x.", dir="/tmp") as directory:
        path = Path(directory)
        (path / ".nobackup").touch()
        yield path


@pytest.fixture(autouse=True)
def isolated_test_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Test mode with a private runtime, state dir and HOME: no real key, desktop or queue."""
    for name in TEST_VARS:
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_TEST", "1")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", str(tmp_path / "rt"))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_STATE", str(tmp_path / "state"))
    return tmp_path


FIXTURE_AUTH_CARD = (
    b'import QtQuick\nItem { property string fixture: "installer-mechanics" }\n'
)


@pytest.fixture(autouse=True)
def fallback_auth_card(
    request: pytest.FixtureRequest,
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Installer tests need card bytes, but the card lives in auth-cards. Where nothing was selected
    (no --auth-card, no active release to carry from) hand the installer a small stand-in card.
    Mark a test no_default_card to see the real "no card" refusal."""
    if "no_default_card" in request.keywords:
        return
    import install

    directory = tmp_path_factory.mktemp("fixture-card")
    card = directory / "AuthCard.qml"
    card.write_bytes(FIXTURE_AUTH_CARD)
    real = install.selected_auth_card

    def selected(lay: install.Layout, auth_card: Path | None) -> Path:
        try:
            return real(lay, auth_card)
        except install.InstallError as exc:
            if install.NO_AUTH_CARD_MESSAGE not in str(exc):
                raise
            return card

    monkeypatch.setattr(install, "selected_auth_card", selected)


# The last commit with the flat lib/ layout. Upgrade and rollback tests install a release built
# from it, by that tree's own install.py, exactly as the owner's machines did.
FLAT_LAYOUT_COMMIT = "03a7039"


@pytest.fixture(scope="session")
def flat_checkout(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A checkout of FLAT_LAYOUT_COMMIT (shared objects, no network), to build a flat-lib release."""
    known = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "-e", f"{FLAT_LAYOUT_COMMIT}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    if known.returncode != 0:
        pytest.skip(
            f"commit {FLAT_LAYOUT_COMMIT} (the flat lib/ layout) is not in this clone"
        )
    where = tmp_path_factory.mktemp("flat") / "checkout"
    subprocess.run(
        ["git", "clone", "-q", "--shared", "--no-checkout", str(REPO), str(where)],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(where), "checkout", "-q", FLAT_LAYOUT_COMMIT], check=True
    )
    return where


def install_flat_release(checkout: Path, home: Path, tmp_path: Path) -> str:
    """Run the flat checkout's own `install.py install` (test mode, this HOME); the version it made."""
    card = tmp_path / "flat-card/AuthCard.qml"
    card.parent.mkdir()
    card.write_bytes(FIXTURE_AUTH_CARD)
    done = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            str(checkout / "install.py"),
            "install",
            "--no-restart",
            "--auth-card",
            str(card),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert (checkout / "lib/turns.py").is_file()
    return (home / ".local/share/omarchy-auth-prompts/current").read_text().strip()


def load_script(name: str) -> ModuleType:
    """Import a hyphenated script from polkit-dialog/ as a module."""
    path = DIALOG / name
    spec = importlib.util.spec_from_file_location(
        name.removesuffix(".py").replace("-", "_"), path
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@dataclass
class FakeSystem:
    root: Path

    @property
    def sys_hidraw(self) -> Path:
        return self.root / "sys/class/hidraw"

    @property
    def dev(self) -> Path:
        return self.root / "dev"

    @property
    def proc(self) -> Path:
        return self.root / "proc"

    def hidraw(
        self, name: str, descriptor: bytes, usb: tuple[int, int] | None = None
    ) -> Path:
        """A /dev/hidrawN stand-in (a regular file) and its sysfs report descriptor.

        `usb` = (busnum, devnum) of the USB device above it; devnum changes on a replug."""
        desc = self.sys_hidraw / name / "device/report_descriptor"
        desc.parent.mkdir(parents=True, exist_ok=True)
        desc.write_bytes(descriptor)
        if usb is not None:
            (self.sys_hidraw / name / "busnum").write_text(f"{usb[0]}\n")
            (self.sys_hidraw / name / "devnum").write_text(f"{usb[1]}\n")
        node = self.dev / name
        node.parent.mkdir(parents=True, exist_ok=True)
        node.touch()
        return node

    def lock_key(self, node: Path) -> str:
        """The MAJOR:MINOR:INODE field /proc/locks would print for this file."""
        st = node.stat()
        return f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"

    def process(
        self,
        pid: int,
        comm: str,
        fds: dict[str, Path | str] | None = None,
        start_ticks: int = 100,
        ppid: int = 1,
        state: str = "S",
        uid: int = 1000,
        cgroup: str = "0::/user.slice",
        wchan: str = "0",
        tty_nr: int = 0,
        argv: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        d = self.proc / str(pid)
        (d / "fd").mkdir(parents=True, exist_ok=True)
        (d / "comm").write_text(comm[:15] + "\n")
        # Field 22 (starttime) is index 19 after the ")" that ends the command name.
        rest = (
            [state, str(ppid), "0", "0", str(tty_nr)]
            + ["0"] * 14
            + [str(start_ticks)]
            + ["0"] * 10
        )
        (d / "stat").write_text(f"{pid} ({comm[:15]}) " + " ".join(rest) + "\n")
        (d / "status").write_text(
            f"Name:\t{comm[:15]}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        )
        (d / "cgroup").write_text(cgroup + "\n")
        (d / "wchan").write_text(wchan)
        (d / "cmdline").write_bytes(
            b"\0".join(a.encode() for a in (argv or [comm])) + b"\0"
        )
        (d / "environ").write_bytes(
            b"".join(f"{k}={v}".encode() + b"\0" for k, v in (env or {}).items())
        )
        for fd, target in (fds or {}).items():
            (d / "fd" / fd).symlink_to(target)


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeSystem:
    system = FakeSystem(tmp_path)
    system.sys_hidraw.mkdir(parents=True)
    system.dev.mkdir(parents=True)
    system.proc.mkdir(parents=True)
    monkeypatch.setattr(fido_locks, "SYSFS_HIDRAW", str(system.sys_hidraw))
    monkeypatch.setattr(fido_locks, "DEV_DIR", str(system.dev))
    monkeypatch.setattr(fido_locks, "PROC", str(system.proc))
    monkeypatch.setattr(fido_locks, "LOCKS_PATH", str(system.proc / "locks"))
    (system.proc / "locks").write_text("")
    monkeypatch.setattr(procs, "PROC", str(system.proc))
    return system


HELPER_UNIT_CAT = """# /usr/lib/systemd/system/polkit-agent-helper@.service
[Unit]
Description=Authorization Manager Agent Helper

[Service]
Type=oneshot
DeviceAllow=/dev/null rw
DevicePolicy=strict
ExecStart=/usr/lib/polkit-1/polkit-agent-helper-1 --socket-activated
SuccessExitStatus=2
StandardInput=socket
StandardOutput=socket
StandardError=journal
LimitMEMLOCK=0
MemoryDenyWriteExecute=yes
NoNewPrivileges=yes
PrivateDevices=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectControlGroups=yes
ProtectHome=yes
ProtectSystem=strict
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
UMask=0077

# /usr/lib/systemd/system/polkit-agent-helper@.service.d/pam-u2f.conf
# Relax polkit-agent sandbox permissions for accessing hardware keys
[Service]
ProtectHome=read-only
PrivateDevices=no
DeviceAllow=/dev/urandom r
DeviceAllow=char-hidraw rw
"""


def systemctl_stub(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    active: bool = True,
    protect_home: str = "read-only",
) -> Path:
    """A systemctl for tests: is-active for the helper socket, show for the helper's sandbox,
    cat for its unit and drop-ins. Never the real one."""
    cat = tmp_path / "systemctl-cat.txt"
    cat.write_text(HELPER_UNIT_CAT)
    script = tmp_path / "systemctl"
    script.write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        f"  is-active) echo {'active' if active else 'inactive'} ;;\n"
        f'  show) printf "ProtectControlGroups=yes\\nProtectHome={protect_home}\\nProtectProc=default\\n" ;;\n'
        f"  cat) cat {cat} ;;\n"
        "esac\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEMCTL", str(script))
    return script


# ---- the root PAM waiter, run in a child exactly as pam_exec sees it ------------------------------
# Every test run of the waiter goes through run_waiter_child: the waiter reads no environment for
# paths, so its Config comes from the test, and syslog is a trap (exit 99) so a run that would log
# to the real journal fails the test that made it. Executing bin/auth-turn-pam directly would run
# Config.real(): the real /etc/pam.d and the real journal (tests/test_pam_waiter.py guards this).
SYSLOG_TRAP_EXIT = 99
WAITER_CHILD = (
    "import json, os, runpy, sys, syslog\n"
    "def _trap(*_a, **_k):\n"
    f"    os._exit({SYSLOG_TRAP_EXIT})\n"
    "syslog.openlog = syslog.syslog = _trap\n"
    "sys.path[:0] = json.loads(sys.argv[1])\n"
    "import pam_waiter as w\n"
    "_cfg = w.Config(**json.loads(sys.argv[2]))\n"
    "_launcher = sys.argv[3]\n"
    "{extra}\n"
    "if _launcher:\n"
    "    _real = w.main\n"
    "    w.main = lambda cfg=None: _real(_cfg)\n"
    "    runpy.run_path(_launcher, run_name='__main__')\n"
    "else:\n"
    "    w.main(_cfg)\n"
)


def waiter_child_argv(
    cfg: object,
    *,
    paths: list[Path] | None = None,
    launcher: Path | None = None,
    extra: str = "",
) -> list[str]:
    """The argv of a waiter child: `cfg` is a pam_waiter.Config (asdict-able), `paths` go in front
    of sys.path (the repo root, lib/ and polkit-dialog/ by default, or an installed copy's lib), and
    `launcher` (a bin/auth-turn-pam) is run with its main() bound to `cfg`."""
    assert is_dataclass(cfg)
    assert not isinstance(cfg, type)
    fields = asdict(cfg)
    assert not str(fields["pam_dir"]).startswith("/etc"), (
        "a test waiter never reads the real /etc/pam.d"
    )
    dirs = [str(p) for p in (paths if paths is not None else [REPO, LIB, DIALOG])]
    return [
        "/usr/bin/python3",
        "-I",
        "-c",
        WAITER_CHILD.replace("{extra}", extra),
        json.dumps(dirs),
        json.dumps(fields),
        str(launcher or ""),
    ]


def run_waiter_child(
    cfg: object,
    *,
    paths: list[Path] | None = None,
    launcher: Path | None = None,
    extra: str = "",
    env: dict[str, str] | None = None,
    timeout: float = 10,
) -> int:
    """The waiter's exit status as pam_exec sees it: the exit code, or -signal. `env` is added to
    the child's environment (pam_exec sets PAM_USER, PAM_SERVICE, ...)."""
    done = subprocess.run(
        waiter_child_argv(cfg, paths=paths, launcher=launcher, extra=extra),
        capture_output=True,
        timeout=timeout,
        check=False,
        env=None if env is None else {**os.environ, **env},
    )
    return done.returncode


# ---- /etc/pam.d/polkit-1 as Omarchy writes it (spec v2.2) ------------------------------------
# Built the way /usr/share/omarchy/bin/omarchy-setup-security-fido2 and -fingerprint (and migration
# 1784818437.sh) build it: a fresh file from the script's heredoc when there is none, else its sed
# edits on the file that is there, in the order the user ran them.
OMARCHY_GATE = "auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed"
OMARCHY_FPRINTD = "auth      sufficient pam_fprintd.so"
OMARCHY_U2F = "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2"
# C3's optional polkit PIN, and the same options in other orders and spacing: only `cue` is required.
U2F_WITH_OPTIONS = (
    "auth      sufficient pam_u2f.so cue pinverification=1 authfile=/etc/fido2/fido2",
    "auth sufficient pam_u2f.so authfile=/etc/fido2/fido2 pinverification=1 cue",
    "auth\tsufficient\t/usr/lib/security/pam_u2f.so  debug cue  pinverification=1  authfile=/etc/fido2/fido2",
)
OMARCHY_REST = (
    "auth      required pam_unix.so\n\naccount   required pam_unix.so\npassword  required pam_unix.so\n"
    "session   required pam_unix.so\n"
)


def omarchy_setup_fido2(text: str | None) -> str:
    """setup_pam_config of omarchy-setup-security-fido2 (polkit part): `sed -i '1i <u2f>'`."""
    if text is None:
        return f"{OMARCHY_U2F}\n{OMARCHY_REST}"
    return text if "pam_u2f.so" in text else f"{OMARCHY_U2F}\n{text}"


def omarchy_setup_fingerprint(text: str | None) -> str:
    """setup_pam_config of omarchy-setup-security-fingerprint (polkit part): `sed -i '1i <fprintd>'`,
    then the gate inserted before every pam_fprintd line (as the migration does for old setups)."""
    if text is None:
        return f"{OMARCHY_GATE}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}"
    if "pam_fprintd.so" not in text:
        text = f"{OMARCHY_FPRINTD}\n{text}"
    if "omarchy-hw-laptop-closed" not in text:
        text = "".join(
            f"{OMARCHY_GATE}\n{line}" if "pam_fprintd.so" in line else line
            for line in text.splitlines(keepends=True)
        )
    return text


FIDO2_ONLY = omarchy_setup_fido2(None)
FINGERPRINT_ONLY = omarchy_setup_fingerprint(None)
FINGERPRINT_AND_FIDO2 = omarchy_setup_fingerprint(
    FIDO2_ONLY
)  # FIDO2 first, then the reader
# The other order puts pam_u2f above the gate: a known shape of its own ("fido2+fingerprint").
FIDO2_AFTER_FINGERPRINT = omarchy_setup_fido2(FINGERPRINT_ONLY)
# A fingerprint setup from before the migration added the gate: pam_fprintd alone on top.
FINGERPRINT_BEFORE_GATE = f"{OMARCHY_FPRINTD}\n{FIDO2_ONLY}"

# Asus's observed polkit-1 and system-auth fallback. The ignored systemd-home entry is an auth
# stack entry, between faillock preauth and pam_unix, so it remains in this raw fixture even though
# the password fallback is reached through the one-line system-auth include.
ASUS_POLKIT = """#%PAM-1.0

auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam
auth [success=die default=ignore] pam_exec.so quiet quiet_log /usr/local/lib/remote-approval/approve-pam --was-refused
auth       sufficient   pam_u2f.so cue authfile=/etc/fido2/fido2 origin=pam://omarchy-asus-l203m appid=pam://omarchy-asus-l203m
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    include      system-auth
"""
ASUS_SYSTEM_AUTH = """#%PAM-1.0

auth       required                    pam_faillock.so preauth silent deny=10 unlock_time=120
-auth      [success=2 default=ignore] pam_systemd_home.so
auth       [success=1 default=bad]     pam_unix.so try_first_pass nullok
auth       [default=die]               pam_faillock.so authfail deny=10 unlock_time=120
auth       optional                    pam_permit.so
auth       required                    pam_env.so
auth       required                    pam_faillock.so authsucc

account    required                    pam_unix.so
-account   [success=2 default=ignore] pam_systemd_home.so
account    optional                    pam_permit.so

password   required                    pam_unix.so try_first_pass nullok
-password  [success=2 default=ignore] pam_systemd_home.so
password   optional                    pam_permit.so

session    required                    pam_limits.so
session    required                    pam_unix.so
-session   optional                    pam_systemd_home.so
session    optional                    pam_permit.so
"""


def pam_lands_on(text: str, line: str, status: int) -> str:
    """Linux-PAM's next entry of the auth stack after `line` (only `auth`/`-auth` lines are entries of
    it; blanks and comments are not): its `[success=N default=ignore]` jumps over the next N entries
    when the module returns PAM_SUCCESS (pam_exec: exit 0), and `default=ignore` goes on to the next
    one for anything else. The module of the entry it lands on, or "bad jump" when the jump runs past
    the end of the auth stack (PAM would fail the stack)."""
    import re

    import pam_waiter

    entries = [
        x
        for x in pam_waiter.stack_lines(text)
        if (f := pam_waiter.pam_fields(x)) is not None and f[0] in ("auth", "-auth")
    ]
    fields = pam_waiter.pam_fields(line)
    assert fields is not None
    jump = re.fullmatch(r"\[success=(\d+) default=ignore\]", fields[1])
    assert jump is not None
    at = entries.index(line) + 1 + (int(jump[1]) if status == 0 else 0)
    if at >= len(entries):
        return "bad jump"
    landing = pam_waiter.pam_fields(entries[at])
    assert landing is not None
    return landing[2].rsplit("/", 1)[-1]

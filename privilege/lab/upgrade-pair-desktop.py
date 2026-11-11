"""Observe the real paired guest desktop and expose normal operator-driven CLI keys."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import select
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from typing import TypeGuard

_HOME = Path("/home/ntw")
_DROP = _HOME / ".local/state/omarchy-privilege-lab-pair/desktop-entry"
_READY = Path("/run/omarchy-privilege-lab-pair-desktop")
_HELPER = Path("/usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-desktop.py")
_SHELL = "/usr/share/omarchy/bin/omarchy-shell"
_WM = "wayland-wm@hyprland.desktop.service"
_ASKPASS = "/home/ntw/.local/bin/omarchy-ssh-askpass"
_TOKEN = Path("/usr/local/libexec/omarchy-privilege-lab-software-token/bin/passless")
_TOKEN_SHA = "6c10ebf182ecafdc0e4bff775d58d1402718e37a89bf2673b7ee8e96a93de0bb"
_TOKEN_STATE = _HOME / ".local/state/omarchy-privilege-lab-software-token"
_TOKEN_RUNTIME = Path("/run/omarchy-privilege-lab-software-token")
_TOKEN_CONTROL = Path("/run/omarchy-privilege-lab-pair-token")
_TOKEN_UNIT = "omarchy-privilege-lab-pair-token.service"
_LIMIT = 65536
_FIELDS = ("Id", "Name", "User", "Class", "Type", "Seat", "Remote", "Active", "State")
_BASE = {
    "PATH": "/home/ntw/.local/bin:/usr/share/omarchy/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "HOME": str(_HOME),
    "USER": "ntw",
    "LOGNAME": "ntw",
}


class DesktopError(ValueError):
    """Actual guest state cannot establish the required desktop observation."""


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


@dataclass(frozen=True)
class Observation:
    session: str
    hyprland_pid: int
    quickshell_pid: int
    environment: dict[str, str]


def _canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _read(path: Path, *, uid: int, limit: int = _LIMIT) -> bytes:
    if not path.is_absolute() or any(p.is_symlink() for p in path.parents):
        raise DesktopError("unsafe desktop file parent")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != uid
            or before.st_nlink != 1
            or before.st_mode & 0o022
        ):
            raise DesktopError("unsafe desktop file metadata")
        raw = os.read(fd, limit + 1)
        after = os.fstat(fd)
        if len(raw) > limit or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise DesktopError("desktop file changed or exceeded bound")
        return raw
    finally:
        os.close(fd)


def _write_new(path: Path, raw: bytes, *, uid: int, mode: int) -> None:
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, mode
    )
    try:
        os.fchown(fd, uid, uid)
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)


def _command(
    argv: tuple[str, ...],
    *,
    environment: Mapping[str, str] | None = None,
    user: bool = False,
    timeout: float = 5,
) -> bytes:
    prefix = (
        ("/usr/bin/setpriv", "--reuid=1000", "--regid=1000", "--init-groups", "--")
        if user and os.geteuid() == 0
        else ()
    )
    result = subprocess.run(
        (*prefix, *argv),
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=dict(
            environment
            or {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        ),
        timeout=timeout,
    )
    if len(result.stdout) > _LIMIT or len(result.stderr) > _LIMIT:
        raise DesktopError("desktop command output exceeded bound")
    return result.stdout


def select_session(records: list[dict[str, str]]) -> str:
    selected = [
        r["Id"]
        for r in records
        if all(
            r.get(k) == v
            for k, v in {
                "Name": "ntw",
                "User": "1000",
                "Class": "user",
                "Type": "wayland",
                "Seat": "seat0",
                "Remote": "no",
                "Active": "yes",
                "State": "active",
            }.items()
        )
        and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", r.get("Id", ""))
    ]
    if len(records) > 32 or len(selected) != 1:
        raise DesktopError("actual local active Wayland session is not unique")
    return selected[0]


def _sessions() -> str:
    ids = [
        line.split()[0]
        for line in _command(
            ("/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager")
        )
        .decode()
        .splitlines()
        if line.strip()
    ]
    if len(ids) > 32:
        raise DesktopError("session enumeration exceeded bound")
    records: list[dict[str, str]] = []
    for sid in ids:
        if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", sid) is None:
            raise DesktopError("invalid actual session identifier")
        raw = _command(
            (
                "/usr/bin/loginctl",
                "show-session",
                sid,
                *("--property=" + field for field in _FIELDS),
            )
        )
        pairs = [line.split("=", 1) for line in raw.decode().splitlines()]
        if any(len(p) != 2 for p in pairs):
            raise DesktopError("invalid loginctl output")
        record = {p[0]: p[1] for p in pairs}
        if len(record) != len(pairs):
            raise DesktopError("duplicate loginctl field")
        records.append(record)
    return select_session(records)


def process_environment(raw: bytes, session: str) -> dict[str, str]:
    observed: dict[str, str] = {}
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        key, sep, value = entry.decode().partition("=")
        if not sep or key in observed:
            raise DesktopError("invalid or duplicate process environment")
        observed[key] = value
    if (
        observed.get("XDG_SESSION_ID") != session
        or observed.get("XDG_RUNTIME_DIR") != "/run/user/1000"
        or re.fullmatch(r"wayland-[0-9]+", observed.get("WAYLAND_DISPLAY", "")) is None
        or re.fullmatch(r":[0-9]+(?:\.[0-9]+)?", observed.get("DISPLAY", "")) is None
        or re.fullmatch(
            r"[A-Za-z0-9_.-]{1,200}", observed.get("HYPRLAND_INSTANCE_SIGNATURE", "")
        )
        is None
    ):
        raise DesktopError("actual process display/session environment differs")
    if "SSH_ASKPASS" in observed and observed["SSH_ASKPASS"] != _ASKPASS:
        raise DesktopError("actual process askpass differs from installed launcher")
    askpass = (
        {"SSH_ASKPASS": observed["SSH_ASKPASS"]} if "SSH_ASKPASS" in observed else {}
    )
    keep = (
        "XDG_SESSION_ID",
        "XDG_RUNTIME_DIR",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "HYPRLAND_INSTANCE_SIGNATURE",
    )
    return (
        _BASE
        | askpass
        | {k: observed[k] for k in keep}
        | {
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "OMARCHY_PATH": "/usr/share/omarchy",
            "XDG_SESSION_TYPE": "wayland",
        }
    )


def _pids(name: str) -> list[int]:
    raw = _command(("/usr/bin/pgrep", "-u", "1000", "-x", name))
    values = raw.decode().split()
    if (
        not values
        or len(values) > 32
        or any(not v.isdecimal() or int(v) == 0 for v in values)
    ):
        raise DesktopError("invalid or excessive actual process list")
    return [int(v) for v in values]


def _process(pid: int, executable: Path) -> Path:
    proc = Path("/proc") / str(pid)
    if proc.stat().st_uid != 1000 or (proc / "exe").resolve(
        strict=True
    ) != executable.resolve(strict=True):
        raise DesktopError("actual process owner or executable differs")
    return proc


def observe() -> Observation:
    sid = _sessions()
    base = _BASE | {
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
    }
    raw = _command(
        (
            "/usr/bin/systemctl",
            "--user",
            "show",
            _WM,
            "--property=ActiveState",
            "--property=ControlGroup",
        ),
        user=True,
        environment=base,
    ).decode()
    details = dict(line.split("=", 1) for line in raw.splitlines())
    cgroup = details.get("ControlGroup", "")
    if (
        details.get("ActiveState") != "active"
        or not cgroup.startswith("/user.slice/")
        or _WM not in cgroup
    ):
        raise DesktopError("actual UWSM compositor unit is not active")
    hypr: list[int] = []
    for pid in _pids("Hyprland"):
        proc = _process(pid, Path("/usr/bin/Hyprland"))
        if any(
            line.endswith(":" + cgroup)
            for line in _read(proc / "cgroup", uid=1000).decode().splitlines()
        ):
            hypr.append(pid)
    if len(hypr) != 1:
        raise DesktopError("actual compositor child is not unique in its UWSM unit")
    shell: list[tuple[int, dict[str, str]]] = []
    for pid in _pids("quickshell"):
        proc = _process(pid, Path("/usr/bin/quickshell"))
        args = _read(proc / "cmdline", uid=1000).rstrip(b"\0").split(b"\0")
        if args in (
            [b"quickshell", b"-n", b"-p", b"/usr/share/omarchy/shell"],
            [b"/usr/bin/quickshell", b"-n", b"-p", b"/usr/share/omarchy/shell"],
        ):
            shell.append(
                (pid, process_environment(_read(proc / "environ", uid=1000), sid))
            )
    if len(shell) != 1:
        raise DesktopError("actual Omarchy shell process is not unique")
    return Observation(sid, hypr[0], shell[0][0], shell[0][1])


def installed_askpass(raw: bytes) -> str:
    if raw != ("export SSH_ASKPASS=" + _ASKPASS + "\n").encode():
        raise DesktopError("installed UWSM askpass environment differs")
    return _ASKPASS


def hotkey_configuration(original: bytes, *, askpass: str = _ASKPASS) -> bytes:
    if b"omarchy-privilege-lab-pair-hotkeys" in original or len(original) > _LIMIT:
        raise DesktopError("desktop hotkeys already present or configuration oversized")
    if askpass != _ASKPASS:
        raise DesktopError("askpass path differs from installed session environment")
    suffix = "\n-- omarchy-privilege-lab-pair-hotkeys\n"
    # Hyprland 0.56.2 hlEnv updates the compositor and, with true, imports this
    # one variable into the real user manager and D-Bus activation environment.
    suffix += f'hl.env("SSH_ASKPASS", "{askpass}", true)\n'
    for key, operation in (("F8", "open"), ("F9", "run")):
        command = f"uwsm app -- /usr/bin/python3 -I {_HELPER} invoke {operation}"
        suffix += f'hl.bind("SUPER + {key}", hl.dsp.exec_cmd("{command}"))\n'
    return original + suffix.encode()


def wait_manager_askpass(environment: Mapping[str, str], askpass: str) -> None:
    deadline = time.monotonic() + 5
    while True:
        actual = _command(
            ("/usr/bin/systemctl", "--user", "show-environment"),
            user=True,
            environment=environment,
        )
        values = [
            line.split(b"=", 1)[1].decode()
            for line in actual.splitlines()
            if line.startswith(b"SSH_ASKPASS=")
        ]
        if values == [askpass]:
            return
        if time.monotonic() >= deadline:
            raise DesktopError("real user manager did not import installed askpass")
        time.sleep(0.1)


def validate_capability(raw: bytes) -> None:
    value: object = json.loads(raw)
    expected = {
        "version": 3,
        "completeContext": True,
        "requestCleanup": True,
        "combinedApproval": True,
        "boundInvocation": True,
        "boundReplySocket": True,
        "signedEnvelope": True,
        "ready": True,
    }
    if value != expected:
        raise DesktopError("actual installed privilege UI capability differs")


def _guard(nonce: str, network: str) -> None:
    path = Path("/run/omarchy-privilege-lab-pair-seed/upgrade-pair-enrollment.py")
    _read(path, uid=0, limit=1024 * 1024)
    spec = importlib.util.spec_from_file_location("pair_desktop_guard", path)
    if spec is None or spec.loader is None:
        raise DesktopError("paired guest guard cannot load")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    guard = getattr(module, "require_guest", None)
    if not callable(guard):
        raise DesktopError("paired guest guard is unavailable")
    guard("laptop", nonce, network)


def prepare(nonce: str, network: str) -> None:
    if os.getuid() != 0 or os.geteuid() != 0:
        raise DesktopError("desktop preparation requires guarded guest root")
    _guard(nonce, network)
    helper_sha = hashlib.sha256(_read(_HELPER, uid=0, limit=1024 * 1024)).hexdigest()
    current = observe()
    config = _HOME / ".config/hypr/hyprland.lua"
    askpass = installed_askpass(
        _read(_HOME / ".config/uwsm/env.d/50-omarchy-auth-prompts", uid=1000)
    )
    replacement = hotkey_configuration(_read(config, uid=1000), askpass=askpass)
    temporary = config.with_name("hyprland.lua.pair-new")
    _write_new(temporary, replacement, uid=1000, mode=0o600)
    temporary.replace(config)
    _command(("/usr/bin/hyprctl", "reload"), environment=current.environment, user=True)
    wait_manager_askpass(current.environment, askpass)
    _command(
        ("/usr/share/omarchy/bin/omarchy-restart-shell",),
        environment=current.environment,
        user=True,
        timeout=125,
    )
    deadline = time.monotonic() + 30
    while True:
        try:
            actual = observe()
            env = actual.environment
            if (
                actual.quickshell_pid == current.quickshell_pid
                or actual.environment.get("SSH_ASKPASS") != askpass
                or _command(
                    (_SHELL, "shell", "ping"), environment=env, user=True
                ).strip()
                != b"ok"
            ):
                raise DesktopError("actual shell replacement is not ready")
            lock: object = json.loads(
                _command((_SHELL, "lock", "status"), environment=env, user=True)
            )
            if not _object(lock) or not all(
                type(lock.get(k)) is bool for k in ("locked", "secure")
            ):
                raise DesktopError("actual lock IPC shape differs")
            validate_capability(
                _command(
                    (_SHELL, "privilege-seat", "status"), environment=env, user=True
                )
            )
            break
        except OSError, DesktopError, subprocess.SubprocessError, json.JSONDecodeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)
    parent = _DROP.parent
    info = parent.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 1000
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise DesktopError("paired user state parent differs")
    _DROP.mkdir(mode=0o700)
    os.chown(_DROP, 1000, 1000)
    _write_new(_DROP / ".nobackup", b"", uid=1000, mode=0o600)
    _READY.mkdir(mode=0o755)
    _write_new(_READY / ".nobackup", b"", uid=0, mode=0o644)
    record = {
        "accepted": False,
        "nonce": nonce,
        "session": actual.session,
        "hyprland_pid": actual.hyprland_pid,
        "quickshell_pid": actual.quickshell_pid,
        "environment": actual.environment,
        "helper_sha256": helper_sha,
        "ui_capability_observed": True,
    }
    _write_new(_READY / "ready.json", _canonical(record), uid=0, mode=0o644)
    print("OMARCHY_UPGRADE_PAIR_DESKTOP actual_gui_ready=1 accepted=false", flush=True)


def capture(argv: tuple[str, ...], directory: Path, *, timeout: float = 300) -> int:
    overflow = False
    timed_out = False
    process = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    if process.stdout is None or process.stderr is None:
        raise DesktopError("child output pipes unavailable")
    deadline = time.monotonic() + timeout
    counts = {"stdout": 0, "stderr": 0}
    with (
        selectors.DefaultSelector() as selector,
        (directory / "stdout").open("xb") as out,
        (directory / "stderr").open("xb") as err,
    ):
        streams = {
            process.stdout.fileno(): (out, "stdout"),
            process.stderr.fileno(): (err, "stderr"),
        }
        for source in streams:
            os.set_blocking(source, False)
            selector.register(source, selectors.EVENT_READ)
        try:
            while selector.get_map():
                if time.monotonic() >= deadline:
                    timed_out = True
                    process.terminate()
                    break
                for key, _ in selector.select(timeout=0.1):
                    source = key.fd
                    if source not in streams:
                        raise DesktopError("unknown child output stream")
                    sink, name = streams[source]
                    raw = os.read(key.fd, 8192)
                    if not raw:
                        selector.unregister(source)
                        continue
                    room = _LIMIT - counts[name]
                    sink.write(raw[:room])
                    counts[name] += min(room, len(raw))
                    if len(raw) > room:
                        overflow = True
            if timed_out:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
            code = process.wait(timeout=3)
        finally:
            process.stdout.close()
            process.stderr.close()
            if process.poll() is None:
                process.kill()
                process.wait()
    result = {
        "accepted": False,
        "exit_code": code,
        "output_overflow": overflow,
        "timed_out": timed_out,
    }
    (directory / "result.json").write_bytes(_canonical(result))
    return 69 if overflow or timed_out else code


def invoke(operation: Literal["open", "run"]) -> int:
    if os.getuid() != 1000 or os.geteuid() != 1000:
        raise DesktopError("hotkey command must run as the actual desktop user")
    record: object = json.loads(_read(_READY / "ready.json", uid=0))
    if (
        not _object(record)
        or record.get("helper_sha256")
        != hashlib.sha256(_read(_HELPER, uid=0, limit=1024 * 1024)).hexdigest()
    ):
        raise DesktopError("desktop helper differs from prepared source")
    current = observe()
    if (
        record.get("session") != current.session
        or record.get("hyprland_pid") != current.hyprland_pid
        or record.get("quickshell_pid") != current.quickshell_pid
    ):
        raise DesktopError("actual desktop changed after preparation")
    for key in (
        "XDG_SESSION_ID",
        "XDG_RUNTIME_DIR",
        "WAYLAND_DISPLAY",
        "HYPRLAND_INSTANCE_SIGNATURE",
        "SSH_ASKPASS",
    ):
        if os.environ.get(key) != current.environment[key]:
            raise DesktopError(
                "hotkey process is outside the observed desktop environment"
            )
    os.umask(0o077)
    directory = Path(tempfile.mkdtemp(prefix=operation + ".", dir=_DROP))
    (directory / ".nobackup").touch()
    cli = str(_HOME / ".local/bin/privilege-seat")
    argv = (
        (cli, "open", "--on", "main", "--key", "0407", "--ttl", "600s")
        if operation == "open"
        else (cli, "run", "--on", "main", "--", "/usr/bin/sleep", "120")
    )
    return capture(argv, directory)


def token_arguments() -> tuple[str, ...]:
    return (
        str(_TOKEN),
        "--backend-type",
        "local",
        "--local-path",
        str(_TOKEN_STATE),
        "--always-uv=true",
        "--pin-enforcement",
        "required",
        "--user-verification-registration=true",
        "--user-verification-authentication=true",
    )


def read_acl(path: Path) -> bytes:
    return _command(("/usr/bin/getfacl", "-cpn", str(path)))


def validate_original_acl(raw: bytes) -> None:
    if raw.split() != [b"user::rw-", b"group::---", b"other::---"]:
        raise DesktopError("UHID original ACL differs from isolated root-only device")


def _device() -> dict[str, int]:
    info = Path("/dev/uhid").lstat()
    if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0:
        raise DesktopError("UHID is not the exact root character device")
    device = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    if Path("/sys/class/misc/uhid/dev").read_text().strip() != device:
        raise DesktopError("UHID sysfs character identity differs")
    return {"device": info.st_dev, "inode": info.st_ino, "rdev": info.st_rdev}


def _token_binary() -> None:
    raw = _read(_TOKEN, uid=0, limit=64 * 1024 * 1024)
    if (
        stat.S_IMODE(_TOKEN.stat().st_mode) != 0o755
        or hashlib.sha256(raw).hexdigest() != _TOKEN_SHA
    ):
        raise DesktopError("retained software token executable differs")
    info = _TOKEN_STATE.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 1000
        or stat.S_IMODE(info.st_mode) != 0o700
        or _TOKEN_STATE.is_symlink()
    ):
        raise DesktopError("retained software token backend metadata differs")


def _token_pid() -> int:
    value = (
        _command(
            ("/usr/bin/systemctl", "show", _TOKEN_UNIT, "--property=MainPID", "--value")
        )
        .decode()
        .strip()
    )
    if not value.isdecimal():
        raise DesktopError("invalid supervised software token PID")
    return int(value)


def _start_time(pid: int) -> str:
    raw = Path(f"/proc/{pid}/stat").read_text()
    values = raw[raw.rindex(")") + 2 :].split()
    if len(values) < 20 or not values[19].isdecimal():
        raise DesktopError("invalid supervised software token process identity")
    return values[19]


def _restore_acl(identity: object) -> None:
    if identity != _device():
        raise DesktopError("UHID device changed before ACL restoration")
    original = _read(_TOKEN_CONTROL / "original.acl", uid=0)
    validate_original_acl(original)
    _command(
        (
            "/usr/bin/setfacl",
            "--set-file=" + str(_TOKEN_CONTROL / "original.acl"),
            "/dev/uhid",
        )
    )
    if read_acl(Path("/dev/uhid")) != original:
        raise DesktopError("UHID original ACL restoration did not verify")


def start_token(nonce: str, network: str) -> None:
    _guard(nonce, network)
    _token_binary()
    observation = observe()
    _command(("/usr/bin/modprobe", "uhid"))
    identity = _device()
    original = read_acl(Path("/dev/uhid"))
    validate_original_acl(original)
    if (
        _command(
            (
                "/usr/bin/systemctl",
                "show",
                _TOKEN_UNIT,
                "--property=LoadState",
                "--value",
            )
        ).strip()
        != b"not-found"
    ):
        raise DesktopError("software token unit already exists")
    _TOKEN_CONTROL.mkdir(mode=0o700)
    _write_new(_TOKEN_CONTROL / ".nobackup", b"", uid=0, mode=0o600)
    _write_new(_TOKEN_CONTROL / "original.acl", original, uid=0, mode=0o600)
    _TOKEN_RUNTIME.mkdir(mode=0o700)
    os.chown(_TOKEN_RUNTIME, 1000, 1000)
    _write_new(_TOKEN_RUNTIME / ".nobackup", b"", uid=1000, mode=0o600)
    granted = False
    started = False
    try:
        granted = True
        _command(("/usr/bin/setfacl", "-m", "u:1000:rw", "/dev/uhid"))
        acl = read_acl(Path("/dev/uhid"))
        if (
            set(acl.split())
            != {
                b"user::rw-",
                b"user:1000:rw-",
                b"group::---",
                b"mask::rw-",
                b"other::---",
            }
            or _device() != identity
        ):
            raise DesktopError("guest-only UHID ACL grant did not verify")
        env = tuple(
            "--setenv=" + key + "=" + value
            for key, value in observation.environment.items()
        )
        started = True
        _command(
            (
                "/usr/bin/systemd-run",
                "--quiet",
                "--unit=" + _TOKEN_UNIT,
                "--property=Type=exec",
                "--property=User=ntw",
                "--property=Group=ntw",
                "--property=UMask=0077",
                "--property=LimitFSIZE=65536",
                "--property=StandardOutput=file:"
                + str(_TOKEN_CONTROL / "daemon.stdout"),
                "--property=StandardError=file:"
                + str(_TOKEN_CONTROL / "daemon.stderr"),
                *env,
                "--",
                *token_arguments(),
            ),
            timeout=10,
        )
        pid = _token_pid()
        if pid <= 0:
            raise DesktopError("software token supervised process did not start")
        _process(pid, _TOKEN)
        record = {
            "nonce": nonce,
            "network_sha256": network,
            "pid": pid,
            "start_time": _start_time(pid),
            "binary_sha256": _TOKEN_SHA,
            "uhid": identity,
        }
        _write_new(
            _TOKEN_CONTROL / "process.json", _canonical(record), uid=0, mode=0o600
        )
    except BaseException:
        if granted:

            def stop_started() -> None:
                if started:
                    _command(("/usr/bin/systemctl", "stop", _TOKEN_UNIT), timeout=15)
                    if _token_pid() != 0:
                        raise DesktopError(
                            "software token failed-start process remains live"
                        )

            finish_token_cleanup(identity, stop_started)
        raise
    print(
        "OMARCHY_UPGRADE_PAIR_DESKTOP software_token_started=1 retained_backend=true accepted=false",
        flush=True,
    )


def finish_token_cleanup(identity: object, stop: Callable[[], None]) -> None:
    failure: BaseException | None = None
    try:
        stop()
    except BaseException as error:
        failure = error
    try:
        _restore_acl(identity)
    except BaseException as error:
        raise DesktopError(
            "software token cleanup failed; original_acl_restored=false"
        ) from error
    if failure is not None:
        raise DesktopError(
            "software token process cleanup failed; original_acl_restored=true"
        ) from failure


def stop_supervised_token(pid: int, start_time: str) -> None:
    if _token_pid() != pid or _start_time(pid) != start_time:
        raise DesktopError("software token cleanup process identity differs")
    _process(pid, _TOKEN)
    pidfd = os.pidfd_open(pid)
    try:
        if _token_pid() != pid or _start_time(pid) != start_time:
            raise DesktopError("software token process changed while pinning")
        stop_error = False
        try:
            _command(("/usr/bin/systemctl", "stop", _TOKEN_UNIT), timeout=15)
        except OSError, subprocess.SubprocessError:
            stop_error = True
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if select.select([pidfd], [], [], 0)[0]:
                break
            if not stop_error:
                raise DesktopError(
                    "successful service stop left the pinned process live"
                )
            try:
                signal.pidfd_send_signal(pidfd, sig)
            except ProcessLookupError:
                if not select.select([pidfd], [], [], 0)[0]:
                    raise DesktopError(
                        "pinned token disappeared without death proof"
                    ) from None
            if select.select([pidfd], [], [], 3)[0]:
                break
        if not select.select([pidfd], [], [], 0)[0]:
            raise DesktopError("pinned software token process remains live")
        deadline = time.monotonic() + 5
        while _token_pid() != 0:
            if time.monotonic() >= deadline:
                raise DesktopError("software token service did not reap its process")
            time.sleep(0.1)
        cgroup = (
            _command(
                (
                    "/usr/bin/systemctl",
                    "show",
                    _TOKEN_UNIT,
                    "--property=ControlGroup",
                    "--value",
                )
            )
            .decode()
            .strip()
        )
        if cgroup and (
            not cgroup.startswith("/system.slice/") or ".." in Path(cgroup).parts
        ):
            raise DesktopError("software token cgroup path differs")
        if (
            cgroup
            and Path("/sys/fs/cgroup" + cgroup).exists()
            and (Path("/sys/fs/cgroup" + cgroup) / "cgroup.procs").read_text().strip()
        ):
            raise DesktopError("software token cgroup is not empty")
    finally:
        os.close(pidfd)


def stop_token(nonce: str, network: str) -> None:
    _guard(nonce, network)
    record: object = json.loads(_read(_TOKEN_CONTROL / "process.json", uid=0))
    if (
        not _object(record)
        or record.get("nonce") != nonce
        or record.get("network_sha256") != network
        or record.get("binary_sha256") != _TOKEN_SHA
    ):
        raise DesktopError("software token cleanup record differs")
    pid = record.get("pid")
    start_time = record.get("start_time")
    if (
        not isinstance(pid, int)
        or isinstance(pid, bool)
        or pid <= 0
        or not isinstance(start_time, str)
    ):
        raise DesktopError("invalid software token process record")
    finish_token_cleanup(
        record.get("uhid"), lambda: stop_supervised_token(pid, start_time)
    )
    _write_new(
        _TOKEN_CONTROL / "cleanup.json",
        _canonical(
            {
                "accepted": False,
                "process_dead": True,
                "unit_main_pid": 0,
                "original_acl_restored": True,
            }
        ),
        uid=0,
        mode=0o600,
    )
    print(
        "OMARCHY_UPGRADE_PAIR_DESKTOP software_token_stopped=1 original_acl_restored=true accepted=false",
        flush=True,
    )


def main() -> int:
    try:
        match sys.argv[1:]:
            case ["prepare", nonce, network]:
                prepare(nonce, network)
                return 0
            case ["invoke", "open"]:
                return invoke("open")
            case ["invoke", "run"]:
                return invoke("run")
            case ["start-token", nonce, network]:
                start_token(nonce, network)
                return 0
            case ["stop-token", nonce, network]:
                stop_token(nonce, network)
                return 0
            case _:
                raise DesktopError("usage: prepare NONCE NETWORK_SHA | invoke open|run")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("paired desktop: " + str(error), file=sys.stderr)
        return 69


if __name__ == "__main__":
    raise SystemExit(main())

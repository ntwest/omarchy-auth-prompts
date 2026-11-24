"""SSH_ASKPASS for the ntw.ssh-askpass dialog. Display only: the turn is taken by the ssh gate.

The label, root warning, PIN tries and the key's fingerprint facts (bio, fingerprint tries) come
from the turn entry of this process's parent ssh
(pid and start time must match), never from the environment, which ProxyJump's inner ssh inherits;
with no such entry the card says "unverified host". The PIN field is used only for ssh's own
local prompt; anything a server sends is shown as text marked "Server asks:". Every prompt is
cleaned (control and format characters removed) before it is shown. The answer travels back
through a FIFO (0600, in a 0700 dir under the runtime dir) as "OK:<answer>" or "CANCEL".
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict

import keys
import procs
import settings
import sshkey
from seat_context import (
    PromptContext,
    delegated_identity,
    lookup_context,
    outer_identity,
    pin_exchange,
    prompt_ui_ready,
    reply_fifo,
)
from seat_pin import MAX_PIN, wipe
from seat_request_details import decode as decode_request_details
from textutil import clean
from turns import TurnList

if TYPE_CHECKING:
    from agent_context import AgentContext

PLUGIN = "ntw.ssh-askpass"
PIN_PROMPT = re.compile(r"^Enter PIN for (ED25519|ECDSA)-SK key (?P<key>.+): $")
PASSPHRASE_PROMPT = re.compile(r"^Enter passphrase for key '(?P<key>.+)': $")
GIT_USERNAME = re.compile(r"^Username for '[^']*': $")
GIT_PROMPT = re.compile(
    r"^(?:Username|Password) for '(?:https?://)?(?P<site>[^'/]+)[^']*': $"
)
GIT_HELPER = "git-remote-http"  # comm of git's HTTP(S) transport (git-remote-https is cut to 15 chars)
SERVER_PREFIX = re.compile(r"^\([^)\s]+@[^)\s]+\) ")
PROMPT_LINES = 8  # lines of a prompt the card shows (a host-key question has four)
PROMPT_LINE = 200  # characters per prompt line
IPC_TIMEOUT = 10  # seconds a shell call (summon, hide) may take
MARKER_FRESH = 10  # seconds a PIN answer's marker counts for the touch notice after it
SLICE = 0.1  # how often a waiting askpass looks for a caught signal

type Mode = Literal["touch", "confirm", "approve-pin", "pin", "server", "text"]


class RequestingProcess(TypedDict):
    """Display-only local facts or a delegated helper's reported details."""

    pid: NotRequired[int]
    start: NotRequired[int]
    program: NotRequired[str]
    requester: NotRequired[str]
    source: NotRequired[str]
    reportedBy: NotRequired[str]
    agentContext: NotRequired[AgentContext]


class Context(TypedDict):
    label: str
    requestingMachine: NotRequired[str]
    seatDetails: NotRequired[str]
    outerJob: NotRequired[str]
    turnIdentity: NotRequired[tuple[int, int]]
    seatRequest: NotRequired[PromptContext]
    verified: bool
    pinRetries: int
    keyCount: int
    bio: bool  # the gate's reading: a key with fingers enrolled (one key plugged in)
    uvRetries: int  # its fingerprint tries, -1 when unknown
    requestingProcess: RequestingProcess | None


def classify(prompt: str, askpass_prompt: str) -> Mode:
    if askpass_prompt == "none":
        return "touch"
    if askpass_prompt == "confirm":
        return "confirm"
    if SERVER_PREFIX.match(prompt):
        return "server"
    return "pin" if PIN_PROMPT.match(prompt) else "text"


def _unverified_context(count: int) -> Context:
    return {
        "label": "unverified host",
        "verified": False,
        "pinRetries": -1,
        "keyCount": count,
        "bio": False,
        "uvRetries": -1,
        "requestingProcess": None,
    }


def context() -> Context:
    count = len(keys.devices())
    me = procs.stat(os.getpid())
    parent = procs.stat(me.ppid) if me is not None else None
    if parent is None or parent.comm != "ssh":
        return _unverified_context(count)
    entry = TurnList().find_pid(parent.pid, parent.start)
    current = procs.stat(parent.pid)
    if (
        entry is None
        or entry["kind"] != "ssh"
        or current is None
        or current.start != parent.start
        or current.state == "Z"
        or current.comm != "ssh"
    ):
        return _unverified_context(count)
    one = count == 1
    requesting_process: RequestingProcess = {
        "pid": current.pid,
        "start": current.start,
        "program": current.comm,
        "requester": entry["requester"],
        "source": "local process",
    }
    if "agent_context" in entry:
        requesting_process["agentContext"] = entry["agent_context"]
    return {
        "label": entry.get("destination", entry["label"]),
        "verified": True,
        "seatDetails": entry["label"] if "outer_context" in entry else "",
        "outerJob": entry.get("outer_job", ""),
        "turnIdentity": (entry["pid"], entry["pid_start"]),
        "requestingMachine": entry.get("requesting_machine", ""),
        "pinRetries": entry.get("pin_retries", -1) if one else -1,
        "keyCount": count,
        "bio": one and entry.get("bio") is True,
        "uvRetries": entry.get("uv_retries", -1) if one else -1,
        "requestingProcess": requesting_process,
    }


def seat_mode(prompt: str, hint: str) -> Mode | None:
    if hint == "none":
        return "touch"
    if hint == "confirm":
        return "confirm"
    if re.fullmatch(
        r"Enter PIN(?: and confirm user presence | )for (?:ED25519|ECDSA)-SK key SHA256:[A-Za-z0-9+/]+: ",
        prompt,
    ):
        return "pin"
    return None


def seat_context(value: PromptContext) -> Context:
    details = decode_request_details(value.remote_details)
    requesting_process: RequestingProcess | None = None
    if details is not None:
        requesting_process = {}
        if (
            details.pid is not None
            and details.start is not None
            and details.program is not None
        ):
            requesting_process.update(
                pid=details.pid,
                start=details.start,
                program=details.program,
                requester=value.requester,
                source=f"remote job reported by {value.requester}",
                reportedBy=value.requester,
            )
        if details.agent_context is not None:
            requesting_process["agentContext"] = details.agent_context
    return {
        "label": f"{value.user}@{value.destination}",
        "verified": True,
        "requestingMachine": value.requester,
        "seatDetails": value.label(),
        "seatRequest": value,
        "pinRetries": -1,
        "keyCount": 0,
        "bio": False,
        "uvRetries": -1,
        "requestingProcess": requesting_process,
    }


def _reply_path(ctx: Context) -> Path:
    value = ctx.get("seatRequest")
    if value is not None:
        return reply_fifo(delegated_identity(value))
    identity = ctx.get("turnIdentity")
    if identity is not None and ctx.get("seatDetails"):
        return reply_fifo(outer_identity(ctx.get("outerJob", ""), *identity))
    return settings.runtime_dir() / "ssh-askpass" / f"r.{os.urandom(6).hex()}"


def _make_reply(ctx: Context) -> Path:
    root = settings.runtime_dir()
    directory = root / "ssh-askpass"
    for folder in (root, directory):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = folder.lstat()
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.getuid():
            raise PermissionError("askpass directory is not private")
        folder.chmod(0o700)
    (directory / ".nobackup").touch()
    fifo = _reply_path(ctx)
    os.mkfifo(fifo, 0o600)  # Existing files and symlinks are refused, never replaced.
    return fifo


def _cancel_seat(ctx: Context) -> None:
    value = ctx.get("seatRequest")
    identity = (
        (value.agent_pid, value.agent_start)
        if value is not None
        else ctx.get("turnIdentity")
    )
    if identity is not None and ctx.get("seatDetails"):
        turns = TurnList(lock_wait=0.1)
        entry = turns.find_pid(*identity)
        if entry is not None:
            turns.request_cancel(entry["seq"], identity[1])


def git_site(prompt: str, mode: Mode) -> str | None:
    """The site of git's own HTTPS username or password prompt ("github.com", "ntw@github.com"),
    when git's HTTP transport is the parent (git uses SSH_ASKPASS too); else None."""
    m = GIT_PROMPT.match(prompt) if mode == "text" else None
    if m is None:
        return None
    me = procs.stat(os.getpid())
    parent = procs.stat(me.ppid) if me is not None else None
    return (
        clean(m["site"]) if parent is not None and parent.comm == GIT_HELPER else None
    )


def clear_echo(prompt: str, mode: Mode) -> bool:
    """git's HTTPS username is shown in clear; every password stays masked."""
    return bool(GIT_USERNAME.match(prompt)) and git_site(prompt, mode) is not None


def prompt_lines(prompt: str) -> str:
    """The prompt cleaned line by line, blank lines dropped, joined by newlines: the card shows the
    last line (the question) in the field and the lines above it (host, fingerprint) as text."""
    lines = [
        shown for line in prompt.splitlines() if (shown := clean(line, PROMPT_LINE))
    ]
    if len(lines) > PROMPT_LINES:
        lines = [*lines[: PROMPT_LINES - 1], lines[-1]]
    return "\n".join(lines)


type Next = Literal["touch", "wait", "maybe", "none"]


def next_step(prompt: str) -> Next:
    """What ssh asks right after this answer, from the key file named in the prompt, so the card
    can stay up: "touch" (a PIN, then the touch), "wait" (a security key's passphrase, then its
    PIN or touch), "maybe" (a PIN whose key file is unreadable or encrypted: ssh's own touch
    notice decides), "none" (nothing follows)."""
    if m := PIN_PROMPT.match(prompt):
        info = sshkey.read(Path(m["key"]))
        if info is None or info.touch is None:
            return "maybe"
        return "touch" if info.touch else "none"
    if m := PASSPHRASE_PROMPT.match(prompt):
        info = sshkey.read(Path(m["key"]))
        return "wait" if info is not None and info.type in sshkey.SK_TYPES else "none"
    return "none"


def pin_not_needed(prompt: str) -> bool:
    """True for ssh's PIN prompt naming a key file whose flags say it needs no PIN. ssh asks for a
    PIN after any failed security key signature, a timed-out touch included; for such a key a PIN
    card would only lead to another touch request. An unreadable or encrypted file is not judged."""
    m = PIN_PROMPT.match(prompt)
    if m is None:
        return False
    info = sshkey.read(Path(m["key"]))
    return info is not None and info.type in sshkey.SK_TYPES and info.pin is False


def pin_marker(ssh_pid: int, ssh_start: int) -> Path:
    """Left by a PIN answer for its ssh: the touch notice that follows is the real one, shown at once."""
    return settings.runtime_dir() / "ssh-askpass" / f"pin.{ssh_pid}.{ssh_start}"


def _parent_marker() -> Path | None:
    me = procs.stat(os.getpid())
    parent = procs.stat(me.ppid) if me is not None else None
    return pin_marker(parent.pid, parent.start) if parent is not None else None


def payload(
    mode: Mode, prompt: str, ctx: Context, reply: str = "", clear: bool = False
) -> str:
    shown: str = "text" if mode == "server" else mode
    site = git_site(prompt, mode)
    value = ctx.get("seatRequest")
    identity = (
        (value.agent_pid, value.agent_start)
        if value is not None
        else ctx.get("turnIdentity")
    )
    target = (
        TurnList().find_pid(*identity)
        if identity is not None and ctx.get("seatDetails")
        else None
    )
    return json.dumps(
        {
            "mode": shown,
            "prompt": prompt_lines(prompt),
            "kind": "git" if site else "ssh",
            "label": site or clean(ctx["label"]),
            "requestingMachine": ctx.get("requestingMachine", ""),
            "seatDetails": ctx.get("seatDetails", ""),
            "requestKey": _reply_path(ctx).name.removeprefix("r.")
            if ctx.get("seatDetails")
            else "",
            "cancelSeq": str(target["seq"]) if target is not None else "",
            "cancelStart": str(target["pid_start"]) if target is not None else "",
            "verified": ctx["verified"],
            "serverPrompt": mode == "server",
            "clear": clear,
            "next": "touch"
            if mode in ("pin", "approve-pin") and "seatRequest" in ctx
            else next_step(prompt)
            if mode in ("pin", "text")
            else "none",
            "pinRetries": ctx["pinRetries"],
            "keyCount": ctx["keyCount"],
            "bio": ctx["bio"],
            "uvRetries": ctx["uvRetries"],
            "requestingProcess": ctx["requestingProcess"],
            "labelStyle": os.environ.get("SSH_ASKPASS_LABEL_STYLE", ""),
            "reply": reply,
        }
    )


def _ipc(args: list[str]) -> str:
    tool = settings.tool("omarchy-shell")
    if tool is None:
        return ""
    try:
        return subprocess.run(
            [tool, *args],
            capture_output=True,
            text=True,
            timeout=IPC_TIMEOUT,
            check=False,
            stdin=subprocess.DEVNULL,
        ).stdout.strip()
    except OSError, subprocess.TimeoutExpired:
        return ""


def _hide(ctx: Context) -> None:
    if ctx.get("seatDetails"):
        _ipc(
            [
                "shell",
                "summon",
                PLUGIN,
                json.dumps(
                    {
                        "action": "close",
                        "requestKey": _reply_path(ctx).name.removeprefix("r."),
                    }
                ),
            ]
        )
    else:
        _ipc(["shell", "hide", PLUGIN])


_caught: list[int] = []


def _note(sig: int, _frame: object) -> None:
    """Signal handlers only note the signal: acting on it mid-summon would hide before the card shows."""
    _caught.append(sig)


def _install_handlers() -> None:
    _caught.clear()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _note)


def _touch(prompt: str, ctx: Context) -> int:
    _install_handlers()
    # With a PIN key ssh first signs without the PIN, which fails at once and stops this notice:
    # hold the card back briefly so that doomed try never flashes it. Right after a PIN answer the
    # notice is the real one: show it at once.
    marker = _parent_marker()
    delay = 0 if "seatRequest" in ctx else settings.seconds("touch_delay")
    try:
        if marker is not None and time.time() - marker.stat().st_mtime < MARKER_FRESH:
            delay = 0
        if marker is not None:
            marker.unlink(missing_ok=True)
    except OSError:
        pass  # no marker: keep the delay
    deadline = time.monotonic() + delay
    while not _caught and time.monotonic() < deadline:
        time.sleep(SLICE)
    if _caught:
        return 0
    fifo: Path | None = None
    fd: int | None = None
    try:
        if ctx.get("seatDetails"):
            fifo = _make_reply(ctx)
            fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        ok = (
            _ipc(
                [
                    "shell",
                    "summon",
                    PLUGIN,
                    payload("touch", prompt, ctx, str(fifo) if fifo else ""),
                ]
            )
            == "ok"
        )
        while ok and not _caught:
            if fd is not None and select.select([fd], [], [], SLICE)[0]:
                if os.read(fd, 4096):
                    _cancel_seat(ctx)
                    break
            elif fd is None:
                time.sleep(SLICE)
        if not ok:
            _cancel_seat(ctx)
        _hide(ctx)
        return 0 if _caught else 1
    finally:
        if fd is not None:
            os.close(fd)
        if fifo is not None:
            fifo.unlink(missing_ok=True)


def _read_answer(fd: int) -> str | None:
    """One full line from the FIFO, or None at the deadline or on a caught signal."""
    deadline = time.monotonic() + settings.seconds("askpass_reply")
    buf = b""
    while b"\n" not in buf:
        left = deadline - time.monotonic()
        if _caught or left <= 0:
            return None
        ready, _, _ = select.select([fd], [], [], min(SLICE, left))
        if ready:
            buf += os.read(fd, 4096)
    return buf.split(b"\n", 1)[0].decode(errors="replace")


def _combined_approval(
    prompt: str, ctx: Context, value: PromptContext, seq: int
) -> int:
    _install_handlers()
    fifo = _make_reply(ctx)
    answer = bytearray(MAX_PIN + 5)
    used = 0
    try:
        if (
            _ipc(
                [
                    "shell",
                    "summon",
                    PLUGIN,
                    payload("approve-pin", prompt, ctx, str(fifo)),
                ]
            )
            != "ok"
        ):
            return 1
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            deadline = min(
                value.deadline, time.monotonic() + settings.seconds("askpass_reply")
            )
            while not _caught and time.monotonic() < deadline and used < len(answer):
                if not select.select([fd], [], [], SLICE)[0]:
                    continue
                count = os.readv(fd, [memoryview(answer)[used:]])
                used += count
                if 10 in memoryview(answer)[:used]:
                    break
        finally:
            os.close(fd)
        if (
            _caught
            or used < 4
            or not answer.startswith(b"OK:")
            or answer[used - 1] != 10
        ):
            return 1
        pin = bytearray(memoryview(answer)[3 : used - 1])
        wipe(answer)
        result = pin_exchange(value, os.environ.get("SSH_SEAT_CONTEXT", ""), seq, pin)
        if result is None:
            return 1
        return 0
    finally:
        wipe(answer)
        fifo.unlink(missing_ok=True)


def _seat_pin(mode: Mode, prompt: str, ctx: Context, value: PromptContext) -> int:
    entry = TurnList().find_pid(value.agent_pid, value.agent_start)
    if entry is None:
        return 1
    if mode == "confirm":
        result = _combined_approval(prompt, ctx, value, entry["seq"])
    else:
        pin = pin_exchange(value, os.environ.get("SSH_SEAT_CONTEXT", ""), entry["seq"])
        result = 1
        if pin is not None:
            try:
                # The native agent owns this pipe; no card or persistent PIN marker.
                offset = 0
                while offset < len(pin):
                    count = os.write(1, memoryview(pin)[offset:])
                    if count == 0:
                        raise OSError("native PIN pipe closed")
                    offset += count
                os.write(1, b"\n")
                result = 0
            finally:
                wipe(pin)
    if result:
        _cancel_seat(ctx)
        _hide(ctx)
    return result


def main(argv: list[str]) -> int:
    if argv == ["--version"]:
        print(settings.release_version())
        return 0
    prompt = argv[0] if argv else ""
    mode = classify(prompt, os.environ.get("SSH_ASKPASS_PROMPT", ""))
    if "SSH_SEAT_REQUEST" in os.environ or "SSH_SEAT_CONTEXT" in os.environ:
        value = lookup_context(
            os.environ.get("SSH_SEAT_REQUEST", ""),
            os.environ.get("SSH_SEAT_CONTEXT", ""),
        )
        resolved = seat_mode(prompt, os.environ.get("SSH_ASKPASS_PROMPT", ""))
        if value is None or resolved is None:
            return 1
        ctx = seat_context(value)
        mode = resolved
    else:
        if mode == "confirm":
            return 1
        if mode == "pin" and pin_not_needed(prompt):
            print(
                "ssh-askpass: this security key needs no PIN; the touch was not made in time",
                file=sys.stderr,
            )
            return 1
        ctx = context()
    if ctx.get("seatDetails") and not prompt_ui_ready():
        _cancel_seat(ctx)
        return 1
    value = ctx.get("seatRequest")
    if value is not None and mode in ("confirm", "pin"):
        return _seat_pin(mode, prompt, ctx, value)
    if mode == "touch":
        return _touch(prompt, ctx)
    _install_handlers()
    fifo = _make_reply(ctx)
    line: str | None = None
    try:
        if (
            _ipc(
                [
                    "shell",
                    "summon",
                    PLUGIN,
                    payload(mode, prompt, ctx, str(fifo), clear_echo(prompt, mode)),
                ]
            )
            == "ok"
            and not _caught
        ):
            fd = os.open(
                fifo, os.O_RDWR
            )  # read-write: does not block waiting for the writer
            try:
                line = _read_answer(fd)
            finally:
                os.close(fd)
        if line is None or not line.startswith("OK:"):
            _hide(ctx)  # failed summon, timeout or signal: never leave the card up
    finally:
        fifo.unlink(missing_ok=True)
    if line is None or not line.startswith("OK:"):
        _cancel_seat(ctx)
        return 1
    if mode == "confirm":
        return 0 if line == "OK:yes" else 1
    if mode == "pin" and (marker := _parent_marker()) is not None:
        with contextlib.suppress(OSError):  # only a hint for the touch card's timing
            for old in marker.parent.glob("pin.*"):  # left when no touch followed
                if time.time() - old.stat().st_mtime >= MARKER_FRESH:
                    old.unlink(missing_ok=True)
            marker.touch()
    print(line.removeprefix("OK:"))
    return 0

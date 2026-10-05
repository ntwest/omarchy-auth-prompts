"""SSH_ASKPASS for the ntw.ssh-askpass dialog. Display only: the turn is taken by the ssh gate.

The label, root warning and PIN tries come from the turn entry of this process's parent ssh
(pid and start time must match), never from the environment, which ProxyJump's inner ssh inherits;
with no such entry the card says "unverified host". The PIN field is used only for ssh's own
local prompt; anything a server sends is shown as text marked "Server asks:". Every prompt is
cleaned (control and format characters removed) before it is shown. The answer travels back
through a FIFO (0600, in a 0700 dir under the runtime dir) as "OK:<answer>" or "CANCEL".
"""

from __future__ import annotations

import json
import os
import re
import select
import signal
import subprocess
import sys
from typing import Literal, NoReturn, TypedDict

import keys
import procs
import settings
from textutil import clean
from turns import TurnList

PLUGIN = "ntw.ssh-askpass"
PIN_PROMPT = re.compile(r"^Enter PIN for (ED25519|ECDSA)-SK key .+: $")
SERVER_PREFIX = re.compile(r"^\([^)\s]+@[^)\s]+\) ")
REPLY_TIMEOUT = 120.0

type Mode = Literal["touch", "confirm", "pin", "server", "text"]


class Context(TypedDict):
    label: str
    verified: bool
    pinRetries: int
    keyCount: int


def classify(prompt: str, askpass_prompt: str) -> Mode:
    if askpass_prompt == "none":
        return "touch"
    if askpass_prompt == "confirm":
        return "confirm"
    if SERVER_PREFIX.match(prompt):
        return "server"
    return "pin" if PIN_PROMPT.match(prompt) else "text"


def context() -> Context:
    count = len(keys.devices())
    me = procs.stat(os.getpid())
    parent = procs.stat(me.ppid) if me is not None else None
    entry = None
    if parent is not None and parent.comm == "ssh":
        entry = TurnList().find_pid(parent.pid, parent.start)
    if entry is None:
        return {"label": "unverified host", "verified": False, "pinRetries": -1, "keyCount": count}
    return {"label": entry["label"], "verified": True,
            "pinRetries": entry.get("pin_retries", -1) if count == 1 else -1, "keyCount": count}


def payload(mode: Mode, prompt: str, ctx: Context, reply: str = "") -> str:
    shown: str = "text" if mode == "server" else mode
    return json.dumps({"mode": shown, "prompt": clean(prompt, 300), "label": clean(ctx["label"]),
                       "verified": ctx["verified"], "serverPrompt": mode == "server",
                       "pinRetries": ctx["pinRetries"], "keyCount": ctx["keyCount"],
                       "labelStyle": os.environ.get("SSH_ASKPASS_LABEL_STYLE", ""), "reply": reply})


def _ipc(args: list[str]) -> str:
    tool = settings.tool("omarchy-shell")
    if tool is None:
        return ""
    try:
        return subprocess.run([tool, *args], capture_output=True, text=True, timeout=10,
                              check=False, stdin=subprocess.DEVNULL).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _hide() -> None:
    _ipc(["shell", "hide", PLUGIN])


def _touch(prompt: str, ctx: Context) -> int:
    def stop(_sig: int, _frame: object) -> NoReturn:
        _hide()
        sys.exit(0)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    if _ipc(["shell", "summon", PLUGIN, payload("touch", prompt, ctx)]) != "ok":
        return 1
    while True:  # ssh kills us when the key was touched or it gave up
        signal.pause()


def main(argv: list[str]) -> int:
    if argv == ["--version"]:
        print(settings.release_version())
        return 0
    prompt = argv[0] if argv else ""
    mode = classify(prompt, os.environ.get("SSH_ASKPASS_PROMPT", ""))
    if mode == "confirm":
        return 1  # agent confirmations are not used here; refuse rather than guess
    ctx = context()
    if mode == "touch":
        return _touch(prompt, ctx)
    d = settings.runtime_dir() / "ssh-askpass"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    d.chmod(0o700)
    fifo = d / f"r.{os.urandom(6).hex()}"
    os.mkfifo(fifo, 0o600)
    try:
        def cancel(_sig: int, _frame: object) -> NoReturn:
            _hide()
            fifo.unlink(missing_ok=True)
            sys.exit(1)

        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, cancel)
        if _ipc(["shell", "summon", PLUGIN, payload(mode, prompt, ctx, str(fifo))]) != "ok":
            return 1
        fd = os.open(fifo, os.O_RDWR)  # read-write: does not block waiting for the writer
        try:
            ready, _, _ = select.select([fd], [], [], REPLY_TIMEOUT)
            if not ready:
                _hide()
                return 1
            line = os.read(fd, 4096).decode(errors="replace").split("\n", 1)[0]
        finally:
            os.close(fd)
    finally:
        fifo.unlink(missing_ok=True)
    if not line.startswith("OK:"):
        return 1
    print(line.removeprefix("OK:"))
    return 0

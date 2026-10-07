"""Timeouts and system cancels: one line in events.log and one notification, naming who asked."""

from __future__ import annotations

import datetime
import json
import subprocess
from pathlib import Path

import settings
from textutil import clean, markup_escape


def event(kind: str, summary: str, action: str, requester: str, detail: str = "",
          urgency: str = "normal", *, wait: bool = False) -> None:
    """Log and notify. `wait` waits for the notifier (tests); normally it runs detached."""
    record = {"time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
              "kind": kind, "action": clean(action), "requester": clean(requester),
              "detail": clean(detail, 300)}
    try:
        d = settings.state_dir()
        d.mkdir(parents=True, exist_ok=True)
        with (d / "events.log").open("a") as fh:
            fh.write(json.dumps(record) + "\n")
    except OSError:
        pass
    notify = settings.tool("notify")
    if notify is None or not Path(notify).exists():
        return
    body = f"{record['action']}, requested by {record['requester']}."
    if record["detail"]:
        body += f" {record['detail']}"
    try:
        proc = subprocess.Popen([notify, "-u", urgency, clean(summary, 80), markup_escape(body)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        if wait:
            proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass

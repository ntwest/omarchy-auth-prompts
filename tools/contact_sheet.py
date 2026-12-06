#!/usr/bin/python3 -I
"""Contact sheet of every auth card: each SSH and polkit state previewed on a plain backdrop,
screenshotted, cropped and assembled into one labelled sheet, followed by the C2 notification and
terminal texts (waiting, limit, taken mid-request, wrong PIN) rendered as text tiles.

Uses the plugins' preview hooks (ntw.ssh-askpass `"preview": true`, `omarchy-shell ntw.polkit
preview`): no reply, no input, no real request. Refuses while a real prompt may be live. Needs the
installed plugins, grim and ImageMagick (magick). Cards flash on the focused monitor while it runs.

    tools/contact_sheet.py [OUT_DIR]      (default: ./contact-sheet)
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

sys.path[:0] = [
    str(Path(__file__).resolve().parent.parent / d)
    for d in (".", "lib", "polkit-dialog")
]

from authprompts.base import events  # noqa: E402
from authprompts.turns import notices  # noqa: E402
from authprompts.turns.turns import Entry, KeyBusy, PolkitEntry, Verdict  # noqa: E402

BACKDROP = (760, 520)  # logical px; PREVIEW_BACKDROP in both plugins' models
SETTLE = 1.0  # seconds a card gets to draw before the screenshot
SSH_HOST = "ntw@office-tower-omarchy"
KEY = "/home/ntw/.ssh/id_ed25519_sk_yk2"
PIN = f"Enter PIN for ED25519-SK key {KEY}: "
HOST_KEY = (
    "The authenticity of host 'office-tower-omarchy (100.64.0.7)' can't be established.\n"
    "ED25519 key fingerprint is SHA256:Xq3yN0m0eL3lF6vQwJ1c5p8Tg2kR7sD9aB4hU0iZ1oE.\n"
    "This key is not known by any other names.\n"
    "Are you sure you want to continue connecting (yes/no/[fingerprint])? "
)
QUEUE = [
    {
        "seq": 1,
        "kind": "ssh",
        "state": "active",
        "label": SSH_HOST,
        "requester": "claude (pid 4711) in foot",
    },
    {
        "seq": 2,
        "kind": "pkexec",
        "state": "waiting",
        "label": "pkexec /usr/bin/true",
        "requester": "bash (pid 9120) in foot",
    },
]


@dataclass(frozen=True)
class Card:
    plugin: str  # "ssh" or "polkit"
    title: str
    state: dict[str, object]


def _ssh(title: str, **state: object) -> Card:
    base: dict[str, object] = {
        "mode": "pin",
        "prompt": PIN,
        "label": SSH_HOST,
        "verified": True,
        "pinRetries": 8,
        "keyCount": 1,
    }
    return Card("ssh", title, base | state)


def _polkit(title: str, **state: object) -> Card:
    return Card("polkit", title, dict(state))


CARDS: list[Card] = [
    _ssh("SSH: PIN, 8 tries left"),
    _ssh("SSH: PIN, 3 tries left", pinRetries=3),
    _ssh("SSH: PIN, last try", pinRetries=1),
    _ssh("SSH: PIN, root login", label="root@office-tower-omarchy"),
    _ssh("SSH: PIN, unverified host", verified=False),
    _ssh("SSH: PIN, someone queued", queue=QUEUE),
    _ssh("SSH: PIN, plain label", labelStyle="plain"),
    _ssh(
        "SSH: touch, one key",
        mode="touch",
        prompt="Confirm user presence for key ED25519-SK",
    ),
    _ssh(
        "SSH: touch, two keys",
        mode="touch",
        prompt="Confirm user presence for key ED25519-SK",
        keyCount=2,
    ),
    _ssh(
        "SSH: fingerprint key",
        mode="touch",
        prompt="Confirm user presence for key ED25519-SK",
        bio=True,
        uvRetries=3,
    ),
    _ssh(
        "SSH: fingerprint key, last try",
        mode="touch",
        prompt="Confirm user presence for key ED25519-SK",
        bio=True,
        uvRetries=1,
    ),
    _ssh("SSH: waiting for the key", waiting=True),
    _ssh("SSH: host-key question", mode="text", prompt=HOST_KEY),
    _ssh(
        "SSH: key passphrase", mode="text", prompt=f"Enter passphrase for key '{KEY}': "
    ),
    _ssh(
        "SSH: server asks (short)",
        mode="text",
        prompt="(ntw@office-tower-omarchy) Password: ",
        serverPrompt=True,
    ),
    _ssh(
        "SSH: server asks (long)",
        mode="text",
        serverPrompt=True,
        prompt="(ntw@office-tower-omarchy) Verification code from your authenticator app: ",
    ),
    _ssh(
        "git: HTTPS username",
        mode="text",
        prompt="Username for 'https://github.com': ",
        clear=True,
        verified=False,
        kind="git",
        label="github.com",
        pinRetries=-1,
    ),
    _ssh(
        "git: HTTPS password",
        mode="text",
        prompt="Password for 'https://ntw@github.com': ",
        verified=False,
        kind="git",
        label="ntw@github.com",
        pinRetries=-1,
    ),
    _polkit("polkit: password", mode="password"),
    _polkit("polkit: wrong password", mode="password", failed=True),
    _polkit("polkit: password, key in use", mode="password", inUseBy="brave"),
    _polkit("polkit: security key PIN", mode="pin"),
    _polkit("polkit: touch, one key", mode="key", deviceCount=1),
    _polkit("polkit: touch, two keys", mode="key", deviceCount=2),
    _polkit("polkit: fingerprint key", mode="key", deviceCount=1, bio=True),
    _polkit("polkit: waiting for the key", mode="waiting"),
    _polkit("polkit: key held by ssh", mode="waiting", otherHolder="ssh"),
    _polkit(
        "polkit: cancelled request holds the key",
        mode="waiting",
        orphanLabel="Authorize running '/usr/bin/true'",
    ),
    _polkit("polkit: fingerprint", mode="fingerprint"),
    _polkit("polkit: plain label", mode="password", labelStyle="plain"),
    _polkit(
        "polkit: password, someone queued",
        mode="password",
        queue=[
            {
                "state": "waiting",
                "label": SSH_HOST,
                "requester": "claude (pid 4711) in foot",
            }
        ],
    ),
]


POLKIT_LIMIT, SSH_LIMIT = (
    60,
    120,
)  # seconds; settings' polkit_limit and turn_timeout defaults
POLKIT_ENTRY: PolkitEntry = {
    "v": 2,
    "seq": 9,
    "kind": "polkit",
    "state": "waiting",
    "label": "Authorize running '/usr/bin/true'",
    "requester": "bash (pid 9120) in foot",
    "pid": 1,
    "pid_start": 1,
    "agent": [1, 1],
    "links": None,
    "helpers": [],
    "since": 0.0,
    "deadline": 60.0,
    "cancelled": False,
    "token": "auth-7f3a",
}
SSH_ENTRY: Entry = {
    "v": 1,
    "seq": 4,
    "kind": "ssh",
    "state": "waiting",
    "label": SSH_HOST,
    "requester": "claude (pid 4711) in foot",
    "pid": 1,
    "pid_start": 1,
    "token": "auth-0b1c",
}


@dataclass(frozen=True)
class Notice:
    title: str
    summary: str
    body: str


def _body(entry: PolkitEntry | Entry, detail: str = "", terminal: str = "") -> str:
    """The notification body the code writes, then (ssh) the terminal line the user sees beside it."""
    text = events.body_text(notices.action(entry), entry["requester"], detail)
    return f"{text}\n{terminal}" if terminal else text


def notice_tiles() -> list[Notice]:
    """Every C2 notification and terminal text, from the code that writes them (authprompts/turns/notices.py, authprompts/base/events.py)."""
    pk, ssh = POLKIT_ENTRY, SSH_ENTRY
    brave = Verdict(
        ready=False,
        place=1,
        busy=KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True),
    )
    tool = Verdict(
        ready=False,
        place=1,
        busy=KeyBusy("fido2-token", "fido2-token (fido2-token, pid 77)"),
    )
    behind = Verdict(ready=False, place=2, ahead=ssh)
    return [
        Notice(
            "polkit waiting: Brave",
            notices.waiting_summary(pk, 1),
            notices.waiting_body(pk, brave),
        ),
        Notice(
            "polkit waiting: 2nd in line",
            notices.waiting_summary(pk, 2),
            notices.waiting_body(pk, behind),
        ),
        Notice(
            "ssh waiting: fido2-token",
            notices.waiting_summary(ssh, 1),
            notices.waiting_body(ssh, tool),
        ),
        Notice(
            "polkit limit", notices.limit_summary(pk, brave, POLKIT_LIMIT), _body(pk)
        ),
        Notice(
            "ssh limit",
            notices.limit_summary(ssh, brave, SSH_LIMIT),
            _body(ssh, terminal=notices.gave_up_line(ssh["label"], SSH_LIMIT)),
        ),
        Notice("polkit interrupted", notices.taken_summary(pk, "Brave"), _body(pk)),
        Notice(
            "ssh interrupted",
            notices.taken_summary(ssh, "Brave"),
            _body(ssh, terminal=notices.taken_line("Brave")),
        ),
        Notice(
            "wrong PIN",
            notices.wrong_pin_summary(7),
            _body(ssh, notices.replug_detail(7)),
        ),
        Notice(
            "wrong PIN, replug",
            notices.wrong_pin_summary(notices.REPLUG_AT),
            _body(ssh, notices.replug_detail(notices.REPLUG_AT)),
        ),
        Notice(
            "terminals while waiting",
            notices.gate_line(ssh["label"], brave),
            notices.pkexec_line(brave),
        ),
    ]


def render_notice(n: Notice, path: Path) -> None:
    text = f"{n.summary}\n\n{n.body}".lstrip(
        "@"
    )  # caption: reads a file for a leading @
    _run(
        "magick",
        "-size",
        f"{BACKDROP[0]}x220",
        "-background",
        "#262626",
        "-fill",
        "#eeeeee",
        "-font",
        "Adwaita-Sans",
        "-pointsize",
        "20",
        f"caption:{text}",
        str(path),
    )


def window_border(gradient: str) -> str:
    """hyprctl's col.active_border gradient ("ffe68e0d 0deg", AARRGGBB) as #RRGGBB, first colour."""
    m = re.match(r"\s*(?:0x)?([0-9a-fA-F]{8})\b", gradient)
    return f"#{m[1][2:].lower()}" if m else ""


def crop_box(x: int, y: int, width: int, height: int, scale: float) -> str:
    """grim's -g region (logical px) for the backdrop centred on a monitor at x,y of width x height
    physical px."""
    lw, lh = round(width / scale), round(height / scale)
    bw, bh = BACKDROP
    return f"{x + (lw - bw) // 2},{y + (lh - bh) // 2} {bw}x{bh}"


def payload(card: Card, border: str, border_width: int) -> str:
    shot = {
        "preview": True,
        "backdrop": True,
        "tag": False,
        "border": border,
        "borderWidth": border_width,
    }
    return json.dumps(card.state | shot)


def _run(*args: str) -> str:
    return subprocess.run(
        args, check=True, capture_output=True, text=True, timeout=30
    ).stdout


def _live_prompt() -> bool:
    """A pkexec, a polkit helper or an ssh askpass running: a real prompt may be on screen."""
    # Process names (comm, 15 chars), not command lines: -f would match any shell mentioning them.
    names = "^(pkexec|polkit-agent-he|omarchy-ssh-ask)$"
    return (
        subprocess.run(["pgrep", names], capture_output=True, check=False).returncode
        == 0
    )


def _show(card: Card, data: str) -> None:
    if card.plugin == "ssh":
        _run("omarchy-shell", "shell", "summon", "ntw.ssh-askpass", data)
    else:
        result = _run("omarchy-shell", "ntw.polkit", "preview", data).strip()
        if result != "ok":
            raise SystemExit(f"contact_sheet: polkit preview refused: {result}")


def _hide(card: Card) -> None:
    if card.plugin == "ssh":
        _run("omarchy-shell", "shell", "hide", "ntw.ssh-askpass")
    else:
        _run("omarchy-shell", "ntw.polkit", "endPreview")


def main(argv: list[str]) -> int:
    out = Path(argv[0] if argv else "contact-sheet").resolve()
    if _live_prompt():
        print(
            "contact_sheet: an authentication prompt may be live; not starting",
            file=sys.stderr,
        )
        return 75
    out.mkdir(parents=True, exist_ok=True)
    monitors: list[dict[str, object]] = json.loads(_run("hyprctl", "monitors", "-j"))
    mon = next(m for m in monitors if m.get("focused"))
    region = crop_box(
        int(str(mon["x"])),
        int(str(mon["y"])),
        int(str(mon["width"])),
        int(str(mon["height"])),
        float(str(mon["scale"])),
    )
    border = window_border(
        json.loads(_run("hyprctl", "getoption", "general:col.active_border", "-j")).get(
            "gradient", ""
        )
    )
    border_width = int(
        json.loads(_run("hyprctl", "getoption", "general:border_size", "-j")).get(
            "int", 2
        )
    )
    tiles: list[str] = []
    for i, card in enumerate(CARDS, 1):
        tile = out / f"{i:02d}-{card.plugin}.png"
        try:
            _show(card, payload(card, border, border_width))
            time.sleep(SETTLE)
            _run("grim", "-g", region, str(tile))
        finally:
            _hide(card)
            time.sleep(0.3)
        tiles += ["-label", card.title, str(tile)]
        print(f"  {i:2d}/{len(CARDS)} {card.title}")
    for i, n in enumerate(notice_tiles(), len(CARDS) + 1):
        tile = out / f"{i:02d}-notice.png"
        render_notice(n, tile)
        tiles += ["-label", n.title, str(tile)]
    sheet = out / "contact-sheet.png"
    _run(
        "magick",
        "montage",
        *tiles,
        "-tile",
        "4x",
        "-geometry",
        "+12+12",
        "-background",
        "#1a1a1a",
        "-font",
        "Adwaita-Mono",
        "-fill",
        "#dddddd",
        "-pointsize",
        "18",
        str(sheet),
    )
    print(sheet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

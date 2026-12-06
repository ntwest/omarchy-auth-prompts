"""The opt-in `Include` line in ~/.ssh/config that runs the ssh gate, and the dry run that guards it.

The line goes above the user's config, except below remote-approval's managed block: ssh reads its
config in order, and the `Tag no-auth-turn` that block sets on seat hosts only reaches the gate's
`Match !tagged no-auth-turn` when the block comes first. Imports only install_core.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from authprompts.install.install_core import (
    Layout,
    Manifest,
    exists,
    save_manifest,
    write_atomic,
)

if TYPE_CHECKING:
    from collections.abc import Callable

INCLUDE_COMMENT = "# omarchy-auth-prompts (install.py): ssh logins take turns; Tag no-auth-turn above opts out"
# remote-approval's installer writes its managed block between these two lines (matched by prefix).
REMOTE_APPROVAL_BEGIN = b"# >>> remote-approval"
REMOTE_APPROVAL_END = b"# <<< remote-approval"
MATCH_ALL = "Match all"


def include_line(lay: Layout) -> str:
    return f"Include {lay.home}/.ssh/omarchy-auth-prompts.conf"


def _marker_rows(rows: list[bytes], marker: bytes) -> list[int]:
    return [i for i, row in enumerate(rows) if row.lstrip().startswith(marker)]


def has_include(original: bytes, lay: Layout) -> bool:
    return include_line(lay) in original.decode(errors="replace").splitlines()


def placed_after_block(original: bytes) -> bool:
    """The config has a remote-approval block, so the Include goes below it instead of on top."""
    return bool(_marker_rows(original.splitlines(), REMOTE_APPROVAL_END))


def _eol(original: bytes) -> bytes:
    """The file's line ending: CRLF when most of its lines use it, else LF."""
    crlf = original.count(b"\r\n")
    return b"\r\n" if crlf > original.count(b"\n") - crlf else b"\n"


def with_include(original: bytes, lay: Layout) -> bytes:
    """`original` with our comment, Include and a blank line added, in the file's own line ending.

    With a remote-approval block they go right after its last end marker, behind a `Match all`
    line: the block's last `Host` stanza would otherwise scope the Include to that host. Without
    one they go at the top, where no stanza is open."""
    eol = _eol(original)
    rows = original.splitlines(keepends=True)
    ends = _marker_rows(rows, REMOTE_APPROVAL_END)
    lines = [INCLUDE_COMMENT, *([MATCH_ALL] if ends else []), include_line(lay), ""]
    block = b"".join(row.encode() + eol for row in lines)
    if not ends:
        return block + original
    head = b"".join(rows[: ends[-1] + 1])
    if not head.endswith(b"\n"):
        head += eol
    return head + block + b"".join(rows[ends[-1] + 1 :])


def unterminated_block(original: bytes, path: Path) -> str | None:
    """A remote-approval begin marker with no end marker after it: there is no safe place to write."""
    rows = original.splitlines()
    begins = _marker_rows(rows, REMOTE_APPROVAL_BEGIN)
    ends = _marker_rows(rows, REMOTE_APPROVAL_END)
    if not begins or (ends and ends[-1] > begins[-1]):
        return None
    return (
        f"{path} has a remote-approval block that starts ({REMOTE_APPROVAL_BEGIN.decode()!r}) "
        f"but never ends ({REMOTE_APPROVAL_END.decode()!r}); fix the block first, then add the Include "
        "after it"
    )


def order_problem(original: bytes, lay: Layout, path: Path) -> str | None:
    """Our Include is present but above a remote-approval block: seat hosts would not skip the gate."""
    rows = original.splitlines()
    line = include_line(lay).encode()
    at = next((i for i, row in enumerate(rows) if row == line), None)
    if at is None or not any(i > at for i in _marker_rows(rows, REMOTE_APPROVAL_BEGIN)):
        return None
    return (
        f"the Include line in {path} sits above the remote-approval block; it must come after it "
        f"(below the line starting {REMOTE_APPROVAL_END.decode()!r}), or a seat login takes two "
        "turns and waits on itself"
    )


def config_problem(original: bytes, lay: Layout, path: Path) -> str | None:
    """Whatever stops the Include from working next to remote-approval's block, for status."""
    return unterminated_block(original, path) or order_problem(original, lay, path)


def config_hosts(text: str, limit: int = 5) -> list[str]:
    """Concrete host names from `Host` lines (no patterns, no negations), for the dry run."""
    found: list[str] = []
    for line in text.splitlines():
        words = line.split()
        if len(words) < 2 or words[0].lower() != "host":
            continue
        for w in words[1:]:
            if not any(c in w for c in "*?!") and w not in found:
                found.append(w)
    return found[:limit]


def _ssh(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/usr/bin/ssh", *args],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        stdin=subprocess.DEVNULL,
    )


def gate_dry_run(lay: Layout, out: Callable[[str], None]) -> bool:
    """With the Include where add_include would put it in the user's real config: ssh -G must work
    and resolve exactly the same settings as without it (the block never matches), and ssh -O check
    must finish. Neither touches a key: the gate returns at once for -G and -O."""
    gate_conf = lay.home / ".ssh/omarchy-auth-prompts.conf"
    user_cfg = lay.home / ".ssh/config"
    if not gate_conf.is_file():
        out(f"  dry run: {gate_conf} is missing")
        return False
    original = user_cfg.read_bytes() if user_cfg.exists() else b""
    with tempfile.TemporaryDirectory() as d:
        trial = Path(d) / "config"
        trial.write_bytes(
            original if has_include(original, lay) else with_include(original, lay)
        )
        plain = str(user_cfg) if user_cfg.exists() else "/dev/null"
        hosts = config_hosts(original.decode(errors="replace"))
        ok = True
        for host in hosts or ["localhost"]:
            try:
                with_gate = _ssh(["-F", str(trial), "-G", host])
                without = _ssh(["-F", plain, "-G", host])
                check = _ssh(["-F", str(trial), "-O", "check", host])
            except subprocess.TimeoutExpired:
                out(f"  dry run: {host}: ssh did not finish")
                ok = False
                continue
            if with_gate.returncode != 0:
                out(
                    f"  dry run: {host}: ssh -G failed with the Include: {with_gate.stderr.strip()}"
                )
                ok = False
            elif with_gate.stdout != without.stdout:
                out(f"  dry run: {host}: the Include changes the resolved settings")
                ok = False
            else:
                conf: dict[str, str] = {}
                for row in with_gate.stdout.splitlines():
                    key, _, value = row.partition(" ")
                    conf.setdefault(key, value)
                master = "a master is running" if check.returncode == 0 else "no master"
                out(
                    f"  dry run: {host}: label {conf.get('user')}@{conf.get('hostname')}, settings "
                    f"unchanged, ssh -O check: {master}"
                )
    return ok


def add_include(
    lay: Layout, m: Manifest, backup_dir: Path, out: Callable[[str], None]
) -> None:
    link = lay.home / ".ssh/config"
    target = link.resolve() if exists(link) else link
    line = include_line(lay)
    original = target.read_bytes() if target.exists() else b""
    if has_include(original, lay):
        out(f"  {target} already has the Include line")
        if (problem := config_problem(original, lay, target)) is not None:
            out(f"  warning: {problem}")
        return
    if (problem := unterminated_block(original, target)) is not None:
        out(f"  warning: not adding the Include: {problem}")
        return
    mode = target.stat().st_mode & 0o777 if target.exists() else 0o600
    backup = ""
    if target.exists():
        saved = backup_dir / "ssh-config"
        saved.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, saved)
        backup = str(saved)
    data = with_include(original, lay)
    write_atomic(target, data, mode)
    m["ssh_config"] = {
        "path": str(target),
        "line": line,
        "hash": hashlib.sha256(data).hexdigest(),
        "backup": backup,
        "mode": mode,
    }
    save_manifest(lay, m)
    where = (
        "after the remote-approval block in"
        if placed_after_block(original)
        else "the top of"
    )
    out(
        f"  added the Include line at {where} {target}"
        + (f" (backup {backup})" if backup else "")
    )


def _without_ours(data: bytes, line: bytes) -> list[bytes]:
    """Every row but our comment, our Include, the `Match all` straight after the comment and the
    blank row straight after the Include."""
    keep: list[bytes] = []
    dropped = ""
    for row in data.splitlines(keepends=True):
        body = row.rstrip(b"\r\n")
        if body == INCLUDE_COMMENT.encode():
            dropped = "comment"
        elif body == line:
            dropped = "include"
        elif body == MATCH_ALL.encode() and dropped == "comment":
            dropped = "match"
        elif not body.strip() and dropped == "include":
            dropped = ""
        else:
            keep.append(row)
            dropped = ""
    return keep


def remove_include(lay: Layout, m: Manifest, out: Callable[[str], None]) -> None:
    """Take the Include out again: the original file if nothing else changed, else just our lines."""
    rec = m.get("ssh_config")
    if rec is None:
        return
    target = Path(rec["path"])
    if target.is_file():
        data = target.read_bytes()
        if hashlib.sha256(data).hexdigest() == rec["hash"]:
            if rec["backup"]:
                write_atomic(target, Path(rec["backup"]).read_bytes(), rec["mode"])
                Path(rec["backup"]).unlink()
            else:
                target.unlink()
            out(f"  restored {target} as it was before the Include")
        else:
            keep = _without_ours(data, rec["line"].encode())
            write_atomic(target, b"".join(keep), target.stat().st_mode & 0o777)
            out(f"  removed the Include line from {target}; your other edits are kept")
    del m["ssh_config"]
    save_manifest(lay, m)

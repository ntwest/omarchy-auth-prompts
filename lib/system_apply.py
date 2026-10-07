#!/usr/bin/python3 -I
"""The root half of `install.py install --system` and `install.py uninstall --system`.

Run through pkexec-queued from the installed release (never from a working tree), or, for
uninstall, from the root-owned copy this script installs next to the waiter:

  system_apply.py install --release DIR   the waiter files, then our line above pam_u2f
  system_apply.py uninstall               our line out of the PAM file, then the waiter files
  system_apply.py trial --release DIR     the waiter files, and /etc/pam.d/auth-turn-trial: a
                                          copy of polkit-1 with our line (the pamtester check,
                                          before the real file changes)
  system_apply.py trial-remove            the trial service, and the files unless polkit-1 uses them

The PAM file is re-checked here, as root, against the same rules install.py checked; it is backed
up under /var/lib/omarchy-auth-prompts/backups/ (not in /etc/pam.d, where every file is a PAM
service), the new text is checked before it is written (the dry run) and the file after (post-
conditions: not empty, pam_unix present, our line directly above pam_u2f, or gone). Every write
goes through a temp file that is fsynced, then renamed, then the directory fsynced: a power loss
never leaves an empty polkit-1 (PAM would fall back to `other`, which denies). A failed
post-condition puts the backup back the same way. Uninstall removes only our line (a backup
restore would undo Omarchy's later edits).

The emergency way out when polkit itself no longer works (the user types it; sudo is untouched):

  sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall

`--root` (tests only, refused as root) puts /etc, /usr/local and /var/lib under another directory.
"""

from __future__ import annotations

import argparse
import datetime
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "polkit-dialog")]

import pam_edit  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable

TARGET = "usr/local/lib/omarchy-auth-prompts"
PAM = "etc/pam.d/polkit-1"
TRIAL = "etc/pam.d/auth-turn-trial"
BACKUPS = "var/lib/omarchy-auth-prompts/backups"
# installed path -> (release path, mode). system_apply.py and pam_edit.py are there so the way out
# runs a root-owned file.
FILES: dict[str, tuple[str, int]] = {
    "bin/auth-turn-pam": ("bin/auth-turn-pam", 0o755),
    "lib/pam_waiter.py": ("lib/pam_waiter.py", 0o644),
    "lib/fido_locks.py": ("polkit-dialog/fido_locks.py", 0o644),
    "lib/pam_edit.py": ("lib/pam_edit.py", 0o644),
    "lib/system_apply.py": ("lib/system_apply.py", 0o644),
}


def remove_tree(path: Path) -> None:
    """Remove a directory tree; a failure raises OSError (never reported as removed, F22)."""
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def install_files(release: Path, root: Path, as_root: bool) -> None:
    target = root / TARGET
    stage = target.with_name(target.name + ".new")
    remove_tree(stage)
    for rel, (src, mode) in FILES.items():
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        dst.write_bytes((release / src).read_bytes())
        dst.chmod(mode)
    (stage / "VERSION").write_text((release / "VERSION").read_text() if (release / "VERSION").exists() else "dev\n")
    subprocess.run(["/usr/bin/python3", "-I", "-m", "compileall", "-q", str(stage)], check=True)
    for path in [stage, *stage.rglob("*")]:
        if as_root:
            os.chown(path, 0, 0, follow_symlinks=False)
        if path.is_dir():
            path.chmod(0o755)
    old = target.with_name(target.name + ".old")
    remove_tree(old)
    if target.exists():
        target.rename(old)
    stage.rename(target)
    remove_tree(old)


def write_synced(path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644) -> None:
    """Replace `path` with `text`: temp file, fsync, owner and mode (of `like`), rename, fsync dir."""
    tmp = path.with_name(f".{path.name}.new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    tmp.chmod(stat.S_IMODE(like.st_mode) if like is not None else mode)
    if like is not None and os.geteuid() == 0:
        os.chown(tmp, like.st_uid, like.st_gid)
    tmp.replace(path)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def edit_pam(root: Path, change: Callable[[str], str], problems: Callable[[str], list[str]],
             out: Callable[[str], None]) -> bool:
    """Back up, check the new text, write it in place of the old, check again; undo on failure."""
    pam = root / PAM
    try:
        text = pam.read_text()
        st = pam.stat()
    except OSError as e:
        out(f"{pam}: cannot read it ({e}); nothing changed")
        return False
    new = change(text)
    if new == text:
        out(f"{pam}: unchanged")
        return True
    found = problems(new)
    if found:
        out(f"{pam}: refusing, the result would be wrong: {'; '.join(found)}")
        return False
    backups = root / BACKUPS
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = backups / f"polkit-1.{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    write_synced(backup, text, mode=0o600)
    write_synced(pam, new, like=st)
    found = problems(pam.read_text())
    if found:
        write_synced(pam, text, like=st)
        out(f"{pam}: put the backup back, the written file was wrong: {'; '.join(found)}")
        return False
    out(f"{pam}: changed (backup {backup})")
    return True


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="system_apply.py")
    p.add_argument("action", choices=["install", "uninstall", "trial", "trial-remove"])
    p.add_argument("--release", type=Path)
    p.add_argument("--root", type=Path, default=Path("/"))
    args = p.parse_args(argv)
    root: Path = args.root
    as_root = os.geteuid() == 0
    if as_root and root != Path("/"):
        print("system_apply.py: --root is for tests only", file=sys.stderr)
        return 2
    try:
        polkit = (root / PAM).read_text()
    except OSError as e:
        print(f"system_apply.py: cannot read {root / PAM} ({e}); nothing changed", file=sys.stderr)
        return 1
    try:
        return run(args, root, polkit, as_root)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"system_apply.py: FAILED: {e}", file=sys.stderr)
        return 1


def run(args: argparse.Namespace, root: Path, polkit: str, as_root: bool) -> int:
    if args.action == "trial-remove":
        (root / TRIAL).unlink(missing_ok=True)
        print(f"{root / TRIAL}: removed")
        if not pam_edit.analyse(polkit).ours:
            remove_tree(root / TARGET)
            print(f"{root / TARGET}: removed")
        return 0
    if args.action in ("install", "trial"):
        release: Path | None = args.release
        if release is None or not (release / "lib/pam_waiter.py").is_file():
            print("system_apply.py: --release must name an installed release", file=sys.stderr)
            return 2
        found = pam_edit.install_problems(pam_edit.analyse(polkit))
        if found:
            print(f"system_apply.py: refusing: {'; '.join(found)}", file=sys.stderr)
            return 1
        install_files(release, root, as_root)
        print(f"{root / TARGET}: installed")
        if args.action == "trial":
            text = pam_edit.insert(polkit)
            found = pam_edit.after_install_problems(text)
            if found:
                print(f"system_apply.py: the trial service would be wrong: {'; '.join(found)}", file=sys.stderr)
                return 1
            write_synced(root / TRIAL, text)
            print(f"{root / TRIAL}: written (a copy of polkit-1 with our line)")
            return 0
        return 0 if edit_pam(root, pam_edit.insert, pam_edit.after_install_problems, print) else 1
    if not edit_pam(root, pam_edit.remove, pam_edit.after_remove_problems, print):
        return 1
    remove_tree(root / TARGET)
    print(f"{root / TARGET}: removed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

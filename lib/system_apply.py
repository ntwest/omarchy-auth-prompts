#!/usr/bin/python3 -I
"""The root half of `install.py install --system` and `install.py uninstall --system`.

Run through pkexec-queued from the installed release (never from a working tree), or, for
uninstall, from the root-owned copy this script installs next to the waiter:

  system_apply.py install --release DIR   the waiter files, then our line above the known shape
  system_apply.py uninstall               our line out of the PAM file, then the waiter files
  system_apply.py trial --release DIR     the waiter files, and /etc/pam.d/auth-turn-trial: a
                                          copy of polkit-1 with our line (the pamtester check,
                                          before the real file changes)
  system_apply.py trial-remove            the trial service, and the files unless polkit-1 uses them

Install also writes the polkit action of each root helper while it has something to do in polkit-1
(spec v2.4, v2.6; ACTIONS, wanted_actions): /usr/share/polkit-1/actions/<id>.policy, exec.path = that
helper. org.ntw.auth-prompts.apply (auth-prompts-apply: the order, and turning the PIN on) is
allow_active yes; org.ntw.auth-prompts.pin-off (auth-prompts-pin-off) is auth_admin everywhere. Uninstall removes them (and leaves the file's settings as they are).

Every change to polkit-1 holds an exclusive flock on /var/lib/omarchy-auth-prompts/apply.lock (the
helpers may run in parallel, without a password), writes through a temp file of its own, and keeps
the first backup (the original file) and the newest BACKUPS_KEPT backups.

The PAM file is re-checked here, as root, against the same rules install.py checked; it is backed
up under /var/lib/omarchy-auth-prompts/backups/ (not in /etc/pam.d, where every file is a PAM
service), the new text is checked before it is written (the dry run) and the file after (post-
conditions: not empty, pam_unix present, our line directly above a known shape, or gone). Every write
goes through a temp file that is fsynced, then renamed, then the directory fsynced: a power loss
never leaves an empty polkit-1 (PAM would fall back to `other`, which denies). A failed
post-condition puts the backup back the same way. Uninstall removes only our line (a backup
restore would undo Omarchy's later edits).

The emergency way out when polkit itself no longer works (the user types it; sudo is untouched):

  sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall

A first install trusts the user's release: the files come from the release the user installed (it
runs as root once). A reinstall or upgrade runs the root-owned copy already under /usr/local with
--release, so what runs as root is that earlier root-owned file. Every source is opened with
O_NOFOLLOW and must be a regular file; anything else is refused.

`--root` (tests only, refused as root) puts /etc, /usr/local and /var/lib under another directory.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

HERE = Path(__file__).resolve().parent
# The release has polkit-dialog/ beside lib/; the installed layout (fido_locks.py in lib/) does not.
sys.path[:0] = [
    str(HERE),
    *(str(d) for d in [HERE.parent / "polkit-dialog"] if d.is_dir()),
]

import pam_edit  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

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
    "bin/auth-prompts-apply": ("bin/auth-prompts-apply", 0o755),
    "lib/auth_apply.py": ("lib/auth_apply.py", 0o644),
    "bin/auth-prompts-pin-off": ("bin/auth-prompts-pin-off", 0o755),
}
# The polkit actions of the root helpers (spec v2.6: split by security direction). One action per
# helper program: pkexec matches `exec.path` against the realpath of the program it runs, so which
# action authorised a run is which program runs, never anything the caller passes.
APPLY_ACTION = "org.ntw.auth-prompts.apply"  # the order, and (v2.5) turning the PIN on: no password
APPLY_HELPER = f"/{TARGET}/bin/auth-prompts-apply"
PIN_OFF_ACTION = (
    "org.ntw.auth-prompts.pin-off"  # turning the PIN off: it weakens authentication
)
PIN_OFF_HELPER = f"/{TARGET}/bin/auth-prompts-pin-off"
ACTIONS: dict[
    str, tuple[str, str, str]
] = {  # id -> (helper, allow_active, description)
    APPLY_ACTION: (
        APPLY_HELPER,
        "yes",
        "Put the security key or the fingerprint reader first, or require the security key PIN, for polkit",
    ),
    PIN_OFF_ACTION: (
        PIN_OFF_HELPER,
        "auth_admin",
        "Stop requiring the security key PIN for polkit",
    ),
}
ACTIONS_DIR = "usr/share/polkit-1/actions"


def policy_path(action: str) -> str:
    return f"{ACTIONS_DIR}/{action}.policy"


def policy_text(action: str) -> str:
    helper, active, description = ACTIONS[action]
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>omarchy-auth-prompts</vendor>
  <action id="{action}">
    <description>{description}</description>
    <message>Authentication is required to change how polkit asks for the security key and the fingerprint reader</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>{active}</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{helper}</annotate>
  </action>
</policyconfig>
"""


def wanted_actions(polkit: str, system_auth: str | None = None) -> set[str]:
    """The actions whose helper has something to do in this polkit-1."""
    wanted: set[str] = set()
    if pam_edit.needs_apply_action(polkit, system_auth):
        wanted.add(APPLY_ACTION)
    if pam_edit.pin_of(polkit, system_auth) is not None:
        wanted.add(PIN_OFF_ACTION)
    return wanted


def write_policies(root: Path, polkit: str, system_auth: str | None = None) -> None:
    """Each helper's polkit action while it has something to do in polkit-1; the others removed."""
    wanted = wanted_actions(polkit, system_auth)
    for action in ACTIONS:
        path = root / policy_path(action)
        if action not in wanted:
            if path.exists() or path.is_symlink():
                unlink_synced(path)
                print(f"{path}: removed (nothing for its helper to change)")
            continue
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        write_synced(path, policy_text(action), mode=0o644)
        print(f"{path}: written (polkit action {action})")


def remove_policies(root: Path) -> None:
    for action in ACTIONS:
        path = root / policy_path(action)
        if path.exists() or path.is_symlink():
            unlink_synced(path)
            print(f"{path}: removed (the file's settings stay as they are)")


def action_ready(root: Path, action: str) -> bool:
    """The action's policy file is installed as this release writes it and its helper is there (read
    as the user: both are world-readable). The plugin runs a helper only then."""
    helper = ACTIONS[action][0]
    try:
        written = (root / policy_path(action)).read_text(encoding="utf-8")
    except OSError, UnicodeDecodeError:
        return False
    return written == policy_text(action) and (root / helper.lstrip("/")).is_file()


def remove_tree(path: Path) -> None:
    """Remove a directory tree; a failure raises OSError (never reported as removed, F22)."""
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def read_regular(path: Path) -> bytes:
    """Read a regular file without following a symlink or blocking on a fifo; else refuse."""
    return read_regular_stat(path)[0]


def read_regular_stat(path: Path) -> tuple[bytes, os.stat_result]:
    """read_regular, and the fstat of the very file read (its owner, mode and inode)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{path}: not a regular file")
        with os.fdopen(os.dup(fd), "rb") as f:
            return f.read(), st
    finally:
        os.close(fd)


def read_pam(path: Path) -> tuple[str, os.stat_result]:
    """The PAM file's text (UTF-8) and the fstat of the file read. Raises OSError, UnicodeDecodeError."""
    data, st = read_regular_stat(path)
    return data.decode("utf-8"), st


def owner_problem(st: os.stat_result, owner: int) -> str | None:
    """The file read must be owned by `owner` and not writable by group or others."""
    if st.st_uid != owner or st.st_mode & 0o022:
        return f"not owned by uid {owner} or writable by group/others"
    return None


def same_file(path: Path, st: os.stat_result) -> bool:
    """`path` is still the file whose fstat is `st` (nothing renamed over it since it was read)."""
    try:
        now = path.lstat()
    except OSError:
        return False
    return (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino)


def fsync_dir(path: Path) -> None:
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def unlink_synced(path: Path) -> None:
    path.unlink(missing_ok=True)
    fsync_dir(path.parent)


def pam_file_problem(path: Path) -> str | None:
    try:
        mode = path.lstat().st_mode
    except OSError as e:
        return f"cannot read it ({e})"
    return (
        None
        if stat.S_ISREG(mode)
        else "not a regular file (a symlink or something else): refusing to edit it"
    )


def install_files(release: Path, root: Path, as_root: bool) -> None:
    target = root / TARGET
    stage = target.with_name(target.name + ".new")
    remove_tree(stage)
    for rel, (src, mode) in FILES.items():
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        dst.write_bytes(read_regular(release / src))
        dst.chmod(mode)
    try:
        version = read_regular(release / "VERSION")
    except FileNotFoundError:
        version = b"dev\n"
    (stage / "VERSION").write_bytes(version)
    subprocess.run(
        ["/usr/bin/python3", "-I", "-m", "compileall", "-q", str(stage)], check=True
    )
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


LOCK = "var/lib/omarchy-auth-prompts/apply.lock"
BACKUPS_KEPT = 10


@contextlib.contextmanager
def locked(root: Path) -> Generator[None]:
    """One writer of polkit-1 at a time (the helpers can run without a password, in parallel): an
    exclusive flock on a root-only lock file around read, check, write and re-check."""
    lock = root / LOCK
    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def write_synced(
    path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644
) -> None:
    """Replace `path` with `text`: a temp file of its own (mkstemp: never shared with another run),
    fsync, owner and mode (of `like`), rename, fsync dir."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    tmp = Path(name)
    try:
        try:
            os.write(fd, text.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        tmp.chmod(stat.S_IMODE(like.st_mode) if like is not None else mode)
        if like is not None and os.geteuid() == 0:
            os.chown(tmp, like.st_uid, like.st_gid)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)


def prune_backups(backups: Path, keep: int = BACKUPS_KEPT) -> None:
    """The first backup (the file as it was before the first install) and the newest `keep` stay (the
    names sort by time)."""
    for old in sorted(backups.glob("polkit-1.*"))[1:-keep]:
        old.unlink(missing_ok=True)


def edit_pam(
    root: Path,
    change: Callable[[str], str],
    problems: Callable[[str], list[str]],
    out: Callable[[str], None],
    owner: int | None = None,
) -> bool:
    """Back up, check the new text, write it in place of the old, check again; undo on failure.
    The caller holds `locked(root)`. With `owner`, the file read (its fstat, not its path) must be
    owned by that uid and not writable by group or others; and the file at the path must still be
    the one read when the new text is written."""
    pam = root / PAM
    problem = pam_file_problem(pam)
    if problem:
        out(f"{pam}: {problem}; nothing changed")
        return False
    try:
        text, st = read_pam(pam)
    except (OSError, UnicodeDecodeError) as e:
        out(f"{pam}: cannot read it ({e}); nothing changed")
        return False
    problem = owner_problem(st, owner) if owner is not None else None
    if problem:
        out(f"{pam}: {problem}; nothing changed")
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
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S.%f")
    backup = backups / f"polkit-1.{stamp}"
    n = 0
    while backup.exists():
        n += 1
        backup = backups / f"polkit-1.{stamp}-{n}"
    write_synced(backup, text, mode=0o600)
    prune_backups(backups)
    if not same_file(pam, st):
        out(
            f"{pam}: changed while it was being edited (another file is at its path now); nothing changed"
        )
        return False
    try:
        write_synced(pam, new, like=st)
        found = problems(pam.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        found = [f"writing failed: {e}"]
    if found:
        try:
            write_synced(pam, text, like=st)
        except OSError as e:
            out(
                f"{pam}: the written file was wrong ({'; '.join(found)}) and putting the backup back failed "
                f"({e}): restore {backup} by hand"
            )
            return False
        out(
            f"{pam}: put the backup back, the written file was wrong: {'; '.join(found)}"
        )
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
        with locked(root):  # read, check and write under the helpers' lock (M-2)
            problem = pam_file_problem(root / PAM)
            if problem:
                print(
                    f"system_apply.py: {root / PAM}: {problem}; nothing changed",
                    file=sys.stderr,
                )
                return 1
            try:
                polkit = read_pam(root / PAM)[0]
            except (OSError, UnicodeDecodeError) as e:
                print(
                    f"system_apply.py: cannot read {root / PAM} ({e}); nothing changed",
                    file=sys.stderr,
                )
                return 1
            return run(args, root, polkit, as_root)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"system_apply.py: FAILED: {e}", file=sys.stderr)
        return 1


def system_auth(root: Path) -> str | None:
    """The root-owned system-auth text, or None so an include cannot become a known shape."""
    try:
        path = root / "etc/pam.d/system-auth"
        if pam_file_problem(path) is not None:
            return None
        return read_pam(path)[0]
    except OSError, UnicodeDecodeError:
        return None


def run(args: argparse.Namespace, root: Path, polkit: str, as_root: bool) -> int:
    if args.action == "trial-remove":
        unlink_synced(root / TRIAL)
        print(f"{root / TRIAL}: removed")
        if not pam_edit.analyse(polkit).ours:
            remove_tree(root / TARGET)
            print(f"{root / TARGET}: removed")
        return 0
    if args.action in ("install", "trial"):
        release: Path | None = args.release
        if release is None or not (release / "lib/pam_waiter.py").is_file():
            print(
                "system_apply.py: --release must name an installed release",
                file=sys.stderr,
            )
            return 2
        found = pam_edit.install_problems(pam_edit.analyse(polkit, system_auth(root)))
        if found:
            print(f"system_apply.py: refusing: {'; '.join(found)}", file=sys.stderr)
            return 1
        install_files(release, root, as_root)
        print(f"{root / TARGET}: installed")
        if args.action == "trial":
            text = pam_edit.insert(polkit, system_auth(root))
            found = pam_edit.after_install_problems(text, system_auth(root))
            if found:
                print(
                    f"system_apply.py: the trial service would be wrong: {'; '.join(found)}",
                    file=sys.stderr,
                )
                return 1
            write_synced(root / TRIAL, text)
            print(f"{root / TRIAL}: written (a copy of polkit-1 with our line)")
            return 0
        if not edit_pam(
            root,
            lambda text: pam_edit.insert(text, system_auth(root)),
            lambda text: pam_edit.after_install_problems(text, system_auth(root)),
            print,
        ):
            return 1
        write_policies(
            root, (root / PAM).read_text(encoding="utf-8"), system_auth(root)
        )
        return 0
    if not edit_pam(root, pam_edit.remove, pam_edit.after_remove_problems, print):
        return 1
    remove_policies(root)
    remove_tree(root / TARGET)
    print(f"{root / TARGET}: removed")
    unlink_synced(root / TRIAL)
    print(f"{root / TRIAL}: removed (if there was one)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

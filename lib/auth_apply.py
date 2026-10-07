"""auth-prompts-apply: change how /etc/pam.d/polkit-1 asks for the security key and the fingerprint
reader, from the user's [polkit] settings (spec v2.4: auth-order). Installed root-owned with the
waiter (install.py --system) and run through pkexec: the polkit action
org.ntw.auth-prompts.apply (exec.path = this helper, allow_active yes) needs no password in the
active session, so it only ever makes changes that do not weaken authentication (spec v2.6).

  auth-prompts-apply --order key-first|finger-first

Exactly that argv; anything else exits 2 before anything is read. Not root: exit 1. It reads and
writes only /etc/pam.d/polkit-1 (a regular root-owned file, not writable by group or others) and
the backup directory, under the installer's lock and with its own safety (system_apply.edit_pam): the file must be a
known shape with both pam_u2f and the clamshell gate + pam_fprintd pair (pam_edit.order_problems),
the new text is checked before it is written, a backup is taken, temp + fsync + rename + directory
fsync, and a failed post-condition puts the backup back. Only the known lines move, verbatim, and
our line's N is rewritten; nothing else in the file changes. No path comes from the caller or the
environment.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pam_edit
import system_apply

if TYPE_CHECKING:
    from collections.abc import Callable

    from pam_edit import Order

USAGE = "usage: auth-prompts-apply --order key-first|finger-first"


def apply(order: Order, root: Path = Path("/"), owner: int = 0, out: Callable[[str], None] = print) -> int:
    """Reorder root/etc/pam.d/polkit-1; 0 when it is in `order` afterwards, 1 when nothing changed
    because it could not be done. `root` and `owner` are for tests; main() passes / and 0."""
    pam = root / system_apply.PAM
    problem = system_apply.pam_file_problem(pam)
    if problem:
        out(f"{pam}: {problem}; nothing changed")
        return 1
    st = pam.lstat()
    if st.st_uid != owner or st.st_mode & 0o022:
        out(f"{pam}: not owned by uid {owner} or writable by group/others; nothing changed")
        return 1
    with system_apply.locked(root):            # one writer at a time: read, check, write, re-check
        try:
            text = system_apply.read_regular(pam).decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            out(f"{pam}: cannot read it ({e}); nothing changed")
            return 1
        found = pam_edit.order_problems(text)
        if found:
            out(f"{pam}: refusing: {'; '.join(found)}")
            return 1
        ok = system_apply.edit_pam(root, lambda t: pam_edit.reorder(t, order),
                                   lambda new: pam_edit.after_order_problems(text, new, order), out)
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if argv == ["--order", "key-first"]:
        order: Order = "key-first"
    elif argv == ["--order", "finger-first"]:
        order = "finger-first"
    else:
        print(USAGE, file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("auth-prompts-apply: run it as root (through pkexec); nothing changed", file=sys.stderr)
        return 1
    try:
        return apply(order)
    except (OSError, ValueError) as e:
        print(f"auth-prompts-apply: FAILED: {e}", file=sys.stderr)
        return 1

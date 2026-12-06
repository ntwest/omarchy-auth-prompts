"""Display names for programs that use the security key, matched on the kernel's comm.

comm is cut to 15 characters (systemd-cryptenroll is "systemd-crypten", polkit-agent-helper-1 is
"polkit-agent-he"), so the table matches the truncated forms. Names are for display only: what
counts as key use is decided from /proc, never from a name. The cards receive names already
formatted (auth-turn list --json), so there is no JS twin of this table.
"""

from __future__ import annotations

from authprompts.base.textutil import clean

FRIENDLY: dict[str, str] = {
    "brave": "Brave",
    "chrome": "Google Chrome",
    "chromium": "Chromium",
    "firefox": "Firefox",
    "msedge": "Microsoft Edge",
    "vivaldi-bin": "Vivaldi",
    "systemd-crypten": "systemd-cryptenroll",
    "ssh-keygen": "ssh-keygen",
    "ykman": "ykman",
    "polkit-agent-he": "polkit",
}
BROWSERS = frozenset(
    {"brave", "chrome", "chromium", "firefox", "msedge", "vivaldi-bin"}
)
SK_HELPER = "ssh-sk-helper"
POLKIT_HELPER = "polkit-agent-he"
# libfido2 programs: with the device open and no lock they are queueing on the lock ("waiting").
LIBFIDO2 = frozenset(
    {SK_HELPER, "ssh-keygen", "systemd-crypten", POLKIT_HELPER, "sudo", "login"}
)


def is_libfido2(comm: str) -> bool:
    return comm in LIBFIDO2 or comm.startswith("fido2-")


def short(
    comm: str,
    pid: int,
    *,
    helper_uid: int | None = None,
    own_uid: int | None = None,
    serves: str = "",
) -> str:
    """ "Brave"; a polkit helper of another uid "polkit (uid 1001)"; an ssh-sk-helper the login it
    serves; fido2-* tools by their own name; anything else "name (pid N)"."""
    if comm == SK_HELPER:
        return serves or f"an SSH login (pid {pid})"
    if comm == POLKIT_HELPER and helper_uid is not None and helper_uid != own_uid:
        return f"polkit (uid {helper_uid})"
    if comm in FRIENDLY:
        return FRIENDLY[comm]
    if comm.startswith("fido2-"):
        return clean(comm, 15)
    return f"{clean(comm, 15)} (pid {pid})"


def long(
    comm: str,
    pid: int,
    *,
    helper_uid: int | None = None,
    own_uid: int | None = None,
    serves: str = "",
) -> str:
    """ "Brave (brave, pid 4120)": the friendly name and the real one; unknown programs stay
    "name (pid N)"."""
    name = short(comm, pid, helper_uid=helper_uid, own_uid=own_uid, serves=serves)
    if name.endswith(f"(pid {pid})"):
        return name
    return f"{name} ({clean(comm, 15)}, pid {pid})"

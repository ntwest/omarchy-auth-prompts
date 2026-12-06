"""names: friendly names on truncated comms; the ssh destination word."""

from __future__ import annotations

import pytest

from authprompts.base import names
from authprompts.turns import ssh_args


@pytest.mark.parametrize(
    ("comm", "short", "long"),
    [
        ("brave", "Brave", "Brave (brave, pid 4120)"),
        ("chrome", "Google Chrome", "Google Chrome (chrome, pid 4120)"),
        ("vivaldi-bin", "Vivaldi", "Vivaldi (vivaldi-bin, pid 4120)"),
        (
            "systemd-crypten",
            "systemd-cryptenroll",
            "systemd-cryptenroll (systemd-crypten, pid 4120)",
        ),
        ("fido2-token", "fido2-token", "fido2-token (fido2-token, pid 4120)"),
        ("fido2-assert", "fido2-assert", "fido2-assert (fido2-assert, pid 4120)"),
        ("polkit-agent-he", "polkit", "polkit (polkit-agent-he, pid 4120)"),
        ("bitwarden", "bitwarden (pid 4120)", "bitwarden (pid 4120)"),
    ],
)
def test_short_and_long_names(comm: str, short: str, long: str) -> None:
    assert names.short(comm, 4120) == short
    assert names.long(comm, 4120) == long


def test_other_uid_polkit_helper_and_ssh_sk_helper() -> None:
    assert (
        names.short("polkit-agent-he", 7, helper_uid=1001, own_uid=1000)
        == "polkit (uid 1001)"
    )
    assert names.short("polkit-agent-he", 7, helper_uid=1000, own_uid=1000) == "polkit"
    assert (
        names.short("ssh-sk-helper", 7, serves="SSH login to old-tower")
        == "SSH login to old-tower"
    )
    assert names.short("ssh-sk-helper", 7) == "an SSH login (pid 7)"
    assert (
        names.long("ssh-sk-helper", 7, serves="SSH login to old-tower")
        == "SSH login to old-tower (ssh-sk-helper, pid 7)"
    )


def test_control_characters_never_reach_a_name() -> None:
    assert names.short("evil\x1b[2J", 3) == "evil [2J (pid 3)"


def test_libfido2_programs() -> None:
    assert all(
        names.is_libfido2(c)
        for c in ("fido2-token", "ssh-sk-helper", "systemd-crypten", "sudo")
    )
    assert not any(
        names.is_libfido2(c) for c in ("brave", "ykman", "python3", "firefox")
    )


@pytest.mark.parametrize(
    ("argv", "dest"),
    [
        (["ssh", "old-tower"], "old-tower"),
        (
            ["ssh", "-p", "22", "-o", "BatchMode=yes", "ntw@old-tower", "true"],
            "ntw@old-tower",
        ),
        (["ssh", "-W", "[b]:22", "jump"], "jump"),
        (["ssh", "-tt", "host"], "host"),
        (["ssh", "-lroot", "host"], "host"),
        (["ssh", "--", "host", "cmd"], "host"),
        (["ssh", "-G"], None),
    ],
)
def test_destination(argv: list[str], dest: str | None) -> None:
    assert ssh_args.destination(argv) == dest

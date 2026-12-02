"""The target approval mode is the shell file, separate from the polkit PIN switch."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from authprompts.polkit.system_checks import approval_verification_setting

if TYPE_CHECKING:
    from pathlib import Path


def test_approval_setting_is_touch_only_for_the_exact_string(tmp_path: Path) -> None:
    """Only the exact string touch selects touch. Every other file state stays PIN."""
    path = tmp_path / "shell.toml"
    path.write_text('[privilege]\napproval = "touch"\n', encoding="utf-8")
    assert approval_verification_setting(path) == "touch"
    path.write_text('[privilege]\napproval = "pin"\n', encoding="utf-8")
    assert approval_verification_setting(path) == "pin"
    path.write_text('[privilege]\napproval = "off"\n', encoding="utf-8")
    assert approval_verification_setting(path) == "pin"
    path.write_text("[privilege]\n", encoding="utf-8")
    assert approval_verification_setting(path) == "pin"
    path.write_text("[\n", encoding="utf-8")
    assert approval_verification_setting(path) == "pin"
    assert approval_verification_setting(tmp_path / "missing.toml") == "pin"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[privilege]\napproval = 'touch'\n", "touch"),
        ('[privilege]\napproval = "touch" # note\n', "touch"),
        ('[other]\napproval = "touch"\n', "pin"),
        ('[privilege]\napproval = "touch"\n[other]\napproval = "pin"\n', "touch"),
        ('[privilege]\napproval = "touch"\napproval = "pin"\n', "pin"),
        ("[privilege]\napproval = touch\n", "pin"),
        ('[ privilege ]\napproval = "touch"\n', "touch"),
        ('[privilege.extra]\napproval = "touch"\n', "pin"),
        ("[privilege]\napproval = 1\n", "pin"),
        ("[privilege]\napproval = true\n", "pin"),
        ('[polkit]\nlabel-style = reverse\n[privilege]\napproval = "touch"\n', "pin"),
        (
            '[polkit]\nlabel-style = "reverse"\n[font]\nbase-size = 12\n'
            '[privilege]\napproval = "touch"\n',
            "touch",
        ),
        ('[privilege]\napproval = "touch "\n', "pin"),
        ('[privilege]\napproval = "Touch"\n', "pin"),
        ('[[privilege]]\napproval = "touch"\n', "pin"),
        ('[privilege]\napproval = "touch"\n[privilege]\napproval = "touch"\n', "pin"),
        ('privilege.extra = "x"\n[privilege]\napproval = "touch"\n', "pin"),
        ('[[privilege]]\nname = "a"\n[privilege]\napproval = "touch"\n', "pin"),
        ('[privilege]\napproval = "touch"\n[[privilege]]\nname = "a"\n', "pin"),
        (
            '[font]\nbase-size = 12\n[font]\nbase-size = 13\n[privilege]\napproval = "touch"\n',
            "pin",
        ),
        ('[privilege.extra]\nname = "x"\n[privilege]\napproval = "touch"\n', "touch"),
        ('[privilege]\napproval = "touch"\n[privilege.extra]\nname = "x"\n', "touch"),
        (
            '[[products]]\nname = "a"\n[[products]]\nname = "b"\n[privilege]\napproval = "touch"\n',
            "touch",
        ),
        ('privilege.approval = "touch"\n', "touch"),
        ('privilege.extra.child = "x"\n[privilege]\napproval = "touch"\n', "pin"),
        (
            '[privilege]\nextra.child = "x"\napproval = "touch"\n[privilege.extra]\nname = "y"\n',
            "pin",
        ),
        ('[privilege]\nextra.child = "x"\napproval = "touch"\n', "touch"),
        ('"privilege.approval" = "touch"\n', "pin"),
        ("'privilege.approval' = 'touch'\n", "pin"),
        ('"privilege.extra" = "x"\n[privilege]\napproval = "touch"\n', "touch"),
        ('["privilege"]\napproval = "touch"\n', "touch"),
    ],
)
def test_approval_setting_follows_the_privilege_table(
    tmp_path: Path, text: str, expected: str
) -> None:
    """The same file states the C++ reader accepts. Touch is the privilege approval or the root key."""
    path = tmp_path / "shell.toml"
    path.write_text(text, encoding="utf-8")
    assert approval_verification_setting(path) == expected

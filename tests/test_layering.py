"""The flat root half and the authprompts package import each other only in the allowed direction.

Sprawl checks the package's own subpackages; the root-installed files (lib/, polkit-dialog/fido_locks.py)
are loose, so this test is what keeps them free of the package, and keeps the root-only editors
(pam_edit, system_apply, auth_apply) out of the subpackages that must not touch PAM.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROOT_HALF = ("pam_waiter", "pam_edit", "system_apply", "auth_apply", "fido_locks")
ROOT_HALF_FILES = [
    *sorted((REPO / "lib").glob("*.py")),
    REPO / "polkit-dialog/fido_locks.py",
]
# Which flat root-half modules each subpackage may import. fido_locks is allowed everywhere it
# is read-only key facts (sprawl's polkit-dialog-helpers charter); pam_waiter only where turns and
# the polkit companion need it; the PAM editors only in the programs that drive the root step.
ALLOWED: dict[str, set[str]] = {
    "base": set[str](),
    "turns": {"pam_waiter", "fido_locks"},
    "ssh": set[str](),
    "polkit": {"pam_waiter", "pam_edit", "fido_locks"},
    "cli": {"pam_edit", "system_apply"},
    "install": {"pam_edit", "system_apply"},
}


def imported(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


def test_the_root_half_is_exactly_the_five_flat_files() -> None:
    assert sorted(p.stem for p in ROOT_HALF_FILES) == sorted(ROOT_HALF)


def test_no_flat_root_half_file_imports_the_package() -> None:
    for path in ROOT_HALF_FILES:
        assert "authprompts" not in imported(path), path.name
        assert imported(path) & {"install", "tools"} == set(), path.name


def test_package_files_import_only_the_root_half_modules_their_subpackage_may() -> None:
    wrong = [
        f"{path.relative_to(REPO)}: {sorted(extra)}"
        for sub, allowed in ALLOWED.items()
        for path in sorted((REPO / "authprompts" / sub).glob("*.py"))
        if (extra := imported(path) & set(ROOT_HALF) - allowed)
    ]
    assert not wrong
    assert set(ALLOWED) == {
        p.name
        for p in (REPO / "authprompts").iterdir()
        if p.is_dir() and p.name != "__pycache__"
    }

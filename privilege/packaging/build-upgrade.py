"""Build the fixed, isolated root upgrade coordinator."""

from __future__ import annotations

import argparse
import ast
import hashlib
import os
import stat
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence

MODULES: Final = ("upgrade", "upgrade_journal", "upgrade_records", "upgrade_plan")
ENTRYPOINT: Final = (
    b"from privilege.packaging.upgrade import main\nraise SystemExit(main())\n"
)


def sources(source_root: Path) -> dict[str, bytes]:
    """Read the complete fixed closure and reject other runtime imports."""
    result = {
        "__main__.py": ENTRYPOINT,
        "privilege/__init__.py": b"",
        "privilege/packaging/__init__.py": b"",
    }
    allowed = {f"privilege.packaging.{name}" for name in MODULES}
    for name in MODULES:
        path = source_root / f"{name}.py"
        details = path.lstat()
        if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
            raise ValueError(f"unsafe upgrade source: {name}")
        contents = path.read_bytes()
        if not 0 < len(contents) <= 1_048_576:
            raise ValueError(f"invalid upgrade source size: {name}")
        tree = ast.parse(contents, filename=str(path))
        for node in ast.walk(tree):
            imports: tuple[str, ...] = ()
            if isinstance(node, ast.Import):
                imports = tuple(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level or node.module is None:
                    raise ValueError("relative upgrade imports are forbidden")
                imports = (node.module,)
            for imported in imports:
                if (
                    imported not in allowed
                    and imported.split(".", 1)[0] not in sys.stdlib_module_names
                ):
                    raise ValueError(f"unbundled upgrade import: {imported}")
        result[f"privilege/packaging/{name}.py"] = contents
    return result


def build_upgrade(*, source_root: Path, destination: Path) -> str:
    """Publish a deterministic executable zipapp from reviewed sources."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise ValueError("unsafe upgrade destination")
    members = sources(source_root)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    path = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(b"#!/usr/bin/python3 -I\n")
        with zipfile.ZipFile(
            path, "a", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            for name, contents in sorted(members.items()):
                member = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                member.create_system = 3
                member.external_attr = 0o100644 << 16
                member.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(member, contents)
        path.chmod(0o755)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        path.replace(destination)
        return digest
    finally:
        path.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build-upgrade")
    parser.add_argument("destination", type=Path)
    parser.add_argument(
        "--source-root", type=Path, default=Path(__file__).resolve().parent
    )
    arguments = parser.parse_args(argv)
    print(
        build_upgrade(
            source_root=arguments.source_root, destination=arguments.destination
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

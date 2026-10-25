"""Build the isolated scoped-relay launcher used by the fixed remote command."""

from __future__ import annotations

import argparse
import ast
import hashlib
import tempfile
import zipfile
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Final, override

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence


_MODULES: Final = ("privilege_local_channel", "privilege_scoped_relay_client")
_ENTRY: Final = b"import sys\nfrom privilege_scoped_relay_client import main\nraise SystemExit(main(sys.argv[1:]))\n"
_SHEBANG: Final = b"#!/usr/bin/python3 -I\n"
_STAMP: Final = (1980, 1, 1, 0, 0, 0)


class ScopedRelayLaunchBundleError(ValueError):
    """The fixed relay-launch closure or destination is unsafe."""


class _Imports(ast.NodeVisitor):
    def __init__(self) -> None:
        self.modules: set[str] = set()

    @override
    def visit_If(self, node: ast.If) -> None:
        if isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            for statement in node.orelse:
                self.visit(statement)
            return
        self.generic_visit(node)

    @override
    def visit_Import(self, node: ast.Import) -> None:
        self._record(alias.name for alias in node.names)

    @override
    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is not None:
            self._record((node.module,))

    def _record(self, names: Iterable[str]) -> None:
        for name in names:
            root = name.split(".", 1)[0]
            if root.startswith("privilege_"):
                self.modules.add(root)


def _sources(root: Path) -> dict[str, bytes]:
    sources: dict[str, bytes] = {}
    imports: set[str] = set()
    for module in _MODULES:
        path = root / f"{module}.py"
        try:
            details = path.lstat()
            if not path.is_file() or path.is_symlink() or details.st_size == 0:
                raise ScopedRelayLaunchBundleError("relay-launch source is unsafe")
            source = path.read_bytes()
            tree = ast.parse(source, filename=path.name)
        except (OSError, SyntaxError) as error:
            raise ScopedRelayLaunchBundleError(
                "relay-launch source cannot be read"
            ) from error
        visitor = _Imports()
        visitor.visit(tree)
        imports.update(visitor.modules)
        sources[module] = source
    missing = imports.difference(_MODULES)
    if missing:
        raise ScopedRelayLaunchBundleError(
            f"relay-launch imports an unbundled module: {', '.join(sorted(missing))}"
        )
    return sources


def _member(name: str) -> zipfile.ZipInfo:
    item = zipfile.ZipInfo(name, date_time=_STAMP)
    item.compress_type = zipfile.ZIP_DEFLATED
    item.external_attr = 0o100644 << 16
    item.create_system = 3
    return item


def build_scoped_relay_launch(*, source_root: Path, destination: Path) -> str:
    """Write the deterministic isolated launcher and return its source digest."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise ScopedRelayLaunchBundleError("relay-launch destination is unsafe")
    sources = _sources(source_root)
    digest = hashlib.sha256()
    for module in _MODULES:
        source = sources[module]
        digest.update(module.encode() + b"\0" + len(source).to_bytes(8, "big") + source)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            delete=False,
        ) as file:
            temporary = file.name
            file.write(_SHEBANG)
        with zipfile.ZipFile(
            temporary,
            "a",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
            strict_timestamps=True,
        ) as archive:
            archive.writestr(_member("__main__.py"), _ENTRY)
            for module in _MODULES:
                archive.writestr(_member(f"{module}.py"), sources[module])
        Path(temporary).chmod(0o755)
        Path(temporary).replace(destination)
        temporary = None
    except OSError as error:
        raise ScopedRelayLaunchBundleError(
            "relay-launch artifact cannot be written"
        ) from error
    finally:
        if temporary is not None:
            with suppress(OSError):
                Path(temporary).unlink()
    return digest.hexdigest()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build-scoped-relay-launch")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path)
    args = parser.parse_args(argv)
    root = (
        Path(__file__).resolve().parents[2] / "lib"
        if args.source_root is None
        else args.source_root
    )
    print(build_scoped_relay_launch(source_root=root, destination=args.destination))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

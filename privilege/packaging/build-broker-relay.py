"""Build the fixed, isolated SSH-to-root-broker relay artifact."""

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
    from collections.abc import Sequence


_SHEBANG: Final = b"#!/usr/bin/python3 -I\n"
_ENTRYPOINT: Final = (
    b"from privilege_broker_relay import main\nraise SystemExit(main())\n"
)
_TIMESTAMP: Final = (1980, 1, 1, 0, 0, 0)
_MODULES: Final = ("privilege_broker_relay", "privilege_local_channel")


class BrokerRelayBundleError(ValueError):
    """The reviewed relay source closure or output path is unsafe."""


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
        for alias in node.names:
            self._record(alias.name)

    @override
    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is not None:
            self._record(node.module)

    def _record(self, name: str) -> None:
        module = name.split(".", 1)[0]
        if module.startswith("privilege_"):
            self.modules.add(module)


def _sources(source_root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    imports: set[str] = set()
    for module in _MODULES:
        path = source_root / f"{module}.py"
        try:
            details = path.lstat()
            if not path.is_file() or path.is_symlink() or details.st_size == 0:
                raise BrokerRelayBundleError(f"unsafe broker-relay source: {path}")
            source = path.read_bytes()
            tree = ast.parse(source, filename=path.name)
        except (OSError, SyntaxError) as error:
            raise BrokerRelayBundleError(
                f"broker-relay source cannot be read: {path}"
            ) from error
        visitor = _Imports()
        visitor.visit(tree)
        imports.update(visitor.modules)
        result[module] = source
    missing = imports.difference(_MODULES)
    if missing:
        raise BrokerRelayBundleError(
            f"broker-relay imports an unbundled module: {', '.join(sorted(missing))}"
        )
    return result


def _member(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=_TIMESTAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    info.create_system = 3
    return info


def build_broker_relay(*, source_root: Path, destination: Path) -> str:
    """Write one deterministic root candidate and return its source SHA-256."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise BrokerRelayBundleError("broker-relay destination is unsafe")
    sources = _sources(source_root)
    digest = hashlib.sha256()
    for module in _MODULES:
        source = sources[module]
        digest.update(
            module.encode("ascii") + b"\0" + len(source).to_bytes(8, "big") + source
        )
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            delete=False,
        ) as temporary:
            temporary_name = temporary.name
            temporary.write(_SHEBANG)
        with zipfile.ZipFile(
            temporary_name,
            mode="a",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
            strict_timestamps=True,
        ) as archive:
            archive.writestr(_member("__main__.py"), _ENTRYPOINT)
            for module in _MODULES:
                archive.writestr(_member(f"{module}.py"), sources[module])
        temporary_path = Path(temporary_name)
        temporary_path.chmod(0o755)
        temporary_path.replace(destination)
        temporary_name = None
    except OSError as error:
        raise BrokerRelayBundleError(
            "broker-relay artifact cannot be written"
        ) from error
    finally:
        if temporary_name is not None:
            with suppress(OSError):
                Path(temporary_name).unlink()
    return digest.hexdigest()


def main(argv: Sequence[str] | None = None) -> int:
    """Build only the reviewed source closure from this repository."""
    parser = argparse.ArgumentParser(prog="build-broker-relay")
    parser.add_argument("destination", type=Path)
    arguments = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[2]
    print(
        build_broker_relay(source_root=repo / "lib", destination=arguments.destination)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

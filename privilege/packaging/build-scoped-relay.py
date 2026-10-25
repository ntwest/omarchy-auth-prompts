"""Build the isolated root-owned scoped-relay zip application.

The relay runs after the native scope launcher has dropped it to ``ntw``.  It
therefore cannot import its code from a user-managed release directory.  This
builder puts the reviewed relay and its complete static ``privilege_*`` import
closure in one deterministic zip application whose interpreter runs isolated.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import tempfile
import zipfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, override

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence


_SHEBANG: Final = b"#!/usr/bin/python3 -I\n"
_ZIP_TIMESTAMP: Final = (1980, 1, 1, 0, 0, 0)
_ENTRYPOINT_NAME: Final = "__main__.py"
_ENTRYPOINT_SOURCE: Final = (
    b"from privilege_scoped_relay import main\nraise SystemExit(main())\n"
)

# Keep this source list explicit.  ``_runtime_imports`` below rejects a new or
# missing local dependency instead of silently shipping an incomplete root app.
RELAY_MODULES: Final = (
    "privilege_local_channel",
    "privilege_origin_relay_client",
    "privilege_origin_v2",
    "privilege_origin_wire",
    "privilege_protocol",
    "privilege_protocol_v2",
    "privilege_requester_proof_wire",
    "privilege_scoped_relay",
    "privilege_seat_wire",
    "privilege_target_admission_probe",
    "privilege_target_exchange",
)


class ScopedRelayBundleError(ValueError):
    """The relay sources cannot make one complete deterministic artifact."""


@dataclass(frozen=True, slots=True)
class ScopedRelayBundle:
    """The output path and source digest for one built relay artifact."""

    path: Path
    source_sha256: str


def _module_path(source_root: Path, module: str) -> Path:
    if module not in RELAY_MODULES:
        raise ScopedRelayBundleError(f"unexpected scoped-relay module: {module}")
    path = source_root / f"{module}.py"
    try:
        details = path.lstat()
    except OSError as error:
        raise ScopedRelayBundleError(
            f"scoped-relay source is missing: {path}"
        ) from error
    if not path.is_file() or path.is_symlink() or details.st_size == 0:
        raise ScopedRelayBundleError(f"scoped-relay source is unsafe: {path}")
    return path


def _runtime_imports(source: bytes, *, module: str) -> frozenset[str]:
    try:
        tree = ast.parse(source, filename=f"{module}.py")
    except SyntaxError as error:
        raise ScopedRelayBundleError(
            f"scoped-relay source does not parse: {module}"
        ) from error
    collector = _RuntimeImportCollector()
    collector.visit(tree)
    return frozenset(collector.modules)


class _RuntimeImportCollector(ast.NodeVisitor):
    """Collect runtime imports while excluding ``if TYPE_CHECKING`` blocks."""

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


def relay_sources(source_root: Path) -> dict[str, bytes]:
    """Load precisely the reviewed static import closure for the relay."""
    sources: dict[str, bytes] = {}
    imported: set[str] = set()
    for module in RELAY_MODULES:
        path = _module_path(source_root, module)
        try:
            source = path.read_bytes()
        except OSError as error:
            raise ScopedRelayBundleError(
                f"scoped-relay source cannot be read: {path}"
            ) from error
        sources[module] = source
        imported.update(_runtime_imports(source, module=module))
    missing = imported.difference(RELAY_MODULES)
    if missing:
        names = ", ".join(sorted(missing))
        raise ScopedRelayBundleError(
            f"scoped-relay imports an unbundled module: {names}"
        )
    return sources


def source_digest(sources: dict[str, bytes]) -> str:
    """Return the unambiguous SHA-256 identity of an exact source manifest."""
    if tuple(sorted(sources)) != RELAY_MODULES:
        raise ScopedRelayBundleError(
            "scoped-relay source manifest differs from the reviewed list"
        )
    digest = hashlib.sha256()
    for module in RELAY_MODULES:
        source = sources[module]
        digest.update(module.encode("ascii"))
        digest.update(b"\0")
        digest.update(len(source).to_bytes(8, "big"))
        digest.update(source)
    return digest.hexdigest()


def _zip_member(name: str, contents: bytes) -> zipfile.ZipInfo:
    member = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
    member.compress_type = zipfile.ZIP_DEFLATED
    member.external_attr = 0o100644 << 16
    member.create_system = 3
    return member


def build_scoped_relay(*, source_root: Path, destination: Path) -> ScopedRelayBundle:
    """Build one byte-stable, isolated zip application without changing root state."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise ScopedRelayBundleError("scoped-relay destination is unsafe")
    sources = relay_sources(source_root)
    digest = source_digest(sources)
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
            archive.writestr(
                _zip_member(_ENTRYPOINT_NAME, _ENTRYPOINT_SOURCE), _ENTRYPOINT_SOURCE
            )
            for module in RELAY_MODULES:
                archive.writestr(
                    _zip_member(f"{module}.py", sources[module]), sources[module]
                )
        temporary_path = Path(temporary_name)
        temporary_path.chmod(0o755)
        temporary_path.replace(destination)
        temporary_name = None
    except OSError as error:
        raise ScopedRelayBundleError(
            "scoped-relay artifact cannot be written"
        ) from error
    finally:
        if temporary_name is not None:
            with suppress(OSError):
                Path(temporary_name).unlink()
    return ScopedRelayBundle(path=destination, source_sha256=digest)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="build-scoped-relay")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Build the root artifact and print only its source digest."""
    arguments = _parser().parse_args(argv)
    source_root = arguments.source_root
    if source_root is None:
        source_root = Path(__file__).resolve().parents[2] / "lib"
    result = build_scoped_relay(
        source_root=source_root, destination=arguments.destination
    )
    print(result.source_sha256)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

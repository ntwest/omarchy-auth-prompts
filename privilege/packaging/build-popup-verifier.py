"""Build the fixed, isolated root popup-verifier artifact."""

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


_SHEBANG: Final = b"#!/usr/bin/python3 -I\n"
_ENTRYPOINT: Final = (
    b"from privilege_popup_verifier_entry import main\nraise SystemExit(main())\n"
)
_ZIP_TIMESTAMP: Final = (1980, 1, 1, 0, 0, 0)
POPUP_VERIFIER_MODULES: Final = (
    "privilege_popup_admission_wire",
    "privilege_popup_card_wire",
    "privilege_popup_context_socket",
    "privilege_popup_verifier",
    "privilege_popup_verifier_entry",
    "privilege_protocol",
)


class PopupVerifierBundleError(ValueError):
    """The popup-verifier sources cannot make one safe root artifact."""


class _RuntimeImportCollector(ast.NodeVisitor):
    """Collect local runtime imports while skipping annotation-only blocks."""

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
            module = name.split(".", 1)[0]
            if module.startswith("privilege_"):
                self.modules.add(module)


def _source_path(source_root: Path, module: str) -> Path:
    if module not in POPUP_VERIFIER_MODULES:
        raise PopupVerifierBundleError(f"unexpected popup-verifier module: {module}")
    path = source_root / f"{module}.py"
    try:
        details = path.lstat()
    except OSError as error:
        raise PopupVerifierBundleError(
            f"popup-verifier source is missing: {path}"
        ) from error
    if not path.is_file() or path.is_symlink() or details.st_size == 0:
        raise PopupVerifierBundleError(f"popup-verifier source is unsafe: {path}")
    return path


def popup_verifier_sources(source_root: Path) -> dict[str, bytes]:
    """Load exactly the fixed popup-verifier import closure."""
    sources: dict[str, bytes] = {}
    imports: set[str] = set()
    for module in POPUP_VERIFIER_MODULES:
        path = _source_path(source_root, module)
        try:
            source = path.read_bytes()
            tree = ast.parse(source, filename=path.name)
        except (OSError, SyntaxError) as error:
            raise PopupVerifierBundleError(
                f"popup-verifier source cannot be read: {path}"
            ) from error
        collector = _RuntimeImportCollector()
        collector.visit(tree)
        imports.update(collector.modules)
        sources[module] = source
    missing = imports.difference(POPUP_VERIFIER_MODULES)
    if missing:
        raise PopupVerifierBundleError(
            f"popup-verifier imports an unbundled module: {', '.join(sorted(missing))}"
        )
    return sources


def source_digest(sources: dict[str, bytes]) -> str:
    """Return the canonical source identity for one exact module manifest."""
    if tuple(sorted(sources)) != POPUP_VERIFIER_MODULES:
        raise PopupVerifierBundleError(
            "popup-verifier source manifest differs from the reviewed list"
        )
    digest = hashlib.sha256()
    for module in POPUP_VERIFIER_MODULES:
        source = sources[module]
        digest.update(module.encode("ascii"))
        digest.update(b"\0")
        digest.update(len(source).to_bytes(8, "big"))
        digest.update(source)
    return digest.hexdigest()


def _zip_member(name: str) -> zipfile.ZipInfo:
    member = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
    member.compress_type = zipfile.ZIP_DEFLATED
    member.external_attr = 0o100644 << 16
    member.create_system = 3
    return member


def build_popup_verifier(*, source_root: Path, destination: Path) -> str:
    """Write one deterministic zipapp without touching installed root state."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise PopupVerifierBundleError("popup-verifier destination is unsafe")
    sources = popup_verifier_sources(source_root)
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
            archive.writestr(_zip_member("__main__.py"), _ENTRYPOINT)
            for module in POPUP_VERIFIER_MODULES:
                archive.writestr(_zip_member(f"{module}.py"), sources[module])
        temporary_path = Path(temporary_name)
        temporary_path.chmod(0o755)
        temporary_path.replace(destination)
        temporary_name = None
    except OSError as error:
        raise PopupVerifierBundleError(
            "popup-verifier artifact cannot be written"
        ) from error
    finally:
        if temporary_name is not None:
            with suppress(OSError):
                Path(temporary_name).unlink()
    return digest


def main(argv: Sequence[str] | None = None) -> int:
    """Build from only this checkout's reviewed static source closure."""
    parser = argparse.ArgumentParser(prog="build-popup-verifier")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path)
    arguments = parser.parse_args(argv)
    source_root = (
        Path(__file__).resolve().parents[2] / "lib"
        if arguments.source_root is None
        else arguments.source_root
    )
    print(
        build_popup_verifier(source_root=source_root, destination=arguments.destination)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

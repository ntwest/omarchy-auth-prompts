"""Build the fixed, isolated root inbox-approval artifact."""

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
    b"from privilege_inbox_approval_entry import main\nraise SystemExit(main())\n"
)
_ZIP_TIMESTAMP: Final = (1980, 1, 1, 0, 0, 0)
INBOX_APPROVAL_MODULES: Final = (
    "agent_context",
    "fido_locks",
    "pam_waiter",
    "privilege_approval_turns",
    "privilege_challenge",
    "privilege_challenge_v2",
    "privilege_enrollment",
    "privilege_inbox_approval_entry",
    "privilege_inbox_freshness",
    "privilege_inbox_helper",
    "privilege_inbox_helper_entry",
    "privilege_inbox_helper_wire",
    "privilege_origin_v2",
    "privilege_pin",
    "privilege_popup",
    "privilege_popup_adapter",
    "privilege_popup_admission_wire",
    "privilege_protocol",
    "privilege_protocol_v2",
    "privilege_root_seat_controller",
    "privilege_root_seat_session",
    "privilege_safe_logging",
    "privilege_seat",
    "privilege_seat_admission_channel",
    "privilege_seat_admission_client",
    "privilege_seat_admission_wire",
    "privilege_seat_approval_session",
    "privilege_seat_signing_client",
    "privilege_seat_signing_wire",
    "privilege_seat_v2",
    "privilege_seat_wire",
    "privilege_ssh",
    "privilege_target_admission_probe",
    "privilege_target_client",
    "privilege_target_exchange",
    "privilege_target_verifier",
    "procs",
    "seat_policy",
    "settings",
    "sshkey",
    "textutil",
    "turns",
)


class PopupVerifierBundleError(ValueError):
    """The inbox-approval sources cannot make one safe root artifact."""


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
            self.modules.add(module)


def _source_path(source_root: Path, module: str) -> Path:
    if module not in INBOX_APPROVAL_MODULES:
        raise PopupVerifierBundleError(f"unexpected inbox-approval module: {module}")
    path = (
        source_root.parent / "polkit-dialog" / f"{module}.py"
        if module == "fido_locks"
        else source_root / f"{module}.py"
    )
    try:
        details = path.lstat()
    except OSError as error:
        raise PopupVerifierBundleError(
            f"inbox-approval source is missing: {path}"
        ) from error
    if not path.is_file() or path.is_symlink() or details.st_size == 0:
        raise PopupVerifierBundleError(f"inbox-approval source is unsafe: {path}")
    return path


def inbox_approval_sources(source_root: Path) -> dict[str, bytes]:
    """Load exactly the fixed inbox-approval import closure."""
    sources: dict[str, bytes] = {}
    imports: set[str] = set()
    for module in INBOX_APPROVAL_MODULES:
        path = _source_path(source_root, module)
        try:
            source = path.read_bytes()
            tree = ast.parse(source, filename=path.name)
        except (OSError, SyntaxError) as error:
            raise PopupVerifierBundleError(
                f"inbox-approval source cannot be read: {path}"
            ) from error
        collector = _RuntimeImportCollector()
        collector.visit(tree)
        imports.update(collector.modules)
        sources[module] = source
    missing = {
        module
        for module in imports.difference(INBOX_APPROVAL_MODULES)
        if module.startswith("privilege_")
        or (source_root / f"{module}.py").exists()
        or (source_root.parent / "polkit-dialog" / f"{module}.py").exists()
    }
    if missing:
        raise PopupVerifierBundleError(
            f"inbox-approval imports an unbundled module: {', '.join(sorted(missing))}"
        )
    return sources


def source_digest(sources: dict[str, bytes]) -> str:
    """Return the canonical source identity for one exact module manifest."""
    if tuple(sorted(sources)) != INBOX_APPROVAL_MODULES:
        raise PopupVerifierBundleError(
            "inbox-approval source manifest differs from the reviewed list"
        )
    digest = hashlib.sha256()
    for module in INBOX_APPROVAL_MODULES:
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


def build_inbox_approval(*, source_root: Path, destination: Path) -> str:
    """Write one deterministic zipapp without touching installed root state."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise PopupVerifierBundleError("inbox-approval destination is unsafe")
    sources = inbox_approval_sources(source_root)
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
            for module in INBOX_APPROVAL_MODULES:
                archive.writestr(_zip_member(f"{module}.py"), sources[module])
        temporary_path = Path(temporary_name)
        temporary_path.chmod(0o755)
        temporary_path.replace(destination)
        temporary_name = None
    except OSError as error:
        raise PopupVerifierBundleError(
            "inbox-approval artifact cannot be written"
        ) from error
    finally:
        if temporary_name is not None:
            with suppress(OSError):
                Path(temporary_name).unlink()
    return digest


def main(argv: Sequence[str] | None = None) -> int:
    """Build from only this checkout's reviewed static source closure."""
    parser = argparse.ArgumentParser(prog="build-inbox-approval")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path)
    arguments = parser.parse_args(argv)
    source_root = (
        Path(__file__).resolve().parents[2] / "lib"
        if arguments.source_root is None
        else arguments.source_root
    )
    print(
        build_inbox_approval(source_root=source_root, destination=arguments.destination)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

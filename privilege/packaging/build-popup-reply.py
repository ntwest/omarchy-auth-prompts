"""Build the fixed, isolated root popup-reply artifact."""

from __future__ import annotations

import argparse
import hashlib
import tempfile
import zipfile
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence


_SHEBANG: Final = b"#!/usr/bin/python3 -I\n"
_ENTRYPOINT: Final = (
    b"from privilege_popup_reply_entry import main\nraise SystemExit(main())\n"
)
_ZIP_TIMESTAMP: Final = (1980, 1, 1, 0, 0, 0)
_MODULE = "privilege_popup_reply_entry"


class PopupReplyBundleError(ValueError):
    """The popup-reply source cannot make one safe root artifact."""


def _source(source_root: Path) -> bytes:
    path = source_root / f"{_MODULE}.py"
    try:
        details = path.lstat()
        contents = path.read_bytes()
    except OSError as error:
        raise PopupReplyBundleError("popup-reply source is missing") from error
    if (
        not path.is_file()
        or path.is_symlink()
        or not contents
        or details.st_size != len(contents)
    ):
        raise PopupReplyBundleError("popup-reply source is unsafe")
    return contents


def _member(name: str) -> zipfile.ZipInfo:
    member = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
    member.compress_type = zipfile.ZIP_DEFLATED
    member.external_attr = 0o100644 << 16
    member.create_system = 3
    return member


def build_popup_reply(*, source_root: Path, destination: Path) -> str:
    """Write the deterministic root candidate without touching installed state."""
    if (
        not destination.parent.is_dir()
        or destination.parent.is_symlink()
        or destination.is_symlink()
    ):
        raise PopupReplyBundleError("popup-reply destination is unsafe")
    source = _source(source_root)
    digest = hashlib.sha256(source).hexdigest()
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
            archive.writestr(_member(f"{_MODULE}.py"), source)
        Path(temporary_name).chmod(0o755)
        Path(temporary_name).replace(destination)
        temporary_name = None
    except OSError as error:
        raise PopupReplyBundleError("popup-reply artifact cannot be written") from error
    finally:
        if temporary_name is not None:
            with suppress(OSError):
                Path(temporary_name).unlink()
    return digest


def main(argv: Sequence[str] | None = None) -> int:
    """Build the artifact from this checkout's single fixed runtime module."""
    parser = argparse.ArgumentParser(prog="build-popup-reply")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path)
    arguments = parser.parse_args(argv)
    source_root = (
        Path(__file__).resolve().parents[2] / "lib"
        if arguments.source_root is None
        else arguments.source_root
    )
    print(build_popup_reply(source_root=source_root, destination=arguments.destination))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

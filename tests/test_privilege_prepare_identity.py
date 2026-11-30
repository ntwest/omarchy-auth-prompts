"""Software broker identity preparation remains isolated from live feature state."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from types import ModuleType


class _IdentityModule(Protocol):
    IdentityPreparationError: type[Exception]

    def main(self, arguments: list[str]) -> int: ...

    def prepare(
        self,
        machine: str,
        *,
        root_path: Path,
        required_uid: int,
        hostname: str,
    ) -> Path: ...


def _is_identity_module(module: ModuleType) -> TypeGuard[_IdentityModule]:
    return callable(getattr(module, "prepare", None)) and callable(
        getattr(module, "IdentityPreparationError", None)
    )


def _module() -> _IdentityModule:
    path = (
        Path(__file__).resolve().parent.parent
        / "privilege/packaging/prepare-identity.py"
    )
    loader = SourceFileLoader("privilege_prepare_identity", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_identity_module(module):
        raise RuntimeError("identity helper has an invalid test interface")
    return module


def _root(host_tmp_path: Path) -> Path:
    root = host_tmp_path / "bootstrap"
    root.mkdir(mode=0o700)
    return root


def test_prepare_creates_a_stable_software_ed25519_identity(host_tmp_path: Path) -> None:
    module = _module()
    root = _root(host_tmp_path)

    first = module.prepare(
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
    )
    first_facts = json.loads(first.read_text(encoding="ascii"))
    second = module.prepare(
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
    )

    assert second == first
    assert json.loads(second.read_text(encoding="ascii")) == first_facts
    assert first_facts["machine_id"] == "main"
    assert len(first_facts["root_software_public_blob"]) == 68
    assert first_facts["root_software_fingerprint"].startswith("SHA256:")
    assert len(first_facts["boot_sha256"]) == 64
    directory = root / "main"
    assert stat.S_IMODE((directory / "broker_ed25519").stat().st_mode) == 0o600
    assert stat.S_IMODE((directory / "broker_ed25519.pub").stat().st_mode) == 0o600
    assert (directory / ".nobackup").is_file()
    assert "PRIVATE" not in first.read_text(encoding="ascii")


def test_prepare_refuses_a_nonroot_identity_operation_before_writing(
    host_tmp_path: Path,
) -> None:
    module = _module()
    root = _root(host_tmp_path)

    with pytest.raises(module.IdentityPreparationError, match="real and effective UID"):
        module.prepare(
            "main",
            root_path=root,
            required_uid=os.getuid() + 1,
            hostname="omarchy-main",
        )

    assert not list(root.iterdir())


def test_prepare_refuses_a_hostname_that_does_not_match_the_machine(
    host_tmp_path: Path,
) -> None:
    module = _module()
    root = _root(host_tmp_path)

    with pytest.raises(module.IdentityPreparationError, match="hostname"):
        module.prepare(
            "laptop",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
        )

    assert not list(root.iterdir())


def test_prepare_refuses_a_symlinked_machine_directory(host_tmp_path: Path) -> None:
    module = _module()
    root = _root(host_tmp_path)
    outside = host_tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (root / "main").symlink_to(outside, target_is_directory=True)

    with pytest.raises(module.IdentityPreparationError, match="unsafe"):
        module.prepare(
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
        )

    assert not list(outside.iterdir())


@pytest.mark.parametrize("symlink", [False, True])
def test_prepare_refuses_an_unsafe_ancestor_before_creating_identity(
    host_tmp_path: Path, symlink: bool
) -> None:
    module = _module()
    unsafe = host_tmp_path / "unsafe"
    unsafe.mkdir(mode=0o700)
    if symlink:
        linked = host_tmp_path / "linked"
        linked.symlink_to(unsafe, target_is_directory=True)
        ancestor = linked
    else:
        unsafe.chmod(0o777)
        ancestor = unsafe
    staging = ancestor / "staging"
    staging.mkdir(mode=0o700)
    root = staging / "bootstrap"

    with pytest.raises(module.IdentityPreparationError, match="unsafe"):
        module.prepare(
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
        )

    assert not root.exists()


def test_prepare_rolls_back_a_private_key_when_public_publication_fails(
    host_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    root = _root(host_tmp_path)
    original_link = os.link
    calls = 0

    def fail_public_link(source: Path, target: Path, *, follow_symlinks: bool) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("public link refused")
        original_link(source, target, follow_symlinks=follow_symlinks)

    with monkeypatch.context() as patched:
        patched.setattr(os, "link", fail_public_link)
        with pytest.raises(module.IdentityPreparationError, match="cannot be staged"):
            module.prepare(
                "main",
                root_path=root,
                required_uid=os.getuid(),
                hostname="omarchy-main",
            )

    directory = root / "main"
    assert not (directory / "broker_ed25519").exists()
    assert not (directory / "broker_ed25519.pub").exists()
    assert module.prepare(
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
    ).is_file()


def test_prepare_refuses_a_public_file_that_differs_from_the_existing_key(
    host_tmp_path: Path,
) -> None:
    module = _module()
    root = _root(host_tmp_path)
    facts = module.prepare(
        "basement",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-basement",
    )
    public = root / "basement/broker_ed25519.pub"
    public.write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    )

    with pytest.raises(module.IdentityPreparationError, match="public key differs"):
        module.prepare(
            "basement",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-basement",
        )

    assert facts.read_text(encoding="ascii")


def test_prepare_accepts_the_asus_hostname(host_tmp_path: Path) -> None:
    module = _module()

    facts = module.prepare(
        "asus",
        root_path=_root(host_tmp_path),
        required_uid=os.getuid(),
        hostname="omarchy-asus-l203m",
    )

    assert facts.is_file()


def test_main_prints_public_facts_instead_of_a_root_only_path(
    host_tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    facts = host_tmp_path / "identity.json"
    facts.write_text('{"machine_id":"main"}\n', encoding="ascii")

    def prepared(machine: str) -> Path:
        del machine
        return facts

    monkeypatch.setattr(module, "prepare", prepared)

    assert module.main(["main"]) == 0
    assert capsys.readouterr().out == facts.read_text(encoding="ascii")

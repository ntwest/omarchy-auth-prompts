"""Tests for the public SSH touch-only persistence installer."""

from __future__ import annotations

import base64
import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType


@pytest.fixture(autouse=True)
def local_handle_public_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """The production command reads a local handle; the fixture stores its public half beside it."""

    def extract(argv: tuple[str, ...], **_: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv, 0, stdout=Path(argv[-1] + ".pub").read_text(encoding="utf-8")
        )

    monkeypatch.setattr(subprocess, "run", extract)


class _Module(Protocol):
    InstallError: type[Exception]

    def check(
        self, home: Path, bundle_root: Path, hostname: str
    ) -> tuple[object, tuple[str, ...]]: ...

    def apply(
        self,
        home: Path,
        bundle_root: Path,
        hostname: str,
        *,
        writer: Callable[[Path, bytes], None] | None = None,
    ) -> tuple[str, ...]: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return all(hasattr(value, name) for name in ("InstallError", "check", "apply"))


def _module() -> _Module:
    path = Path(__file__).resolve().parent.parent / "ssh/install_touch_ssh.py"
    spec = importlib.util.spec_from_file_location("install_touch_ssh", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert _is_module(module)
    return module


def _public(seed: str) -> tuple[str, str]:
    return "sk-ssh-ed25519@openssh.com", base64.b64encode(
        f"ssh:touch:{seed}".encode()
    ).decode()


def _write(path: Path, contents: str, mode: int = 0o600) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(mode)


def _setup(tmp_path: Path, *, client: bool = True) -> tuple[Path, Path]:
    home = tmp_path / "home"
    ssh = home / ".ssh"
    ssh.mkdir(parents=True, mode=0o700)
    bundle = tmp_path / "bundle/main"
    bundle.mkdir(parents=True)
    first, second, third = _public("0406"), _public("0407"), _public("0408")
    _write(
        bundle / "authorized_keys",
        f"{first[0]} {first[1]} ntw-touch-0406\n{second[0]} {second[1]} ntw-touch-0407\n{third[0]} {third[1]} ntw-touch-0408\n",
    )
    if client:
        _write(bundle / "config", "Host peer\n    User ntw\n")
        _write(
            bundle / "yubikey-aaguids",
            "a" * 32
            + " ~/.ssh/id_ed25519_sk_ntw_touch_0406\n"
            + "b" * 32
            + " ~/.ssh/id_ed25519_sk_ntw_touch_0407\n"
            + "c" * 32
            + " ~/.ssh/id_ed25519_sk_ntw_touch_0408\n",
        )
        for name, public in (
            ("id_ed25519_sk_ntw_touch_0406", first),
            ("id_ed25519_sk_ntw_touch_0407", second),
            ("id_ed25519_sk_ntw_touch_0408", third),
        ):
            _write(ssh / name, "private handle\n")
            _write(ssh / f"{name}.pub", f"{public[0]} {public[1]} {name}\n", 0o644)
    return home, bundle.parent


def test_apply_installs_client_snapshot_and_is_idempotent(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)

    assert module.apply(home, bundle, "main") == (
        "authorized_keys",
        "config",
        "yubikey-aaguids",
    )
    assert module.check(home, bundle, "main")[1] == ()
    assert module.apply(home, bundle, "main") == ()


def test_check_accepts_the_public_mapping_at_mode_0644(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)
    module.apply(home, bundle, "main")
    (home / ".ssh/yubikey-aaguids").chmod(0o644)

    assert module.check(home, bundle, "main")[1] == ()


def test_apply_refuses_unknown_authorization_without_writing(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)
    target = home / ".ssh/authorized_keys"
    _write(target, "ssh-ed25519 unknown extra\n")

    with pytest.raises(module.InstallError, match="outside the approved snapshot"):
        module.apply(home, bundle, "main")

    assert target.read_text(encoding="utf-8") == "ssh-ed25519 unknown extra\n"
    assert not list((home / ".ssh").glob("*.touch-only.bak-*"))


def test_apply_restores_earlier_files_when_a_later_replacement_fails(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)
    ssh = home / ".ssh"
    original = {
        "authorized_keys": (bundle / "main/authorized_keys").read_text(encoding="utf-8").splitlines()[0]
        + "\n",
        "config": "Host old\n",
        "yubikey-aaguids": "old mapping\n",
    }
    for name, contents in original.items():
        _write(ssh / name, contents)
    def fail_config(path: Path, contents: bytes) -> None:
        if path.name == "config" and contents.startswith(b"Host peer"):
            raise OSError("simulated replacement failure")
        path.write_bytes(contents)
        path.chmod(0o600)

    with pytest.raises(module.InstallError, match="earlier files were restored"):
        module.apply(home, bundle, "main", writer=fail_config)

    for name, contents in original.items():
        assert (ssh / name).read_text(encoding="utf-8") == contents


def test_check_refuses_mismatched_touch_public_key_before_writing(
    tmp_path: Path,
) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)
    target = home / ".ssh/id_ed25519_sk_ntw_touch_0406.pub"
    wrong = _public("wrong")
    _write(target, f"{wrong[0]} {wrong[1]} wrong\n", 0o644)

    with pytest.raises(module.InstallError, match="fingerprint does not match"):
        module.check(home, bundle, "main")

    assert target.read_text(encoding="utf-8").endswith("wrong\n")


def test_check_refuses_a_handle_that_does_not_match_its_public_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)
    wrong = _public("wrong-handle")

    def extract(argv: tuple[str, ...], **_: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv, 0, stdout=f"{wrong[0]} {wrong[1]} wrong\n"
        )

    monkeypatch.setattr(subprocess, "run", extract)
    with pytest.raises(module.InstallError, match="fingerprint does not match"):
        module.check(home, bundle, "main")


def test_server_snapshot_needs_no_client_key_handles(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path, client=False)

    assert module.apply(home, bundle, "main") == ("authorized_keys",)
    assert (home / ".ssh/authorized_keys").exists()


def test_check_refuses_missing_or_wrong_mode_key_handle(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)
    (home / ".ssh/id_ed25519_sk_ntw_touch_0407").chmod(0o644)

    with pytest.raises(module.InstallError, match="mode 0644"):
        module.check(home, bundle, "main")


def test_check_refuses_unknown_machine(tmp_path: Path) -> None:
    module = _module()
    home, bundle = _setup(tmp_path)

    with pytest.raises(module.InstallError, match="no SSH snapshot"):
        module.check(home, bundle, "unknown")

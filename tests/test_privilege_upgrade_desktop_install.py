"""Guest-only preparation of the disposable graphical desktop."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from types import ModuleType


class _Module(Protocol):
    DesktopInstallError: type[Exception]

    def prepare_desktop_install(
        self,
        bundle: Path,
        manifest_sha256: str,
        *,
        root_path: Path = ...,
        identity: Callable[[], tuple[int, int]] = ...,
        runner: Callable[..., subprocess.CompletedProcess[bytes]] = ...,
    ) -> dict[str, object]: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return callable(getattr(value, "prepare_desktop_install", None)) and callable(
        getattr(value, "DesktopInstallError", None)
    )


def _is_object_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent
        / "privilege/lab/upgrade-desktop-install.py"
    )
    specification = importlib.util.spec_from_file_location(
        "privilege_upgrade_desktop_install", path
    )
    assert specification is not None
    assert specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("desktop installer has an invalid test interface")
    return module


def _prepared_guest(root: Path) -> None:
    (root / "etc").mkdir(parents=True)
    (root / "etc/omarchy-privilege-lab-guest").write_text("omarchy-privilege-lab-v1\n")
    dmi = root / "sys/devices/virtual/dmi/id"
    dmi.mkdir(parents=True)
    (dmi / "product_name").write_text("PrivilegeLab\n")
    (dmi / "product_serial").write_text("omarchy-privilege-lab-v1\n")
    prepared = root / "var/lib/omarchy-privilege-lab-prepared"
    prepared.parent.mkdir(parents=True)
    prepared.write_bytes(b"")
    (root / "sys/class/net/lo").mkdir(parents=True)
    (root / "sys/bus/usb/devices").mkdir(parents=True)


def _sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _manifest(packages: list[dict[str, object]]) -> bytes:
    return (
        json.dumps(
            {
                "format": 1,
                "keyrings": [
                    {"name": "archlinux.gpg", "sha256": _sha256(b"arch")},
                    {"name": "omarchy.gpg", "sha256": _sha256(b"omarchy")},
                    {"name": "archlinux-trusted", "sha256": _sha256(b"arch trust")},
                    {"name": "omarchy-trusted", "sha256": _sha256(b"omarchy trust")},
                    {"name": "archlinux-revoked", "sha256": _sha256(b"")},
                    {"name": "omarchy-revoked", "sha256": _sha256(b"")},
                ],
                "packages": packages,
                "runtime": {
                    "compositor": "hyprland",
                    "shell_command": [
                        "quickshell",
                        "-n",
                        "-p",
                        "/usr/share/omarchy/shell",
                    ],
                    "session_command": [
                        "uwsm",
                        "start",
                        "-g",
                        "-1",
                        "-e",
                        "-D",
                        "Hyprland",
                        "hyprland.desktop",
                    ],
                },
                "runtime_slice_paths": {
                    "omarchy": [
                        "usr/bin/omarchy",
                        "usr/bin/omarchy-",
                        "usr/share/omarchy/",
                    ],
                    "omarchy-settings": [
                        "etc/fonts/conf.d/50-omarchy.conf",
                        "etc/profile.d/omarchy.sh",
                        "etc/skel/",
                        "usr/local/share/wayland-sessions/omarchy.desktop",
                        "usr/share/fontconfig/conf.avail/50-omarchy.conf",
                        "usr/share/fonts/omarchy/",
                        "usr/share/omarchy/config/omarchy/shell.json",
                    ],
                    "omarchy-themes-intros": ["usr/share/omarchy/themes/"],
                },
                "source_plan_sha256": (
                    "83aab9dc602a7f2d8130f0b114255a3ab334920c447d7c62d556ebc6754e85ee"
                ),
            },
            sort_keys=True,
        ).encode("utf-8")
        + b"\n"
    )


def _bundle(root: Path) -> tuple[Path, bytes]:
    bundle = root / "run/omarchy-privilege-lab/desktop-package-iso"
    archives = bundle / "archives"
    keyrings = bundle / "keyrings"
    archives.mkdir(parents=True)
    keyrings.mkdir()
    for name, contents in {
        "archlinux.gpg": b"arch",
        "omarchy.gpg": b"omarchy",
        "archlinux-trusted": b"arch trust",
        "omarchy-trusted": b"omarchy trust",
        "archlinux-revoked": b"",
        "omarchy-revoked": b"",
    }.items():
        (keyrings / name).write_bytes(contents)
    packages: list[dict[str, object]] = []
    for number in range(182):
        name = "hyprland" if number == 0 else f"normal{number:03d}"
        archive_name = f"{name}-1-1-x86_64.pkg.tar.zst"
        archive = f"signed package {number}".encode()
        signature = f"signature {number}".encode()
        (archives / archive_name).write_bytes(archive)
        (archives / f"{archive_name}.sig").write_bytes(signature)
        packages.append(
            {
                "archive": archive_name,
                "install_kind": "package",
                "name": name,
                "sha256": _sha256(archive),
                "signature_sha256": _sha256(signature),
                "version": "1-1",
            }
        )
    for name in ("omarchy", "omarchy-settings", "omarchy-themes-intros"):
        archive_name = f"{name}-1-1-x86_64.pkg.tar.zst"
        archive = f"signed slice {name}".encode()
        signature = f"slice signature {name}".encode()
        (archives / archive_name).write_bytes(archive)
        (archives / f"{archive_name}.sig").write_bytes(signature)
        packages.append(
            {
                "archive": archive_name,
                "install_kind": "Omarchy-runtime-slice",
                "name": name,
                "sha256": _sha256(archive),
                "signature_sha256": _sha256(signature),
                "version": "1-1",
            }
        )
    manifest = _manifest(packages)
    (bundle / "manifest.json").write_bytes(manifest)
    return bundle, manifest


def _runner(
    commands: list[tuple[str, ...]],
    *,
    omarchy_listing: bytes | None = None,
    reject_slice_signature: bool = False,
) -> Callable[..., subprocess.CompletedProcess[bytes]]:
    def run(
        arguments: Sequence[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        command = tuple(arguments)
        commands.append(command)
        if (
            reject_slice_signature
            and command[0] == "/usr/bin/gpg"
            and "--status-fd" in command
        ):
            return subprocess.CompletedProcess(
                command,
                0,
                b"[GNUPG:] GOODSIG abc signer\n[GNUPG:] VALIDSIG abc\n[GNUPG:] TRUST_UNDEFINED 0 pgp\n",
                b"",
            )
        stdout = b""
        if command[0] == "/usr/bin/gpg" and "--status-fd" in command:
            stdout = b"[GNUPG:] GOODSIG abc signer\n[GNUPG:] VALIDSIG abc\n[GNUPG:] TRUST_FULLY 0 pgp\n"
        if command[:2] == ("/usr/bin/bsdtar", "-tvf"):
            archive = command[2]
            if "omarchy-settings" in archive:
                stdout = (
                    b"-rw-r--r--  0 root root 1 Nov  2 00:00 etc/profile.d/omarchy.sh\n"
                )
            elif "omarchy-themes-intros" in archive:
                stdout = b"-rw-r--r--  0 root root 1 Nov  2 00:00 usr/share/omarchy/themes/intro\n"
            else:
                stdout = (
                    omarchy_listing
                    or b"-rw-r--r--  0 root root 1 Nov  2 00:00 usr/share/omarchy/shell\n"
                )
        return subprocess.CompletedProcess(command, 0, stdout, b"")

    return run


def test_host_guard_refuses_before_reading_the_bundle(tmp_path: Path) -> None:
    module = _module()
    commands: list[tuple[str, ...]] = []
    absent = tmp_path / "not-read"

    with pytest.raises(module.DesktopInstallError, match="actual root"):
        module.prepare_desktop_install(
            absent,
            "0" * 64,
            root_path=tmp_path / "not-a-guest",
            identity=lambda: (1000, 1000),
            runner=_runner(commands),
        )

    assert commands == []


def test_manifest_pin_mismatch_refuses_before_package_commands(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, _manifest_bytes = _bundle(guest)
    commands: list[tuple[str, ...]] = []

    with pytest.raises(module.DesktopInstallError, match="manifest digest"):
        module.prepare_desktop_install(
            bundle,
            "0" * 64,
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands),
        )

    assert not any(command[0] == "/usr/bin/pacman" for command in commands)


def test_partial_bundle_refuses_before_package_commands(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    (bundle / "archives/omarchy-1-1-x86_64.pkg.tar.zst.sig").unlink()
    commands: list[tuple[str, ...]] = []

    with pytest.raises(module.DesktopInstallError, match="signature"):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands),
        )

    assert not any(command[0] == "/usr/bin/pacman" for command in commands)


def test_manifest_symlink_is_refused_before_package_commands(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    replacement = tmp_path / "replacement.json"
    replacement.write_bytes(manifest)
    (bundle / "manifest.json").unlink()
    (bundle / "manifest.json").symlink_to(replacement)
    commands: list[tuple[str, ...]] = []

    with pytest.raises(module.DesktopInstallError, match="manifest is unavailable"):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands),
        )

    assert not any(command[0] == "/usr/bin/pacman" for command in commands)


def test_normal_package_uses_signed_pacman_without_dependency_bypass(
    tmp_path: Path,
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []

    record = module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=_runner(commands),
    )

    pacman = next(
        command
        for command in commands
        if command[0] == "/usr/bin/pacman" and "-U" in command
    )
    assert "--config" in pacman
    assert "-U" in pacman
    assert "--noconfirm" in pacman
    assert "--nodeps" not in pacman
    assert "--nosignature" not in pacman
    assert "TrustAll" not in pacman
    packages = record["packages"]
    assert _is_object_list(packages)
    assert len(packages) == 185
    assert packages[0] == {
        "archive": "hyprland-1-1-x86_64.pkg.tar.zst",
        "install_kind": "package",
        "name": "hyprland",
        "sha256": _sha256(b"signed package 0"),
        "signature_sha256": _sha256(b"signature 0"),
        "version": "1-1",
    }


def test_private_keyring_population_precedes_pacman_keyring_install(
    tmp_path: Path,
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    keyring_present_before_transaction: list[bool] = []
    base_runner = _runner(commands)

    def runner(
        arguments: Sequence[str], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        command = tuple(arguments)
        if command[0] == "/usr/bin/pacman" and "-U" in command:
            keyring_present_before_transaction.append(
                (guest / "usr/share/pacman/keyrings").exists()
            )
        return base_runner(arguments, **kwargs)

    module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=runner,
    )

    population_index = next(
        index
        for index, command in enumerate(commands)
        if command[0] == "/usr/bin/pacman-key" and "--populate" in command
    )
    transaction_index = next(
        index
        for index, command in enumerate(commands)
        if command[0] == "/usr/bin/pacman" and "-U" in command
    )
    population = commands[population_index]
    assert population_index < transaction_index
    assert "--populate-from" in population
    assert population[population.index("--populate-from") + 1] == str(
        guest / "run/omarchy-privilege-lab/desktop-package-stage/keyrings"
    )
    assert "--gpgdir" in population
    assert keyring_present_before_transaction == [False]


def test_all_runtime_slices_are_validated_before_the_package_transaction(
    tmp_path: Path,
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []

    module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=_runner(commands),
    )

    transaction_index = next(
        index
        for index, command in enumerate(commands)
        if command[0] == "/usr/bin/pacman" and "-U" in command
    )
    validation_indices = [
        index
        for index, command in enumerate(commands)
        if command[:2] == ("/usr/bin/bsdtar", "-tvf")
    ]
    extraction_indices = [
        index
        for index, command in enumerate(commands)
        if command[:2] == ("/usr/bin/bsdtar", "-xpf")
    ]
    assert len(validation_indices) == 3
    assert max(validation_indices) < transaction_index < min(extraction_indices)


def test_runtime_slice_parents_are_public_despite_a_private_umask(
    tmp_path: Path,
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    previous_umask = os.umask(0o077)
    try:
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner([]),
        )
    finally:
        os.umask(previous_umask)

    for relative in (
        "usr",
        "usr/share",
        "usr/share/omarchy",
        "etc/profile.d",
    ):
        assert stat.S_IMODE((guest / relative).stat().st_mode) == 0o755


def test_existing_private_runtime_parent_is_refused_without_extraction(
    tmp_path: Path,
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    private_parent = guest / "usr/share/omarchy"
    private_parent.mkdir(parents=True, mode=0o700)
    private_parent.chmod(0o700)
    commands: list[tuple[str, ...]] = []

    with pytest.raises(
        module.DesktopInstallError, match="runtime slice parent is unsafe"
    ):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands),
        )

    assert not any(command[:2] == ("/usr/bin/bsdtar", "-xpf") for command in commands)


def test_normal_package_install_has_a_bounded_extended_timeout(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    timeouts: list[float] = []
    base_runner = _runner(commands)

    def runner(
        arguments: Sequence[str], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        timeout = kwargs.get("timeout")
        assert isinstance(timeout, (int, float))
        timeouts.append(float(timeout))
        return base_runner(arguments, **kwargs)

    module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=runner,
    )

    pacman_index = next(
        index
        for index, command in enumerate(commands)
        if command[0] == "/usr/bin/pacman" and "-U" in command
    )
    assert timeouts[pacman_index] == 600


def test_slice_path_outside_the_fixed_allowlist_refuses_before_pacman(
    tmp_path: Path,
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    listing = b"-rw-r--r--  0 root root 1 Nov  2 00:00 etc/evil.conf\n"

    with pytest.raises(
        module.DesktopInstallError, match="runtime slice contains no allowed payload"
    ):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands, omarchy_listing=listing),
        )

    assert not any(
        command[0] == "/usr/bin/pacman" and "-U" in command for command in commands
    )
    assert not any(command[:2] == ("/usr/bin/bsdtar", "-xpf") for command in commands)


def test_slice_gpg_trust_check_precedes_tar_inspection(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []

    module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=_runner(commands),
    )

    trust_check = next(
        index
        for index, command in enumerate(commands)
        if command[0] == "/usr/bin/gpg" and "--status-fd" in command
    )
    tar_inspection = next(
        index
        for index, command in enumerate(commands)
        if command[:2] == ("/usr/bin/bsdtar", "-tvf")
    )
    assert trust_check < tar_inspection


def test_slice_hardlink_is_refused_before_pacman(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    listing = (
        b"hrw-r--r--  0 root root 1 Nov  2 00:00 "
        b"usr/share/omarchy/hard link to usr/share/omarchy/shell\n"
    )

    with pytest.raises(module.DesktopInstallError, match="hardlinks"):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands, omarchy_listing=listing),
        )

    assert not any(
        command[0] == "/usr/bin/pacman" and "-U" in command for command in commands
    )
    assert not any(command[:2] == ("/usr/bin/bsdtar", "-xpf") for command in commands)


def test_untrusted_slice_refuses_before_tar_or_package_install(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    with pytest.raises(
        module.DesktopInstallError, match="signature is not fully trusted"
    ):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands, reject_slice_signature=True),
        )
    assert not any(command[0] == "/usr/bin/bsdtar" for command in commands)
    assert not any(
        command[0] == "/usr/bin/pacman" and "-U" in command for command in commands
    )


def test_sysfs_dmi_advertised_size_is_not_content_length(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    original_fstat = os.fstat

    def sysfs_fstat(descriptor: int) -> os.stat_result:
        actual = original_fstat(descriptor)
        target = str(Path(f"/proc/self/fd/{descriptor}").readlink())
        if "/sys/devices/virtual/dmi/id/" in target:
            fields = list(actual)
            fields[6] = 4096
            return os.stat_result(fields)
        return actual

    monkeypatch.setattr(os, "fstat", sysfs_fstat)
    module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=_runner([]),
    )


def test_full_package_payload_outside_runtime_slice_is_omitted(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    listing = (
        b"-rw-r--r--  0 root root 1 Nov  2 00:00 usr/share/omarchy/shell\n"
        b"-rw-r--r--  0 root root 1 Nov  2 00:00 etc/evil.conf\n"
    )
    module.prepare_desktop_install(
        bundle,
        _sha256(manifest),
        root_path=guest,
        identity=lambda: (0, 0),
        runner=_runner(commands, omarchy_listing=listing),
    )
    extracts = [
        command for command in commands if command[:2] == ("/usr/bin/bsdtar", "-xpf")
    ]
    assert extracts
    assert all("etc/evil.conf" not in command for command in extracts)


def test_runtime_slice_link_cannot_escape_selected_payload(tmp_path: Path) -> None:
    module = _module()
    guest = tmp_path / "guest"
    _prepared_guest(guest)
    bundle, manifest = _bundle(guest)
    commands: list[tuple[str, ...]] = []
    listing = b"lrwxrwxrwx  0 root root 0 Nov  2 00:00 usr/share/omarchy/link -> /etc/shadow\n"

    with pytest.raises(module.DesktopInstallError, match="link escapes"):
        module.prepare_desktop_install(
            bundle,
            _sha256(manifest),
            root_path=guest,
            identity=lambda: (0, 0),
            runner=_runner(commands, omarchy_listing=listing),
        )


def test_runtime_slice_parser_accepts_all_actual_signed_archives() -> None:
    source = (
        Path(__file__).resolve().parent.parent
        / "privilege/lab/upgrade-desktop-install.py"
    )
    archive_directory = (
        Path(__file__).resolve().parent.parent
        / ".privilege-build/desktop-packages-20261102/install-bundle/archives"
    )
    if not archive_directory.is_dir():
        pytest.skip("private signed desktop bundle is unavailable")
    probe = """
import importlib.util
import subprocess
import sys
from pathlib import Path

source = Path(sys.argv[1])
archives = Path(sys.argv[2])
specification = importlib.util.spec_from_file_location("desktop_probe", source)
if specification is None or specification.loader is None:
    raise SystemExit("cannot import desktop installer")
module = importlib.util.module_from_spec(specification)
sys.modules[specification.name] = module
specification.loader.exec_module(module)
records = (
    ("omarchy", "omarchy-4.0.6-1-x86_64.pkg.tar.zst", "4.0.6-1"),
    ("omarchy-settings", "omarchy-settings-4.0.6-1-x86_64.pkg.tar.zst", "4.0.6-1"),
    ("omarchy-themes-intros", "omarchy-themes-intros-2026.10.14-1-any.pkg.tar.zst", "2026.10.14-1"),
)
prefixes = tuple(prefix for paths in module._RUNTIME_SLICE_PATHS.values() for prefix in paths)
entries_by_name = {}
for name, archive_name, version in records:
    archive = archives / archive_name
    if not archive.is_file():
        raise SystemExit(f"missing archive: {archive_name}")
    package = module._Package(
        archive=archive_name,
        install_kind="Omarchy-runtime-slice",
        name=name,
        sha256="0" * 64,
        signature_sha256="0" * 64,
        version=version,
    )
    entries, _links = module._runtime_slice_entries(
        package, archive, link_prefixes=prefixes, runner=subprocess.run
    )
    entries_by_name[name] = entries
if "usr/share/omarchy/bin/omarchy" not in entries_by_name["omarchy"]:
    raise SystemExit("omarchy symlink was not accepted")
if "etc/fonts/conf.d/50-omarchy.conf" not in entries_by_name["omarchy-settings"]:
    raise SystemExit("settings symlink was not accepted")
if "usr/share/omarchy/config/omarchy/shell.json" not in entries_by_name["omarchy-settings"]:
    raise SystemExit("signed default shell configuration was not accepted")
if "usr/share/omarchy/themes" not in entries_by_name["omarchy-themes-intros"]:
    raise SystemExit("themes payload was not accepted")
"""
    completed = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(source), str(archive_directory)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr

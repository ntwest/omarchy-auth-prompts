"""Exercise seed integrity and launch arguments without starting QEMU."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_RUNNER = _ROOT / "privilege/lab/direct-queued-run.sh"


def _function(body: str, *arguments: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; shift; ' + body,
            "host-test",
            str(_RUNNER),
            *(str(path) for path in arguments),
        ),
        capture_output=True,
        check=False,
        timeout=5,
    )


def test_host_runner_requires_explicit_lab_opt_in() -> None:
    result = subprocess.run(
        ("/usr/bin/bash", str(_RUNNER), "true"),
        env={
            key: value
            for key, value in os.environ.items()
            if key != "OMARCHY_PRIVILEGE_LAB"
        },
        capture_output=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == 69
    assert b"OMARCHY_PRIVILEGE_LAB=1" in result.stderr


@pytest.mark.parametrize("mutation", ["changed", "extra", "symlink"])
def test_seed_inventory_refuses_changes_additions_and_symlinks(
    tmp_path: Path, mutation: str
) -> None:
    (tmp_path / ".nobackup").touch()
    seed = tmp_path / "seed"
    seed.mkdir(mode=0o700)
    (seed / ".nobackup").touch()
    payload = seed / "payload"
    payload.write_bytes(b"frozen payload")
    manifest = tmp_path / "seed.sha256"
    recorded = _function('direct_record_seed "$1" "$2"', seed, manifest)
    assert recorded.returncode == 0, recorded.stderr
    verified = _function('direct_verify_seed "$1" "$2"', seed, manifest)
    assert verified.returncode == 0, verified.stderr
    if mutation == "changed":
        payload.write_bytes(b"changed payload")
    elif mutation == "extra":
        (seed / "unrecorded").write_bytes(b"extra")
    else:
        (seed / "link").symlink_to(payload)
    refused = _function('direct_verify_seed "$1" "$2"', seed, manifest)
    assert refused.returncode != 0


@pytest.mark.parametrize("mutation", ["shared-file", "link-target", "link-newline"])
def test_source_inventory_binds_shared_auth_ui(tmp_path: Path, mutation: str) -> None:
    (tmp_path / ".nobackup").touch()
    shared = tmp_path / "auth-ui"
    shared.mkdir()
    card = shared / "AuthCard.qml"
    card.write_text("frozen UI", encoding="utf-8")
    for directory, target in (
        ("polkit-dialog", "../auth-ui"),
        ("ssh-askpass/plugin", "../../auth-ui"),
        ("ssh-askpass/privilege-plugin", "../../auth-ui"),
    ):
        parent = tmp_path / directory
        parent.mkdir(parents=True)
        (parent / "AuthUi").symlink_to(target)
    manifest = tmp_path / "files.sha256"
    links = tmp_path / "links.tsv"
    recorded = _function(
        'cd "$1"; sha256sum auth-ui/AuthCard.qml >"$2"; direct_record_auth_ui_links >"$3"',
        tmp_path,
        manifest,
        links,
    )
    assert recorded.returncode == 0, recorded.stderr
    command = 'direct_verify_sources "$1" "$2" "$3"'
    assert _function(command, tmp_path, manifest, links).returncode == 0
    if mutation == "shared-file":
        card.write_text("changed UI", encoding="utf-8")
    else:
        link = tmp_path / "polkit-dialog/AuthUi"
        link.unlink()
        link.symlink_to("../other" if mutation == "link-target" else "../auth-ui\n")
    assert _function(command, tmp_path, manifest, links).returncode != 0


def test_qemu_arguments_keep_devices_isolated_and_paths_unsplit(tmp_path: Path) -> None:
    root = tmp_path / "root disk.qcow2"
    data = tmp_path / "data disk.qcow2"
    seed = tmp_path / "seed image.iso"
    serial = tmp_path / "serial log"
    result = _function(
        'direct_build_qemu_arguments "$1" "$2" "$3" "$4" tcg; printf "%s\\0" "${direct_qemu_args[@]}"',
        root,
        data,
        seed,
        serial,
    )
    assert result.returncode == 0, result.stderr
    arguments = [value.decode() for value in result.stdout.split(b"\0") if value]
    assert arguments[arguments.index("-machine") + 1] == "q35,usb=off"
    assert arguments[arguments.index("-smbios") + 1] == (
        "type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=omarchy-privilege-lab-v1"
    )
    assert arguments[arguments.index("-nic") + 1] == "none"
    assert arguments[arguments.index("-display") + 1] == "none"
    assert arguments[arguments.index("-monitor") + 1] == "none"
    assert arguments[arguments.index("-serial") + 1] == f"file:{serial}"
    assert f"file={root},format=qcow2,if=none,id=lab_root" in arguments
    assert f"file={data},format=qcow2,if=none,id=lab_data" in arguments
    assert f"file={seed},format=raw,media=cdrom,readonly=on" in arguments
    assert not {"-virtfs", "-fsdev", "-netdev"}.intersection(arguments)


def test_report_case_is_bound_to_the_requested_guest_attempt(tmp_path: Path) -> None:
    (tmp_path / ".nobackup").touch()
    report = tmp_path / "report.json"
    report.write_bytes(b'{"version":1,"case":"output"}\n')
    checked = _function('direct_verify_report_case "$1" output', report)
    assert checked.returncode == 0, checked.stderr
    wrong_case = _function('direct_verify_report_case "$1" true', report)
    assert wrong_case.returncode != 0
    report.write_bytes(b'{"version":true,"case":"output"}\n')
    wrong_version = _function('direct_verify_report_case "$1" output', report)
    assert wrong_version.returncode != 0


def test_qemu_refuses_option_separator_in_a_disk_path(tmp_path: Path) -> None:
    result = _function(
        'direct_build_qemu_arguments "$1" "$2" "$3" "$4" tcg',
        tmp_path / "root,unsafe.qcow2",
        tmp_path / "data.qcow2",
        tmp_path / "seed.iso",
        tmp_path / "serial.log",
    )
    assert result.returncode == 65


def test_preparation_copies_inputs_into_the_attempt_without_replacing_old_disks(
    tmp_path: Path,
) -> None:
    """The fake prepare boundary exercises copying only; it never starts QEMU."""
    (tmp_path / ".nobackup").touch()
    repo = tmp_path / "repo"
    attempt = tmp_path / "attempt"
    lab = repo / "privilege/lab"
    build = repo / ".privilege-build"
    for directory in (
        lab,
        build / "images",
        build / "downloads",
        build / "tools/qemu-img-11.1.2-1/usr/bin",
        attempt,
    ):
        directory.mkdir(parents=True, mode=0o700)
        (directory / ".nobackup").touch()
    (lab / "prepare.sh").write_text(
        "#!/usr/bin/bash\nset -euo pipefail\n"
        'root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)\n'
        'printf private >"$root/.privilege-build/prepared-fixture"\n'
    )
    (lab / "guest-run.sh").write_bytes(b"guest fixture\n")
    (lab / "arch-boxes.asc").write_bytes(b"trust fixture\n")
    (lab / "image.lock").write_text(
        'filename = "cloud.qcow2"\nsignature = "cloud.qcow2.sig"\n'
    )
    (build / "images/cloud.qcow2").write_bytes(b"immutable cloud image")
    (build / "images/cloud.qcow2.sig").write_bytes(b"image signature fixture")
    old_disk = build / "images/privilege-lab-overlay.qcow2"
    old_disk.write_bytes(b"preserve prior baseline")
    for name in (
        "qemu-img-11.1.2-1-x86_64.pkg.tar.zst",
        "qemu-img-11.1.2-1-x86_64.pkg.tar.zst.sig",
    ):
        (build / "downloads" / name).write_bytes(b"package fixture")
    (build / "tools/qemu-img-11.1.2-1/usr/bin/qemu-img").write_bytes(b"tool fixture")
    result = _function('direct_prepare_private_baseline "$1" "$2"', repo, attempt)
    assert result.returncode == 0, result.stderr
    private_build = attempt / "preparation/.privilege-build"
    assert (private_build / "prepared-fixture").read_bytes() == b"private"
    assert (
        private_build / "images/cloud.qcow2"
    ).read_bytes() == b"immutable cloud image"
    assert old_disk.read_bytes() == b"preserve prior baseline"
    assert not (build / "prepared-fixture").exists()

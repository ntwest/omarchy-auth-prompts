"""Contracts for the pinned guest-only software CTAP2 token fixture."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType
    from typing import TypeGuard

_ROOT = Path(__file__).resolve().parents[1]


def _is_object_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _is_string_list(value: object) -> TypeGuard[list[str]]:
    return _is_object_list(value) and all(isinstance(item, str) for item in value)


def _is_raw_object(value: object) -> TypeGuard[dict[object, object]]:
    return isinstance(value, dict)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return _is_raw_object(value) and all(isinstance(key, str) for key in value)


def _module() -> ModuleType:
    path = _ROOT / "privilege/lab/upgrade-software-token.py"
    specification = importlib.util.spec_from_file_location(
        "privilege_upgrade_software_token", path
    )
    assert specification is not None
    assert specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def _prepared_guest(root: Path) -> Path:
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
    return root


def test_lock_pins_passless_source_cargo_lock_and_fixture_patch() -> None:
    module = _module()

    lock = module.load_lock()

    assert lock.source == module.SourcePin(
        name="passless",
        version="0.9.3",
        repository="https://github.com/pando85/passless",
        tag="v0.9.3",
        commit="41895bc04dbadd69fa09be835c3820247d9771d4",
        archive_url="https://github.com/pando85/passless/archive/41895bc04dbadd69fa09be835c3820247d9771d4.tar.gz",
        archive_sha256="30eb5af4412d4b099e71c4f645fdd72f22df34d99ba5b5211ad30c929e5c9941",
        tree="passless-41895bc04dbadd69fa09be835c3820247d9771d4",
        license_path="LICENSE",
        license_sha256="3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
        cargo_lock_sha256="2fc14065bcc31afb68d30580a2462867198b4720ac860c57f389282484cc036e",
    )
    assert lock.dependencies == (
        module.SourcePin(
            name="soft-fido2",
            version="0.12.2",
            repository="https://github.com/pando85/soft-fido2",
            tag="v0.12.2",
            commit="04992df1123a677f20ec245a5370446bf06cd58a",
            archive_url="https://github.com/pando85/soft-fido2/archive/04992df1123a677f20ec245a5370446bf06cd58a.tar.gz",
            archive_sha256="7b8abbdd36d1a412e07e85c59b059737a8ab409088a81cb6d1ae8beb86682624",
            tree="soft-fido2-04992df1123a677f20ec245a5370446bf06cd58a",
            license_path="LICENSE",
            license_sha256="8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef",
            cargo_lock_sha256=None,
        ),
    )
    assert lock.patch == module.PatchPin(
        path="privilege/lab/upgrade-software-token-passless.patch",
        sha256="56178d5d54fd6f5cc3e39e848544b7e29518e2f5be9a07cf1ae69789a139f8e9",
    )


def test_lock_rejects_schema_drift_and_archive_substitution(tmp_path: Path) -> None:
    module = _module()
    document = json.loads(module._LOCK_PATH.read_text())
    assert isinstance(document, dict)
    document["unexpected"] = "substitution"
    malformed = tmp_path / "malformed.json"
    malformed.write_text(json.dumps(document))

    with pytest.raises(module.TokenFixtureError, match="fields differ"):
        module.load_lock(malformed)

    pin = dataclasses.replace(
        module.load_lock().source,
        archive_sha256=hashlib.sha256(b"pinned archive").hexdigest(),
    )
    archive = tmp_path / "source.tar.gz"
    archive.write_bytes(b"pinned archive")
    module.verify_archive(pin, archive)
    archive.write_bytes(b"substituted archive")

    with pytest.raises(module.TokenFixtureError, match="hash differs"):
        module.verify_archive(pin, archive)


def test_dependency_archives_require_the_complete_locked_set() -> None:
    module = _module()
    lock = module.load_lock()
    dependency = lock.dependencies[0]

    assert module.dependency_archives(lock) == (
        module._BUILD_ROOT / f"{dependency.name}-{dependency.commit}.tar.gz",
    )
    supplied = {dependency.name: Path("/tmp/soft-fido2.tar.gz")}
    assert module.dependency_archives(lock, supplied) == (supplied[dependency.name],)

    with pytest.raises(module.TokenFixtureError, match="differ from the lock"):
        module.dependency_archives(lock, {})


def test_materialized_dependency_is_verified_before_becoming_a_vendor_tree(
    tmp_path: Path,
) -> None:
    module = _module()
    archive = tmp_path / "soft-fido2.tar.gz"
    tree = "soft-fido2-test"
    license_contents = b"BSD-3-Clause\n"
    with tarfile.open(archive, "w:gz") as contents:
        directory = tarfile.TarInfo(f"{tree}/")
        directory.type = tarfile.DIRTYPE
        contents.addfile(directory)
        license_file = tarfile.TarInfo(f"{tree}/LICENSE")
        license_file.size = len(license_contents)
        contents.addfile(license_file, io.BytesIO(license_contents))
    pin = dataclasses.replace(
        module.load_lock().dependencies[0],
        archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        cargo_lock_sha256=None,
        license_sha256=hashlib.sha256(license_contents).hexdigest(),
        tree=tree,
    )
    lock = dataclasses.replace(module.load_lock(), dependencies=(pin,))
    source = tmp_path / "passless"
    source.mkdir()
    work = tmp_path / "work"
    work.mkdir()

    module.materialize_dependencies(lock, (archive,), source, work)

    assert (source / "vendor" / pin.name / "LICENSE").read_bytes() == license_contents


def test_passless_patch_advertises_eddsa_and_accepts_only_explicit_actions() -> None:
    module = _module()
    patch = _ROOT / "privilege/lab/upgrade-software-token-passless.patch"

    module.verify_patch(module.load_lock(), patch)

    lines = patch.read_text(encoding="utf-8").splitlines()
    assert lines[:3] == [
        "diff --git a/Cargo.toml b/Cargo.toml",
        "--- a/Cargo.toml",
        "+++ b/Cargo.toml",
    ]
    assert '+exclude = ["vendor/soft-fido2"]' in lines
    assert '+soft-fido2 = { path = "vendor/soft-fido2/soft-fido2", version = "0.12.2" }' in lines
    assert '+soft-fido2-ctap = { path = "vendor/soft-fido2/soft-fido2-ctap", version = "0.12.2" }' in lines
    assert '+    /// CTAP2_ERR_PIN_REQUIRED / CTAP2_ERR_PUAT_REQUIRED.' in lines
    assert "     PinRequired = 0x36," in lines
    assert '+        return Err(StatusCode::PinRequired);' in lines
    assert '-        return Err(StatusCode::PuatRequired);' in lines
    assert '+    fn openssh_verify_required_without_pin_token_returns_pin_required_before_up() {' in lines
    assert '+    notification.action("default", "");' in lines
    assert '+    matches!(action, "approve" | "default")' in lines
    assert '+        assert!(!verification_action_is_accepted("deny"));' in lines
    assert '+        assert!(!verification_action_is_accepted("__closed"));' in lines
    assert '+/// A PIN/UV auth token proves user verification, not user presence.' in lines
    assert '+    fn pin_authenticated_make_credential_still_denies_at_real_user_presence() {' in lines
    assert '+    fn pin_authenticated_get_assertion_still_denies_at_real_user_presence() {' in lines
    assert '+        let pin_uv_auth_param = v2::authenticate(pin_uv_auth_token, &client_data_hash);' in lines
    assert '+        assert_eq!(result, Err(StatusCode::OperationDenied));' in lines


def test_host_refuses_before_reading_lock_or_starting_a_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    called = False

    def unexpected_lock(*arguments: object, **keywords: object) -> object:
        del arguments, keywords
        nonlocal called
        called = True
        raise AssertionError("host refusal reached lock I/O")

    monkeypatch.setattr(module, "load_lock", unexpected_lock)

    with pytest.raises(module.TokenFixtureError, match="explicit opt-in"):
        module.host_build(identity=lambda: (0, 0), environment={})

    assert not called


def test_release_build_commands_are_locked_offline_and_never_autoapprove() -> None:
    module = _module()
    lock = module.load_lock()

    fetch, compile = module.build_commands(lock)

    assert fetch == ("/usr/bin/cargo", "fetch", "--locked")
    assert compile == (
        "/usr/bin/cargo",
        "build",
        "--locked",
        "--release",
        "--bin",
        "passless",
        "--offline",
    )
    assert "--testing" not in fetch + compile
    assert "PASSLESS_E2E_AUTO_ACCEPT_UV" in lock.build.forbidden_environment


def test_package_failure_does_not_publish_a_partial_final_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _module()
    package_root = tmp_path / "software-token"
    package_root.mkdir(mode=0o700)
    monkeypatch.setattr(module, "_BUILD_ROOT", package_root)
    build = tmp_path / "build"
    executable = build / "target/release/passless"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"daemon")
    output = package_root / "package"

    lock = dataclasses.replace(
        module.load_lock(),
        artifacts=(("passless", "bin/passless"), ("missing", "bin/missing")),
    )

    with pytest.raises(module.TokenFixtureError, match="lacks missing"):
        module._write_package(lock, build, output)

    assert not output.exists()
    assert not list(package_root.glob(".package.*"))


def test_package_output_stays_in_private_nonsymlinked_build_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _module()
    package_root = tmp_path / "software-token"
    package_root.mkdir(mode=0o700)
    monkeypatch.setattr(module, "_BUILD_ROOT", package_root)

    with pytest.raises(module.TokenFixtureError, match="outside the private build root"):
        module._require_private_package_output(package_root / ".." / "escaped")

    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (package_root / "redirect").symlink_to(outside, target_is_directory=True)
    with pytest.raises(module.TokenFixtureError, match="symlink"):
        module._require_private_package_output(package_root / "redirect" / "package")


def test_host_build_rejects_an_escaping_package_path_before_lock_io(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _module()
    package_root = tmp_path / "software-token"
    package_root.mkdir(mode=0o700)
    monkeypatch.setattr(module, "_BUILD_ROOT", package_root)
    called = False

    def unexpected_lock(*arguments: object, **keywords: object) -> object:
        del arguments, keywords
        nonlocal called
        called = True
        raise AssertionError("package-path refusal reached lock I/O")

    monkeypatch.setattr(module, "load_lock", unexpected_lock)

    with pytest.raises(module.TokenFixtureError, match="outside the private build root"):
        module.host_build(
            output=package_root / ".." / "escaped",
            identity=lambda: (1000, 1000),
            environment={"OMARCHY_PRIVILEGE_SOFTWARE_TOKEN_BUILD": "1"},
        )

    assert not called


def test_guest_plan_refuses_before_guest_filesystem_io_when_not_actual_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    called = False

    def unexpected_read(*arguments: object, **keywords: object) -> str:
        del arguments, keywords
        nonlocal called
        called = True
        raise AssertionError("guest refusal reached filesystem I/O")

    monkeypatch.setattr(module, "_read_root_regular", unexpected_read)

    with pytest.raises(module.TokenFixtureError, match="actual root"):
        module.guest_plan(identity=lambda: (1000, 1000))

    assert not called


def test_guest_plan_requires_dmi_network_and_usb_boundaries_and_reports_software(
    tmp_path: Path,
) -> None:
    module = _module()
    root = _prepared_guest(tmp_path / "guest")

    plan: dict[str, object] = module.guest_plan(
        root=root,
        identity=lambda: (0, 0),
        required_uid=os.getuid(),
    )

    assert plan["evidence"] == {
        "kind": "software-ctap2-fixture",
        "physical_token": False,
        "proof_provider": False,
    }
    assert plan["acceptance"] == {
        "allowed": True,
        "required_key_type": "sk-ssh-ed25519@openssh.com",
        "source_cose_algorithms": ["ES256", "EdDSA"],
    }
    assert plan["owner_required"] == "root:root"
    daemon: object = plan["daemon"]
    assert _is_object(daemon)
    daemon_argv: object = daemon["argv"]
    assert _is_string_list(daemon_argv)
    assert daemon_argv == [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "/usr/local/libexec/omarchy-privilege-lab-software-token/bin/passless",
        "--backend-type",
        "local",
        "--local-path",
        "/var/lib/omarchy-privilege-lab-software-token",
        "--always-uv=true",
        "--pin-enforcement",
        "required",
        "--user-verification-registration=true",
        "--user-verification-authentication=true",
    ]
    assert "--testing" not in daemon_argv
    enrollment: object = plan["enrollment"]
    assert _is_object(enrollment)
    assert enrollment["required"] == ["PIN", "UP", "UV"]
    credential: object = enrollment["credential"]
    assert _is_string_list(credential)
    assert "-w" not in credential
    assert "application=ssh:ntw" in credential
    headless_smoke: object = plan["headless_smoke"]
    assert _is_object(headless_smoke)
    assert headless_smoke["maximum_seconds"] == 10
    assert headless_smoke["state_prepare"] == [
        "/usr/bin/install",
        "-d",
        "-o",
        "root",
        "-g",
        "root",
        "-m",
        "0700",
        "--",
        "/var/lib/omarchy-privilege-lab-software-token",
    ]
    assert headless_smoke["get_info"] == [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "/usr/local/libexec/omarchy-privilege-lab-software-token/bin/passless",
        "client",
        "--device",
        "0",
        "--output",
        "json",
        "info",
    ]
    assert headless_smoke["pin_set"] == [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "/usr/local/libexec/omarchy-privilege-lab-software-token/bin/passless",
        "client",
        "--device",
        "0",
        "pin",
        "set",
        "<guest-only-test-PIN>",
    ]
    interactive_up: object = plan["interactive_up"]
    assert interactive_up == {
        "action": "approve",
        "control": "desktop-notification",
        "requires_user_session_bus": True,
    }

    (root / "sys/bus/usb/devices/usb1").mkdir()
    with pytest.raises(module.TokenFixtureError, match="USB controller"):
        module.guest_plan(root=root, identity=lambda: (0, 0), required_uid=os.getuid())


def test_guest_plan_removes_inherited_ssh_provider_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _module()
    root = _prepared_guest(tmp_path / "guest")
    monkeypatch.setenv("SSH_SK_PROVIDER", "/tmp/replace-builtin.so")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/replace-loader.so")

    plan: dict[str, object] = module.guest_plan(
        root=root,
        identity=lambda: (0, 0),
        required_uid=os.getuid(),
    )

    enrollment: object = plan["enrollment"]
    assert _is_object(enrollment)
    for action in ("assertion", "credential"):
        command: object = enrollment[action]
        assert _is_string_list(command)
        assert command[:4] == [
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "/usr/bin/ssh-keygen",
        ]
        assert "/tmp/replace-builtin.so" not in command
        assert "/tmp/replace-loader.so" not in command

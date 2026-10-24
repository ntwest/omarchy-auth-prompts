"""Strict inactive staging contracts for remote privilege artifacts."""

from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest
from privilege_install import PrivilegeBundleError, stage_privilege_bundle

import install

if TYPE_CHECKING:
    from collections.abc import Callable


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write(path: Path, value: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(value)
    path.chmod(0o600)


def _bundle(tmp_path: Path) -> Path:
    bundle = tmp_path / "bundle"
    bundle.mkdir(mode=0o700)
    files = {
        "helpers/privilege-sign": b"signer\n",
        "helpers/privilege-verify": b"verifier\n",
        "helpers/privilege-broker-sign": b"broker signer\n",
        "helpers/manifest.json": json.dumps({
            "schema": 1, "mode": "production", "proof_provider": False,
        }).encode(),
        "protocol/protocol-v1.json": b'{"version":1}\n',
        "ui/manifest.json": b'{"schemaVersion":1,"id":"ntw.privilege-seat"}\n',
        "ui/shell.qml": b"// root-owned production panel pending\n",
        "ui/TransportModel.js": b"// exact request model\n",
    }
    roles = {
        "helper_sign": "helpers/privilege-sign",
        "helper_verify": "helpers/privilege-verify",
        "helper_broker_sign": "helpers/privilege-broker-sign",
        "helper_manifest": "helpers/manifest.json",
        "protocol": "protocol/protocol-v1.json",
        "ui_manifest": "ui/manifest.json",
        "ui_shell": "ui/shell.qml",
        "ui_transport": "ui/TransportModel.js",
    }
    for relative, contents in files.items():
        _write(bundle / relative, contents)
    keys = {
        "0406": "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "0407": "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    }
    manifest = {
        "version": 1,
        "state": "inactive-unavailable",
        "protocol_version": 1,
        "proof_provider": False,
        "artifacts": {
            role: {"path": relative, "sha256": _digest(files[relative])}
            for role, relative in roles.items()
        },
        "selected_keys": {
            label: {"public_key": public_key, "sha256": _digest(public_key.encode())}
            for label, public_key in keys.items()
        },
    }
    _write(bundle / "manifest.json", json.dumps(manifest, sort_keys=True).encode())
    return bundle


def _manifest(bundle: Path) -> dict[str, object]:
    decoded: object = json.loads((bundle / "manifest.json").read_text())
    assert isinstance(decoded, dict)
    value = cast("dict[object, object]", decoded)
    assert all(isinstance(key, str) for key in value)
    return {key: item for key, item in value.items() if isinstance(key, str)}


def _save_manifest(bundle: Path, value: dict[str, object]) -> None:
    _write(bundle / "manifest.json", json.dumps(value, sort_keys=True).encode())


def _set_proof_provider(bundle: Path) -> None:
    _save_manifest(bundle, {**_manifest(bundle), "proof_provider": True})


def _set_ready(bundle: Path) -> None:
    _save_manifest(bundle, {**_manifest(bundle), "state": "ready"})


def _make_verifier_writable(bundle: Path) -> None:
    (bundle / "helpers/privilege-verify").chmod(0o660)


def _add_extra_file(bundle: Path) -> None:
    _write(bundle / "extra", b"unreviewed")


def _remove_ui_shell(bundle: Path) -> None:
    (bundle / "ui/shell.qml").unlink()


def test_stage_copies_exact_inactive_bundle_and_never_activates(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    destination = tmp_path / "release/privilege/inactive"

    staged = stage_privilege_bundle(destination, bundle)

    assert staged.destination == destination
    assert staged.protocol_version == 1
    assert staged.selected_keys["0406"] != staged.selected_keys["0407"]
    assert (destination / "helpers/privilege-verify").read_bytes() == b"verifier\n"
    assert stat.S_IMODE((destination / "helpers/privilege-verify").stat().st_mode) == 0o600
    assert _manifest(destination)["state"] == "inactive-unavailable"
    assert not (destination / "native/privilege-broker").exists()


@pytest.mark.parametrize(
    "mutate",
    [
        _set_proof_provider,
        _set_ready,
        _make_verifier_writable,
        _add_extra_file,
        _remove_ui_shell,
    ],
)
def test_stage_refuses_nonproduction_unsafe_or_extra_bundle_files(
    tmp_path: Path, mutate: Callable[[Path], None],
) -> None:
    bundle = _bundle(tmp_path)
    mutate(bundle)

    with pytest.raises(PrivilegeBundleError):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_refuses_proof_helper_even_if_top_level_manifest_lies(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    helper = bundle / "helpers/manifest.json"
    _write(helper, b'{"schema":1,"mode":"proof","proof_provider":true}')
    manifest = _manifest(bundle)
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, dict)
    artifact_values = cast("dict[str, object]", artifacts)
    entry = artifact_values["helper_manifest"]
    assert isinstance(entry, dict)
    entry_values = cast("dict[str, object]", entry)
    entry_values["sha256"] = _digest(helper.read_bytes())
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match="proof"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_refuses_substituted_selected_key(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    manifest = _manifest(bundle)
    keys = manifest["selected_keys"]
    assert isinstance(keys, dict)
    key_values = cast("dict[str, object]", keys)
    selected = key_values["0406"]
    assert isinstance(selected, dict)
    selected_values = cast("dict[str, object]", selected)
    selected_values["public_key"] = "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
    _save_manifest(bundle, manifest)

    with pytest.raises(PrivilegeBundleError, match="selected key"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_stage_refuses_duplicate_manifest_fields(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    (bundle / "manifest.json").write_text('{"version":1,"version":1}')

    with pytest.raises(PrivilegeBundleError, match="duplicate"):
        stage_privilege_bundle(tmp_path / "release/privilege/inactive", bundle)


def test_build_stages_privilege_bundle_without_current_ssh_or_plugin_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle(tmp_path)
    home = tmp_path / "home"
    source = Path(install.__file__).resolve().parent
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_TEST", "1")
    monkeypatch.setenv("HOME", str(home))

    release = install.build("inactive-v1", home=home, source=source, privilege_bundle=bundle,
                            out=lambda _line: None)

    layout = install.Layout(home)
    assert release == layout.releases / "inactive-v1"
    assert not layout.current.exists()
    assert not layout.bin.exists()
    assert not layout.plugins.exists()
    assert not (home / ".ssh").exists()
    assert (release / "privilege/inactive/manifest.json").is_file()

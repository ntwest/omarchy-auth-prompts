"""Root-owned public enrollment contracts for the inactive privilege client."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from pathlib import Path

import privilege_enrollment as enrollment
import pytest


def _security_key(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    public_key = f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return public_key, fingerprint


_PUBLIC_0406, _KEY_0406 = _security_key(6)
_PUBLIC_0407, _KEY_0407 = _security_key(7)


def _broker_blob(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _document() -> dict[str, object]:
    return {
        "version": 1,
        "machines": [
            {
                "id": "main",
                "label": "omarchy-main",
                "broker_public_key": _broker_blob(b"m" * 51),
            },
            {
                "id": "laptop",
                "label": "omarchy-legion-laptop",
                "broker_public_key": _broker_blob(b"l" * 51),
            },
            {
                "id": "basement",
                "label": "omarchy-basement",
                "broker_public_key": _broker_blob(b"b" * 51),
            },
        ],
        "keys": [
            {
                "fingerprint": _KEY_0406,
                "label": "YubiKey 0406",
                "public_key": _PUBLIC_0406,
            },
            {
                "fingerprint": _KEY_0407,
                "label": "YubiKey 0407",
                "public_key": _PUBLIC_0407,
            },
        ],
        "routes": [
            {
                "requester": "main",
                "target": "basement",
                "seat": "laptop",
                "selected_keys": [_KEY_0406, _KEY_0407],
                "host": {
                    "address": "100.64.0.12",
                    "port": 22,
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREHOSTKEY basement",
                    "identity_files": {
                        _KEY_0406: "/home/ntw/.ssh/id_ed25519_sk_0406",
                        _KEY_0407: "/home/ntw/.ssh/id_ed25519_sk_0407",
                    },
                },
            }
        ],
    }


def _write(path: Path, document: dict[str, object]) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o644)


def test_loads_exact_public_pins_and_selects_one_enrolled_route(tmp_path: Path) -> None:
    path = tmp_path / "enrollment.json"
    _write(path, _document())

    loaded = enrollment.load_root_owned(path, owner_uid=os.getuid())
    selected = loaded.select(
        requester="main",
        target="basement",
        seat="laptop",
        key_fingerprint=_KEY_0407,
    )

    assert selected.target.broker_public_key.value == b"b" * 51
    assert selected.host.host_id == "basement"
    assert selected.host.identity_file == Path("/home/ntw/.ssh/id_ed25519_sk_0407")
    assert selected.key.label == "YubiKey 0407"
    assert loaded.machine_label(selected.target.broker_public_key.value) == "omarchy-basement"
    assert loaded.key_label(_KEY_0407.encode("ascii")) == "YubiKey 0407"
    assert loaded.key_label(b"not-an-enrolled-key") is None


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"seat": "laptop"', '"seat": "unknown"'),
        (f'"selected_keys": ["{_KEY_0406}", "{_KEY_0407}"]', '"selected_keys": ["SHA256:' + "C" * 43 + '"]'),
        ('"label": "omarchy-main"', '"label": "unknown machine"'),
        ('"broker_public_key": "' + _broker_blob(b"m" * 51) + '"', '"broker_public_key": "not-base64"'),
    ],
)
def test_rejects_unknown_or_malformed_enrollment(tmp_path: Path, old: str, new: str) -> None:
    path = tmp_path / "enrollment.json"
    text = json.dumps(_document()).replace(old, new, 1)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o644)

    with pytest.raises(enrollment.EnrollmentError):
        enrollment.load_root_owned(path, owner_uid=os.getuid())


def test_rejects_duplicate_json_fields_before_route_selection(tmp_path: Path) -> None:
    path = tmp_path / "enrollment.json"
    path.write_text('{"version":1,"version":1,"machines":[],"keys":[],"routes":[]}', encoding="utf-8")
    path.chmod(0o644)

    with pytest.raises(enrollment.EnrollmentError):
        enrollment.load_root_owned(path, owner_uid=os.getuid())


@pytest.mark.parametrize(
    "replacement",
    [
        ('"label": "omarchy-legion-laptop"', '"label": "omarchy-main"'),
        ('"label": "YubiKey 0407"', '"label": "YubiKey 0406"'),
        ('"/home/ntw/.ssh/id_ed25519_sk_0407"', '"/home/ntw/.ssh/id_ed25519_sk_0406"'),
    ],
)
def test_rejects_ambiguous_display_or_selected_key_identity(
    tmp_path: Path, replacement: tuple[str, str]
) -> None:
    path = tmp_path / "enrollment.json"
    old, new = replacement
    text = json.dumps(_document()).replace(old, new, 1)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o644)

    with pytest.raises(enrollment.EnrollmentError):
        enrollment.load_root_owned(path, owner_uid=os.getuid())


def test_rejects_symlink_and_group_writable_enrollment(tmp_path: Path) -> None:
    path = tmp_path / "enrollment.json"
    _write(path, _document())
    path.chmod(0o664)
    with pytest.raises(enrollment.EnrollmentError):
        enrollment.load_root_owned(path, owner_uid=os.getuid())

    target = tmp_path / "target.json"
    _write(target, _document())
    link = tmp_path / "enrollment-link.json"
    link.symlink_to(target)
    with pytest.raises(enrollment.EnrollmentError):
        enrollment.load_root_owned(link, owner_uid=os.getuid())


def test_unknown_selection_refuses_before_any_connection(tmp_path: Path) -> None:
    path = tmp_path / "enrollment.json"
    _write(path, _document())
    loaded = enrollment.load_root_owned(path, owner_uid=os.getuid())

    with pytest.raises(enrollment.EnrollmentError):
        loaded.select(
            requester="main",
            target="basement",
            seat="laptop",
            key_fingerprint="SHA256:unknown",
        )

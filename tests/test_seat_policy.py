from __future__ import annotations

import base64
import json
import shlex
import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

import pytest
import seat_policy as policy
import settings


def public(seed: int, kind: str = "ssh-ed25519") -> str:
    name = kind.encode()
    blob = (
        struct.pack(">I", len(name)) + name + struct.pack(">I", 32) + bytes([seed]) * 32
    )
    if kind.startswith("sk-"):
        blob += struct.pack(">I", 4) + b"ssh:"
    return kind + " " + base64.b64encode(blob).decode()


def roster_data() -> dict[str, object]:
    return {
        "v": 1,
        "seat": "main",
        "key": {
            "handle": "/private/handle",
            "label": "Owner key",
            "public_key": public(4, "sk-ssh-ed25519@openssh.com"),
        },
        "hosts": [
            {
                "id": name,
                "name": name.title(),
                "aliases": [name + "-alias"],
                "address": name + ".example",
                "port": 22,
                "public_key": public(i + 1),
            }
            for i, name in enumerate(("main", "laptop", "basement"))
        ],
    }


def roster(tmp_path: Path) -> policy.SeatRoster:
    path = tmp_path / "roster.json"
    path.write_text(json.dumps(roster_data()))
    return policy.load_roster(path)


@pytest.mark.parametrize(
    "value",
    ["0s", "-1s", "01m", "+2s", "nan", "inf", "1.2s", "1", "1d", "9" * 100 + "h"],
)
def test_duration_invalid(value: str) -> None:
    with pytest.raises(ValueError):
        policy.duration(value)


@pytest.mark.parametrize("value", ["0", "-1", "01", "+1", "nan", "1.2", "9" * 100])
def test_budget_invalid(value: str) -> None:
    with pytest.raises(ValueError):
        policy.signature_budget(value)


def test_policy_pins_and_argv(tmp_path: Path) -> None:
    config = roster(tmp_path)
    job = policy.make_policy(
        config,
        "laptop-alias",
        ["ntw@main", "ntw@basement-alias"],
        label="  Copy\n<files>\x1b\u202e ",
        now=100.0,
    )
    assert job.requester.id == "laptop"
    assert job.description == "Copy <files>"
    assert job.deadline == 700.0
    assert job.signatures == 1
    command = ["printf", "%s", "space here", "$(touch /never); & `id`"]
    assert shlex.split(policy.quote_command(command)) == command
    with pytest.raises(ValueError):
        policy.quote_command(["echo", "bad\0argument"])
    for requester, destinations in [
        ("unknown", ["ntw@main"]),
        ("main", ["root@laptop"]),
        ("main", ["ntw@unknown"]),
        ("main", []),
    ]:
        with pytest.raises(ValueError):
            policy.make_policy(config, requester, destinations, label="copy", now=100)
    for label in ["", "\x00secret", "\u202e", "x" * 4097]:
        with pytest.raises(ValueError):
            policy.make_policy(config, "laptop", ["ntw@main"], label=label, now=100)


def test_roster_rejects_duplicate_alias_and_unpinned_key(tmp_path: Path) -> None:
    data = roster_data()
    data["hosts"] = [
        {
            "id": "main",
            "name": "Main",
            "aliases": ["dup"],
            "address": "host",
            "port": 22,
            "public_key": public(1),
        }
    ] * 3
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        policy.load_roster(path)


def test_settings_never_fall_back_to_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("seat-agent", "seat-ssh-add", "seat-ssh"):
        assert settings.tool(name) is None
    assert not settings.seat_roster().exists()
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", "/run/user/1000/unsafe")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_AGENT", "/test/stub")
    assert settings.tool("seat-agent") is None


def test_local_seat_identity_and_canonical_collisions(tmp_path: Path) -> None:
    config = roster(tmp_path)
    config.validate_local_seat("main-alias")
    with pytest.raises(ValueError, match="local hostname"):
        config.validate_local_seat("laptop")
    data = roster_data()
    data["hosts"] = [
        {
            "id": "main",
            "name": "Shared",
            "aliases": [],
            "address": "one",
            "port": 22,
            "public_key": public(1),
        },
        {
            "id": "laptop",
            "name": "shared",
            "aliases": [],
            "address": "two",
            "port": 22,
            "public_key": public(2),
        },
        {
            "id": "basement",
            "name": "Basement",
            "aliases": [],
            "address": "three",
            "port": 22,
            "public_key": public(3),
        },
    ]
    path = tmp_path / "collision.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="ambiguous"):
        policy.load_roster(path)


def test_configured_handle_rejects_encryption_and_mismatch(tmp_path: Path) -> None:
    from test_sshkey import ED25519_SK, write_sk

    config = roster(tmp_path)
    encrypted = write_sk(tmp_path / "encrypted", ED25519_SK, 1, cipher="aes256-ctr")
    key = policy.KeyPin(
        encrypted, config.key.label, public(1, ED25519_SK), config.key.fingerprint
    )
    with pytest.raises(ValueError, match="unencrypted"):
        key.validate_handle()
    handle = write_sk(tmp_path / "plain", ED25519_SK, 5)
    policy.KeyPin(handle, "test", public(1, ED25519_SK), "").validate_handle()
    with pytest.raises(ValueError, match="differs"):
        policy.KeyPin(handle, "test", public(2, ED25519_SK), "").validate_handle()


@pytest.mark.parametrize("flags", [0x05, 0x25])
def test_configured_handle_accepts_touch_with_supported_flags(
    tmp_path: Path, flags: int
) -> None:
    from test_sshkey import ED25519_SK, write_sk

    handle = write_sk(tmp_path / "handle", ED25519_SK, flags)
    policy.KeyPin(handle, "test", public(1, ED25519_SK), "").validate_handle()


@pytest.mark.parametrize("flags", [0x00, 0x01, 0x04, 0x20, 0x21, 0x41])
def test_configured_handle_rejects_missing_touch_or_unknown_flags(
    tmp_path: Path, flags: int
) -> None:
    from test_sshkey import ED25519_SK, write_sk

    handle = write_sk(tmp_path / "handle", ED25519_SK, flags)
    with pytest.raises(ValueError, match="require touch and verification and use supported flags"):
        policy.KeyPin(handle, "test", public(1, ED25519_SK), "").validate_handle()


def test_validated_handle_is_an_immutable_loading_snapshot(tmp_path: Path) -> None:
    from test_sshkey import ED25519_SK, write_sk

    handle = write_sk(tmp_path / "handle", ED25519_SK, 5)
    key = policy.KeyPin(handle, "test", public(1, ED25519_SK), "")
    snapshot = key.validate_handle()
    assert snapshot == handle.read_bytes()
    handle.write_text("replaced after validation")
    assert isinstance(snapshot, bytes)


def test_launch_explains_signature_budget_and_session_expiry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]) -> None:
    import seat_cli
    from seat_supervisor import SeatSupervisor

    config = roster(tmp_path)
    monkeypatch.setattr(seat_cli, "load_roster", lambda: config)
    def local(self: object) -> None:
        return None

    def run(self: object, policy: object, command: object) -> int:
        return 0

    monkeypatch.setattr(type(config), "validate_local_seat", local)
    monkeypatch.setattr(SeatSupervisor, "run", run)
    import time

    from seat_agent_wire import RequesterBinding
    from seat_policy import SeatRoster
    from seat_session import SessionLease, SessionManager
    lease = SessionLease("a" * 32, tmp_path / "control", tmp_path / "mux", 1, 1,
                         time.monotonic() + 600, "b" * 64, RequesterBinding(b"", config.resolve("laptop").fingerprint))
    def find(self: SessionManager, current: SeatRoster, on: str) -> SessionLease:
        return lease
    monkeypatch.setattr(SessionManager, "find", find)
    assert seat_cli.main(["--on", "laptop", "--to", "ntw@main", "--label", "copy", "--", "true"]) == 0
    output = capfd.readouterr().err
    assert "issued signatures" in output
    assert "failed logins can consume" in output
    assert "expiry stops further signing" in output
    assert "does not revoke" in output
    assert "authenticated sessions" in output
    assert "managed job" in output

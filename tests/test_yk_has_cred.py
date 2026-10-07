"""yk-has-cred: key selection by AAGUID, from sysfs and one locking -I read (a stub here)."""

from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import yk_has_cred

if TYPE_CHECKING:
    import pytest
    from conftest import FakeSystem

YK1 = "ff4dac45ede84ec2acedcf66103f4335"
YK2 = "d7781e5de35346aaafe23ca49f13332a"
BIN = Path(__file__).resolve().parent.parent / "bin/yk-has-cred"


def setup(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid: str) -> Path:
    """One key plugged in; a stub fido2-token that logs each call; the AAGUID map."""
    fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    calls = tmp_path / "calls"
    tool = tmp_path / "fido2-token"
    tool.write_text(f"#!/bin/sh\necho \"$@\" >> {calls}\necho 'aaguid: {aaguid}'\n")
    tool.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tool))
    amap = yk_has_cred.map_path()
    amap.parent.mkdir(parents=True, exist_ok=True)
    amap.write_text(f"# comment\n{YK1} ~/.ssh/id_ed25519_sk_yk1\n{YK2} ~/.ssh/id_ed25519_sk_yk2\n")
    fake.process(os.getpid(), "pytest", ppid=1)
    return calls


def key(name: str) -> str:
    return str(Path.home() / ".ssh" / name)


def test_matches_the_plugged_in_key(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = setup(fake, tmp_path, monkeypatch, YK2)
    assert yk_has_cred.main([key("id_ed25519_sk_yk2")]) == 0
    assert yk_has_cred.main([key("id_ed25519_sk_yk1")]) == 1
    assert yk_has_cred.main([key("unknown")]) == 1
    assert calls.read_text().split("\n")[0] == f"-I {fake.dev / 'hidraw2'}"   # -I only, never -L


def test_no_key_says_so_once(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                             capsys: pytest.CaptureFixture[str]) -> None:
    setup(fake, tmp_path, monkeypatch, YK2)
    (fake.dev / "hidraw2").unlink()
    assert yk_has_cred.main([key("id_ed25519_sk_yk1")]) == 1
    assert yk_has_cred.main([key("id_ed25519_sk_yk2")]) == 1
    assert capsys.readouterr().err == "yk-has-cred: no security key plugged in\n"


def test_live_control_socket_skips(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = setup(fake, tmp_path, monkeypatch, YK2)
    sock_path = tmp_path / "cm.sock"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(sock_path))
    server.listen(1)
    try:
        assert yk_has_cred.main([key("id_ed25519_sk_yk2"), str(sock_path)]) == 1
    finally:
        server.close()
    assert not calls.exists()


def test_short_circuits_for_dash_G(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = setup(fake, tmp_path, monkeypatch, YK2)
    fake.process(os.getpid(), "sh", ppid=4000)
    fake.process(4000, "ssh", argv=["ssh", "old-tower", "-G"], ppid=1)
    assert yk_has_cred.main([key("id_ed25519_sk_yk2")]) == 1
    assert not calls.exists()


def test_entry_point_version() -> None:
    done = subprocess.run([str(BIN), "--version"], capture_output=True, text=True, check=True)
    assert done.stdout == "dev\n"


def test_busy_control_master_counts_as_alive(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A connect that times out is a busy master, not a dead one: the key is not read."""
    calls = setup(fake, tmp_path, monkeypatch, YK2)
    sock_path = tmp_path / "cm.sock"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(sock_path))

    class Busy:
        def __init__(self, *args: object) -> None:
            pass

        def settimeout(self, value: float) -> None:
            pass

        def connect(self, path: str) -> None:
            raise TimeoutError

        def close(self) -> None:
            pass

    monkeypatch.setattr(yk_has_cred.socket, "socket", Busy)
    try:
        assert yk_has_cred.main([key("id_ed25519_sk_yk2"), str(sock_path)]) == 1
    finally:
        server.close()
    assert not calls.exists()

from __future__ import annotations

import json
import shlex
import socket
from typing import TYPE_CHECKING

import pytest
from seat_policy import make_policy
from test_seat_policy import roster

if TYPE_CHECKING:
    from pathlib import Path


def test_profile_pins_and_argv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", "/usr/bin/ssh")
    from seat_profiles import RemoteProfile, remote_argv

    job = make_policy(roster(tmp_path), "laptop", ["ntw@main", "ntw@basement"], label="copy")
    profile = RemoteProfile.for_job(job)
    assert RemoteProfile.decode(profile.encode()) == profile
    profile.write(tmp_path)
    sock = socket.socket(socket.AF_UNIX)
    endpoint = tmp_path / "forwarded"
    sock.bind(str(endpoint))
    sock.listen()
    try:
        argv = remote_argv(profile, tmp_path, str(endpoint), ["-l", "ntw", "main-alias", "printf", "%s", "a b", "$(id);'x'"])
    finally:
        sock.close()
    assert argv[-2] == "main"
    assert shlex.split(argv[-1]) == ["printf", "%s", "a b", "$(id);'x'"]
    config = (tmp_path / "config").read_text()
    for expected in ("ForwardAgent no", "ControlPath none", "ControlMaster no", "BatchMode yes", "IdentitiesOnly yes", "User ntw", "IdentityFile", "GlobalKnownHostsFile /dev/null"):
        assert expected in config
    assert "Include" not in config
    assert "Match" not in config


@pytest.mark.parametrize("args", [["-F", "evil", "main"], ["-o", "IdentityAgent=evil", "main"], ["-p", "22", "main"], ["-A", "main"], ["-l", "root", "main"], ["root@main"], ["unknown"], ["main.example"], ["-S", "master", "main"], ["-J", "hop", "main"]])
def test_profile_rejects_policy_options_and_unpinned_names(tmp_path: Path, args: list[str]) -> None:
    from seat_profiles import RemoteProfile, remote_argv

    profile = RemoteProfile.for_job(make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy"))
    with pytest.raises(ValueError):
        remote_argv(profile, tmp_path, str(tmp_path / "absent"), args)


@pytest.mark.parametrize("kind", ["missing", "dead", "file"])
def test_profile_requires_live_socket(tmp_path: Path, kind: str) -> None:
    from seat_profiles import RemoteProfile, remote_argv

    endpoint = tmp_path / "socket"
    if kind == "dead":
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(endpoint))
        sock.close()
    elif kind == "file":
        endpoint.touch()
    profile = RemoteProfile.for_job(make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy"))
    with pytest.raises((ValueError, OSError)):
        remote_argv(profile, tmp_path, str(endpoint), ["main", "true"])


def test_profile_rejects_duplicate_fields_and_mismatched_pins(tmp_path: Path) -> None:
    from seat_profiles import RemoteProfile

    profile = RemoteProfile.for_job(make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy"))
    with pytest.raises(ValueError):
        RemoteProfile.decode(b'{"v":1,"v":1}')
    data = json.loads(profile.encode())
    data["hosts"][0]["fingerprint"] = "wrong"
    with pytest.raises(ValueError):
        RemoteProfile.decode(json.dumps(data).encode())

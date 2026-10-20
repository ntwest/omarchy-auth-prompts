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


@pytest.mark.parametrize("command", [["-A"], ["-oUser=root"], ["-F/this-config-must-never-be-read"]])
def test_post_destination_options_are_command_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: list[str]) -> None:
    import subprocess

    from seat_profiles import RemoteProfile, remote_argv

    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", "/usr/bin/ssh")
    profile = RemoteProfile.for_job(make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy"))
    profile.write(tmp_path)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(tmp_path / "agent"))
        listener.listen()
        argv = remote_argv(profile, tmp_path, str(tmp_path / "agent"), ["main", *command])
    # -G reads only this generated profile; it cannot connect or use an authenticator.
    result = subprocess.run([argv[0], "-G", *argv[1:]], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2, check=False)
    assert result.returncode == 0, result.stderr
    effective = dict(line.split(" ", 1) for line in result.stdout.splitlines())
    assert effective["user"] == "ntw"
    assert effective["forwardagent"] == "no"
    assert argv[-3] == "--"
    assert shlex.split(argv[-1]) == command


@pytest.mark.parametrize("flags", ["-ce.LsfxCIvu", "-vlogDtpre.iLsfxCIvu"])
@pytest.mark.parametrize("destination", [r"target\ with\ spaces", r"-s\ with\ spaces"])
def test_rsync_legacy_arguments_fail_before_socket_or_exec(tmp_path: Path, flags: str, destination: str) -> None:
    from seat_profiles import RemoteProfile, remote_argv

    profile = RemoteProfile.for_job(make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy"))
    with pytest.raises(ValueError, match="secluded"):
        remote_argv(profile, tmp_path, str(tmp_path / "absent"), ["main", "rsync", "--server", flags, ".", destination])


@pytest.mark.parametrize("override", ["--old-args", "--no-secluded-args"])
def test_actual_rsync_legacy_override_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, override: str) -> None:
    import os
    import subprocess
    from pathlib import Path

    from seat_profiles import RemoteProfile

    profile = RemoteProfile.for_job(make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy"))
    profile.write(tmp_path)
    source = tmp_path / "source file"
    source.write_bytes(b"private test content")
    helper = Path(__file__).resolve().parent.parent / "bin/ssh-seat-remote"
    monkeypatch.delenv("RSYNC_OLD_ARGS", raising=False)
    result = subprocess.run(["/usr/bin/rsync", "-e", str(helper), override, str(source), "ntw@main:target with spaces"],
        env={**os.environ, "RSYNC_PROTECT_ARGS": "1", "SSH_SEAT_PROFILE": str(tmp_path / "profile"), "SSH_AUTH_SOCK": str(tmp_path / "absent")},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=3, check=False)
    assert result.returncode != 0
    assert b"rsync requires secluded arguments" in result.stderr

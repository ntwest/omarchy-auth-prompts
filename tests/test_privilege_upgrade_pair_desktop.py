"""Desktop fixture refusal and bounded real child-output tests; no GUI is synthesized."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType
    from typing import TypeGuard


class Desktop(Protocol):
    DesktopError: type[Exception]

    def select_session(self, records: list[dict[str, str]]) -> str: ...
    def process_environment(self, raw: bytes, session: str) -> dict[str, str]: ...
    def hotkey_configuration(self, original: bytes) -> bytes: ...
    def validate_capability(self, raw: bytes) -> None: ...
    def validate_original_acl(self, raw: bytes) -> None: ...
    def token_arguments(self) -> tuple[str, ...]: ...
    def read_acl(self, path: Path) -> bytes: ...
    def installed_askpass(self, raw: bytes) -> str: ...
    def finish_token_cleanup(
        self, identity: object, stop: Callable[[], None]
    ) -> None: ...
    def stop_supervised_token(self, pid: int, start_time: str) -> None: ...
    def capture(
        self, argv: tuple[str, ...], directory: Path, *, timeout: float = ...
    ) -> int: ...


def _interface(module: ModuleType) -> TypeGuard[Desktop]:
    return callable(getattr(module, "select_session", None))


@pytest.fixture
def desktop() -> Desktop:
    path = Path(__file__).resolve().parents[1] / "privilege/lab/upgrade-pair-desktop.py"
    spec = importlib.util.spec_from_file_location("upgrade_pair_desktop", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert _interface(module)
    return module


def _session() -> dict[str, str]:
    return {
        "Id": "c1",
        "Name": "ntw",
        "User": "1000",
        "Class": "user",
        "Type": "wayland",
        "Seat": "seat0",
        "Remote": "no",
        "Active": "yes",
        "State": "active",
    }


def test_real_session_must_be_unique_and_local(desktop: Desktop) -> None:
    assert desktop.select_session([_session()]) == "c1"
    for field, value in (
        ("Remote", "yes"),
        ("Type", "tty"),
        ("Seat", ""),
        ("User", "0"),
        ("Active", "no"),
    ):
        altered = _session() | {field: value}
        with pytest.raises(desktop.DesktopError):
            desktop.select_session([altered])
    with pytest.raises(desktop.DesktopError):
        desktop.select_session([_session(), _session() | {"Id": "c2"}])


def test_environment_is_observed_and_filters_injection(desktop: Desktop) -> None:
    raw = b"XDG_SESSION_ID=c1\0XDG_RUNTIME_DIR=/run/user/1000\0WAYLAND_DISPLAY=wayland-1\0DISPLAY=:0\0HYPRLAND_INSTANCE_SIGNATURE=real_instance\0LD_PRELOAD=evil\0OMARCHY_AUTH_PROMPTS_TEST=1\0"
    result = desktop.process_environment(raw, "c1")
    assert result["XDG_SESSION_ID"] == "c1"
    assert "LD_PRELOAD" not in result
    assert "OMARCHY_AUTH_PROMPTS_TEST" not in result
    with pytest.raises(desktop.DesktopError):
        desktop.process_environment(raw.replace(b"c1", b"invented"), "c1")
    with pytest.raises(desktop.DesktopError):
        desktop.process_environment(raw + b"DISPLAY=:7\0", "c1")


def test_hotkeys_launch_normal_user_cli_helper_without_approval(
    desktop: Desktop,
) -> None:
    original = b'hl.monitor({output=""})\n'
    rendered = desktop.hotkey_configuration(original)
    assert rendered.startswith(original)
    assert b'hl.bind("SUPER + F8"' in rendered
    assert b'hl.bind("SUPER + F9"' in rendered
    assert (
        b"uwsm app -- /usr/bin/python3 -I /usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-desktop.py invoke open"
        in rendered
    )
    assert b"pkexec" not in rendered
    with pytest.raises(desktop.DesktopError):
        desktop.hotkey_configuration(rendered)


def test_capability_requires_actual_complete_ui_protocol(desktop: Desktop) -> None:
    value = {
        "version": 3,
        "completeContext": True,
        "requestCleanup": True,
        "combinedApproval": True,
        "boundInvocation": True,
        "boundReplySocket": True,
        "signedEnvelope": True,
        "ready": True,
    }
    desktop.validate_capability(json.dumps(value).encode())
    with pytest.raises(desktop.DesktopError):
        desktop.validate_capability(json.dumps(value | {"ready": False}).encode())


def test_actual_child_stdout_stderr_and_exit_are_recorded(
    desktop: Desktop, tmp_path: Path
) -> None:
    status = desktop.capture(
        (
            "/usr/bin/python3",
            "-I",
            "-c",
            "import sys;print('actual-out');print('actual-err',file=sys.stderr);sys.exit(7)",
        ),
        tmp_path,
    )
    assert status == 7
    assert (tmp_path / "stdout").read_bytes() == b"actual-out\n"
    assert (tmp_path / "stderr").read_bytes() == b"actual-err\n"
    assert json.loads((tmp_path / "result.json").read_bytes())["exit_code"] == 7


def test_actual_child_output_is_bounded(desktop: Desktop, tmp_path: Path) -> None:
    status = desktop.capture(
        ("/usr/bin/python3", "-I", "-c", "import os;os.write(1,b'x'*100000)"), tmp_path
    )
    assert status == 69
    assert (tmp_path / "stdout").stat().st_size <= 65536
    assert (
        json.loads((tmp_path / "result.json").read_bytes())["output_overflow"] is True
    )


def test_actual_child_timeout_is_failure_not_job_success(
    desktop: Desktop, tmp_path: Path
) -> None:
    status = desktop.capture(("/usr/bin/sleep", "10"), tmp_path, timeout=0.05)
    assert status == 69
    result = json.loads((tmp_path / "result.json").read_bytes())
    assert result["timed_out"] is True
    assert result["exit_code"] != 0
    assert result["accepted"] is False


def test_retained_token_launch_never_sets_pin_or_reenrolls(desktop: Desktop) -> None:
    argv = desktop.token_arguments()
    assert (
        argv[0]
        == "/usr/local/libexec/omarchy-privilege-lab-software-token/bin/passless"
    )
    assert (
        argv[argv.index("--local-path") + 1]
        == "/home/ntw/.local/state/omarchy-privilege-lab-software-token"
    )
    assert "--always-uv=true" in argv
    assert argv[argv.index("--pin-enforcement") + 1] == "required"
    assert "--user-verification-registration=true" in argv
    assert "--user-verification-authentication=true" in argv
    assert "client" not in argv
    assert "1234" not in argv


def test_uhid_named_or_shared_original_acl_refuses(desktop: Desktop) -> None:
    desktop.validate_original_acl(b"user::rw-\ngroup::---\nother::---\n\n")
    for raw in (
        b"user::rw-\nuser:1000:rw-\ngroup::---\nmask::rw-\nother::---\n",
        b"user::rw-\ngroup::rw-\nother::---\n",
        b"user::rw-\ngroup::---\nother::r--\n",
    ):
        with pytest.raises(desktop.DesktopError):
            desktop.validate_original_acl(raw)


def test_real_acl_tool_uses_numeric_principal(desktop: Desktop, tmp_path: Path) -> None:
    target = tmp_path / "device-standin-regular-file"
    target.touch(mode=0o600)
    subprocess.run(
        ("/usr/bin/setfacl", "-m", f"u:{os.getuid()}:rw", str(target)), check=True
    )
    raw = desktop.read_acl(target)
    assert (f"user:{os.getuid()}:rw-").encode() in raw.splitlines()
    assert b"user:ntw:" not in raw


def test_installed_uwsm_env_only_accepts_official_installer_value(
    desktop: Desktop,
) -> None:
    official = b"export SSH_ASKPASS=/home/ntw/.local/bin/omarchy-ssh-askpass\n"
    assert (
        desktop.installed_askpass(official)
        == "/home/ntw/.local/bin/omarchy-ssh-askpass"
    )
    for raw in (
        official + b"export LD_PRELOAD=evil\n",
        official.replace(b"omarchy-ssh-askpass", b"different"),
        b"SSH_ASKPASS=anything\n",
    ):
        with pytest.raises(desktop.DesktopError):
            desktop.installed_askpass(raw)
    config = desktop.hotkey_configuration(b"-- original\n")
    assert (
        b'hl.env("SSH_ASKPASS", "/home/ntw/.local/bin/omarchy-ssh-askpass", true)'
        in config
    )


def test_failed_stop_cannot_bypass_acl_restoration(
    desktop: Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def stop() -> None:
        calls.append("stop")
        raise subprocess.CalledProcessError(1, ["systemctl", "stop"])

    def restore(identity: object) -> None:
        assert identity == {"device": 1}
        calls.append("restore")

    monkeypatch.setattr(desktop, "_restore_acl", restore)
    with pytest.raises(desktop.DesktopError, match="original_acl_restored=true"):
        desktop.finish_token_cleanup({"device": 1}, stop)
    assert calls == ["stop", "restore"]


def test_acl_failure_is_explicit_even_after_process_exit(
    desktop: Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    def restore(_identity: object) -> None:
        raise OSError("device replaced")

    monkeypatch.setattr(desktop, "_restore_acl", restore)
    with pytest.raises(desktop.DesktopError, match="original_acl_restored=false"):
        desktop.finish_token_cleanup({}, lambda: None)


@pytest.mark.parametrize("stop_terminates", [True, False])
def test_real_pinned_child_death_proves_cleanup_despite_stop_command_error(
    desktop: Desktop, monkeypatch: pytest.MonkeyPatch, stop_terminates: bool
) -> None:
    child = subprocess.Popen(("/usr/bin/sleep", "30"))
    stopped = False
    raw = Path(f"/proc/{child.pid}/stat").read_text()
    start = raw[raw.rindex(")") + 2 :].split()[19]

    def command(argv: tuple[str, ...], **_kwargs: object) -> bytes:
        nonlocal stopped
        if "stop" in argv:
            stopped = True
            if stop_terminates:
                child.terminate()
                child.wait(timeout=3)
            raise subprocess.CalledProcessError(1, argv)
        return b"\n"

    def process(pid: int, _executable: Path) -> Path:
        assert pid == child.pid
        return Path(f"/proc/{pid}")

    monkeypatch.setattr(desktop, "_command", command)
    monkeypatch.setattr(desktop, "_process", process)
    monkeypatch.setattr(
        desktop,
        "_token_pid",
        lambda: 0 if stopped and child.poll() is not None else child.pid,
    )
    try:
        desktop.stop_supervised_token(child.pid, start)
        assert child.poll() is not None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def test_actual_process_askpass_is_preserved_and_other_launcher_refuses(
    desktop: Desktop,
) -> None:
    raw = b"XDG_SESSION_ID=c1\0XDG_RUNTIME_DIR=/run/user/1000\0WAYLAND_DISPLAY=wayland-1\0DISPLAY=:0\0HYPRLAND_INSTANCE_SIGNATURE=real_instance\0SSH_ASKPASS=/home/ntw/.local/bin/omarchy-ssh-askpass\0"
    assert (
        desktop.process_environment(raw, "c1")["SSH_ASKPASS"]
        == "/home/ntw/.local/bin/omarchy-ssh-askpass"
    )
    with pytest.raises(desktop.DesktopError):
        desktop.process_environment(
            raw.replace(b"omarchy-ssh-askpass", b"other-launcher"), "c1"
        )

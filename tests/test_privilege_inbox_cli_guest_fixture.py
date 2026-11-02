"""Guest-only fixtures must reject host execution before any production operation."""

from __future__ import annotations

import fcntl
import importlib.util
import os
import socket
import stat
import struct
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator

_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("name", "check"),
    [
        ("inbox-cli-registration-run.sh", "inbox_registration_require_clean_cleanup"),
        ("inbox-cli-probe-run.sh", "inbox_probe_require_clean_cleanup"),
    ],
)
@pytest.mark.parametrize("case", ["clean", "failed", "missing"])
def test_collector_rejects_cleanup_markers_and_unreadable_logs(
    tmp_path: Path, name: str, check: str, case: str
) -> None:
    log = tmp_path / "serial.log"
    if case != "missing":
        log.write_text(
            "guest_exit=0\n"
            if case == "clean"
            else "OMARCHY_INBOX_REGISTRATION cleanup_failed=sync\nOMARCHY_INBOX_PROBE cleanup_failed=sync\n"
        )
    result = subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; "$2" "$3"',
            "collector-test",
            str(_ROOT / "privilege/lab" / name),
            check,
            str(log),
        ),
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == {"clean": 0, "failed": 65, "missing": 2}[case]


@pytest.mark.parametrize(
    "name", ["inbox-cli-registration-guest.sh", "inbox-cli-probe-guest.sh"]
)
def test_guest_shell_refuses_host_without_shutdown_actions(
    tmp_path: Path, name: str
) -> None:
    tools = tmp_path / "bin"
    tools.mkdir()
    actions = tmp_path / "actions"
    for command, body in (
        ("id", "printf '1000\\n'"),
        ("sync", ":"),
        ("systemctl", 'printf called >> "$INBOX_TEST_ACTIONS"'),
    ):
        path = tools / command
        path.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n")
        path.chmod(0o755)
    result = subprocess.run(
        ("/usr/bin/bash", str(_ROOT / "privilege/lab" / name)),
        env={"PATH": f"{tools}:/usr/bin:/bin", "INBOX_TEST_ACTIONS": str(actions)},
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode != 0
    assert not actions.exists(), result.stdout + result.stderr


@pytest.mark.parametrize(
    ("name", "guard"),
    [
        ("inbox-cli-registration-guest.sh", "inbox_registration_require_guest"),
        ("inbox-cli-probe-guest.sh", "inbox_probe_require_guest"),
    ],
)
def test_guest_shell_rejects_failed_interface_enumeration(
    name: str, guard: str
) -> None:
    script = r"""
source "$1"
id() { printf '0\n'; }
cat() {
    case "$1" in
        */product_name) printf 'PrivilegeLab\n' ;;
        *) printf 'omarchy-privilege-lab-v1\n' ;;
    esac
}
test() { return 0; }
find() { return 7; }
"$2"
"""
    result = subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            script,
            "guest-guard-test",
            str(_ROOT / "privilege/lab" / name),
            guard,
        ),
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 69, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("name", "finish"),
    [
        ("inbox-cli-registration-guest.sh", "inbox_registration_finish"),
        ("inbox-cli-probe-guest.sh", "inbox_probe_guest_finish"),
    ],
)
@pytest.mark.parametrize("original_status", [0, 13])
def test_guest_cleanup_attempts_shutdown_and_preserves_original_failure(
    tmp_path: Path, name: str, finish: str, original_status: int
) -> None:
    actions = tmp_path / "actions"
    script = r"""
source "$1"
sync() { return 7; }
systemctl() { printf 'poweroff\n' >> "$INBOX_TEST_ACTIONS"; return 9; }
tail() { return 0; }
trap "$2" EXIT
exit "$3"
"""
    result = subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            script,
            "guest-cleanup-test",
            str(_ROOT / "privilege/lab" / name),
            finish,
            str(original_status),
        ),
        env={"PATH": "/usr/bin:/bin", "INBOX_TEST_ACTIONS": str(actions)},
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == (original_status or 7), result.stdout + result.stderr
    assert actions.read_text() == "poweroff\n"


def _fixture_module(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), _ROOT / "privilege/lab" / name
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_guest_master_starter_drains_and_caps_oversized_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture = _fixture_module("inbox-cli-registration-fixture.py")
    log = tmp_path / "inbox-master.stderr"
    starter = fixture.GuestMasterStarter(log)
    pid = starter.start(
        (
            sys.executable,
            "-c",
            "import sys; sys.stderr.buffer.write(b'x' * (1024 * 1024))",
        ),
        environment=dict(os.environ),
    )
    assert starter._children[pid].wait(timeout=5) == 0
    starter.report_error()
    diagnostic = log.read_bytes()
    assert diagnostic == b"x" * 16_384
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert "cold_master_stderr=" in capsys.readouterr().out


def test_scope_streams_are_fresh_directional_pipes_with_eof_input() -> None:
    fixture = _fixture_module("inbox-cli-registration-fixture.py")
    identities: set[tuple[int, int]] = set()
    descriptors: list[int] = []
    with ExitStack() as cleanup:
        for _ in range(3):
            current: tuple[int, int, int] = fixture.fresh_scope_stdio(cleanup)
            assert len(current) == 3
            for descriptor, expected in zip(
                current, (os.O_RDONLY, os.O_WRONLY, os.O_WRONLY), strict=True
            ):
                metadata = os.fstat(descriptor)
                assert stat.S_ISFIFO(metadata.st_mode)
                assert fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE == expected
                assert (metadata.st_dev, metadata.st_ino) not in identities
                identities.add((metadata.st_dev, metadata.st_ino))
            assert os.read(current[0], 1) == b""
            descriptors.extend(current)
    for descriptor in descriptors:
        with pytest.raises(OSError):
            os.fstat(descriptor)


@pytest.mark.parametrize(
    ("owner", "mode", "size"),
    [(0, 0o644, 25), (1000, 0o644, 25), (0, 0o666, 25), (0, 0o644, 129)],
)
def test_guest_serial_record_requires_root_ownership_and_bounded_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner: int, mode: int, size: int
) -> None:
    fixture = _fixture_module("inbox-cli-registration-fixture.py")
    read_serial: object = fixture.read_guest_serial
    assert callable(read_serial)
    path = tmp_path / "serial"
    path.write_text("omarchy-privilege-lab-v1\n" if size == 25 else "x" * size)
    path.chmod(mode)
    real_fstat = os.fstat

    def recorded_metadata(descriptor: int) -> os.stat_result:
        metadata = real_fstat(descriptor)
        return os.stat_result(
            (
                metadata.st_mode,
                metadata.st_ino,
                metadata.st_dev,
                metadata.st_nlink,
                owner,
                metadata.st_gid,
                metadata.st_size,
                metadata.st_atime,
                metadata.st_mtime,
                metadata.st_ctime,
            )
        )

    monkeypatch.setattr(fixture, "_GUEST_SERIAL", path)
    monkeypatch.setattr(os, "fstat", recorded_metadata)
    if owner == 0 and mode == 0o644 and size == 25:
        assert read_serial() == "omarchy-privilege-lab-v1"
    else:
        with pytest.raises(ValueError, match="root-owned and bounded"):
            read_serial()


@pytest.mark.parametrize(
    "name",
    ["inbox-cli-enroll-fixture.py", "inbox-cli-registration-fixture.py"],
)
def test_fixture_refuses_non_guest_before_operational_entry(name: str) -> None:
    if (
        Path("/sys/class/dmi/id/product_name").read_text().strip() == "PrivilegeLab"
        and Path("/etc/omarchy-privilege-lab-guest").exists()
    ):
        pytest.skip("host-refusal test is for the host only")
    completed = subprocess.run(
        (
            sys.executable,
            "-I",
            "-c",
            "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
            "runpy.run_path(sys.argv.pop(1),run_name='__main__')",
            str(_ROOT / "lib"),
            str(_ROOT / "privilege/lab" / name),
        ),
        env={"PATH": "/usr/bin:/bin", "OMARCHY_AUTH_PROMPTS_TEST": "1"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert completed.returncode != 0
    assert b"isolated guest" in completed.stderr
    assert b"ModuleNotFoundError" not in completed.stderr
    assert not completed.stdout
    assert os.geteuid() != 0 or b"requires the isolated guest" in completed.stderr


@pytest.mark.parametrize("unsafe", ["unprepared", "usb", "network"])
@pytest.mark.parametrize(
    ("name", "guard_name", "uid"),
    [
        ("inbox-cli-enroll-fixture.py", "require_guest", 0),
        ("inbox-cli-registration-fixture.py", "require_guest_user", 1000),
    ],
)
def test_both_entries_refuse_misprovisioned_guest(
    monkeypatch: pytest.MonkeyPatch, unsafe: str, name: str, guard_name: str, uid: int
) -> None:
    fixture = _fixture_module(name)
    guard: object = getattr(fixture, guard_name)
    assert callable(guard)
    contents = {
        "/etc/omarchy-privilege-lab-guest": "omarchy-privilege-lab-v1",
        "/sys/class/dmi/id/product_name": "PrivilegeLab",
        "/sys/class/dmi/id/product_serial": "omarchy-privilege-lab-v1",
    }

    def read_text(path: Path) -> str:
        return contents[str(path)]

    def is_file(path: Path) -> bool:
        return (
            str(path) == "/var/lib/omarchy-privilege-lab-prepared"
            and unsafe != "unprepared"
        )

    def exists(path: Path) -> bool:
        return str(path) == "/sys/bus/usb/devices/usb1" and unsafe == "usb"

    def iterdir(_path: Path) -> Iterator[Path]:
        return iter([Path("lo"), Path("eth0")] if unsafe == "network" else [Path("lo")])

    with monkeypatch.context() as patch:
        patch.setattr(os, "getuid", lambda: uid)
        patch.setattr(os, "geteuid", lambda: uid)
        patch.setattr(Path, "read_text", read_text)
        patch.setattr(Path, "is_file", is_file)
        patch.setattr(Path, "exists", exists)
        patch.setattr(Path, "iterdir", iterdir)
        if uid == 1000:
            patch.setattr(
                fixture, "read_guest_serial", lambda: "omarchy-privilege-lab-v1"
            )
        with pytest.raises(ValueError, match="isolated guest"):
            guard()


def test_lost_route_open_closes_only_owned_master(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import privilege_connection
    import privilege_enrollment
    import privilege_inbox_management
    import privilege_local_channel
    import privilege_route_client

    fixture = _fixture_module("inbox-cli-registration-fixture.py")
    operation: object = fixture.main
    assert callable(operation)
    events: list[str] = []
    selected = SimpleNamespace(
        route_id=b"r" * 16, key=SimpleNamespace(fingerprint="key")
    )

    class Master:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def status(self) -> SimpleNamespace:
            return SimpleNamespace(state="disconnected")

        def connect(self, **_kwargs: object) -> SimpleNamespace:
            events.append("master-open")
            return SimpleNamespace(state="connected", lease=SimpleNamespace(owner=None))

        def disconnect(self) -> SimpleNamespace:
            events.append("master-close")
            return SimpleNamespace(state="disconnected")

    class Routes:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def open(self, _request: object) -> None:
            events.append("route-open")
            raise ValueError("open reply lost")

        def close(self, _route: object) -> None:
            events.append("route-close")

    monkeypatch.setattr(fixture, "require_guest_user", lambda: None)

    def cold(_selected: object) -> object:
        return object()

    def select(**_kwargs: object) -> SimpleNamespace:
        return selected

    def load(_path: object) -> SimpleNamespace:
        return SimpleNamespace(select_by_key_label=select)

    monkeypatch.setattr(fixture, "LoopbackColdMaster", cold)
    monkeypatch.setattr(privilege_connection, "ManagedMasterProvider", Master)
    monkeypatch.setattr(privilege_route_client, "RouteClient", Routes)
    monkeypatch.setattr(privilege_local_channel, "LocalBrokerChannel", lambda: object())
    monkeypatch.setattr(
        privilege_inbox_management, "InboxManagementClient", lambda: object()
    )
    monkeypatch.setattr(
        privilege_enrollment,
        "load_root_owned",
        load,
    )
    monkeypatch.setattr(
        privilege_enrollment,
        "load_production_enrollment",
        lambda: SimpleNamespace(local_machine="main"),
    )
    with pytest.raises(ValueError, match="open reply lost"):
        operation()
    assert events == ["master-open", "route-open", "master-close"]


@pytest.mark.parametrize("native_release", [False, True])
def test_raw_denial_sends_pilk_without_registration_and_rejects_release(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, native_release: bool
) -> None:
    import privilege_local_channel
    from privilege_scope_launch import InteractiveLaunchRequest, InteractiveTopology
    from privilege_ssh import LocalRuntimeInspector

    fixture = _fixture_module("inbox-cli-registration-fixture.py")
    operation: object = fixture.native_release_before_picv
    assert callable(operation)
    monkeypatch.setattr(fixture, "require_guest_user", lambda: None)
    identity = LocalRuntimeInspector().inspect_process(os.getpid())
    assert identity is not None
    real_readlink = Path.readlink

    def restricted_readlink(path: Path) -> Path:
        if path.name == "exe":
            raise PermissionError("held setuid child executable is root-readable only")
        return real_readlink(path)

    monkeypatch.setattr(Path, "readlink", restricted_readlink)
    pidfd = os.pidfd_open(identity.pid)
    route, scope, nonce = b"r" * 16, b"s" * 16, b"n" * 32
    prepared = (
        b"PILA\1\0"
        + route
        + scope
        + nonce
        + (1000).to_bytes(4, "big")
        + identity.pid.to_bytes(4, "big")
        + identity.start_time.to_bytes(8, "big")
        + (5_000_000_000).to_bytes(8, "big")
    )
    release = (
        b"PILR\1\0"
        + route
        + scope
        + nonce
        + identity.pid.to_bytes(4, "big")
        + identity.start_time.to_bytes(8, "big")
    )
    sent: list[bytes] = []
    closed: list[bool] = []

    class Endpoint:
        def sendmsg(
            self, buffers: list[bytes], _ancillary: list[tuple[int, int, bytes]]
        ) -> int:
            sent.append(buffers[0])
            return len(buffers[0])

        def send(self, frame: bytes) -> int:
            sent.append(frame)
            return len(frame)

        def recvmsg(
            self, *_arguments: object
        ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str]:
            if len(sent) == 1:
                return (
                    prepared,
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", pidfd))],
                    socket.MSG_CMSG_CLOEXEC,
                    "",
                )
            return (
                release if native_release else b"PILR\1\1\2",
                [],
                socket.MSG_CMSG_CLOEXEC,
                "",
            )

        def close(self) -> None:
            closed.append(True)

    def connect(_endpoint: object, *, timeout_seconds: float) -> Endpoint:
        assert timeout_seconds == 5
        return Endpoint()

    monkeypatch.setattr(privilege_local_channel, "open_verified_broker_socket", connect)
    request = InteractiveLaunchRequest(
        route_id=route,
        topology=InteractiveTopology.PIPES,
        argv=(b"/usr/bin/true",),
        cwd=b"/",
        environment=(),
    )
    if native_release:
        with pytest.raises(ValueError, match="released a child without PICV"):
            operation(request, (0, 1, 2), tmp_path / "marker")
    else:
        operation(request, (0, 1, 2), tmp_path / "marker")
    assert [packet[:5] for packet in sent] == [b"PILS\1", b"PILK\1"]
    assert closed == [True]
    with pytest.raises(OSError):
        os.fstat(pidfd)


def test_raw_denial_reports_typed_pila_refusal_before_pidfd_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import privilege_local_channel
    from privilege_route_client import BrokerErrorCode
    from privilege_scope_launch import (
        InteractiveLaunchRequest,
        InteractiveScopeRefusal,
        InteractiveTopology,
    )

    fixture = _fixture_module("inbox-cli-registration-fixture.py")
    operation: object = fixture.native_release_before_picv
    assert callable(operation)
    monkeypatch.setattr(fixture, "require_guest_user", lambda: None)
    route = b"r" * 16
    refusal = b"PILA\1\1" + bytes(
        (tuple(BrokerErrorCode).index(BrokerErrorCode.denied),)
    )
    sent: list[bytes] = []

    class Endpoint:
        def sendmsg(
            self, buffers: list[bytes], _ancillary: list[tuple[int, int, bytes]]
        ) -> int:
            sent.append(buffers[0])
            return len(buffers[0])

        def recvmsg(
            self, *_arguments: object
        ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str]:
            return refusal, [], socket.MSG_CMSG_CLOEXEC, ""

        def close(self) -> None:
            return None

    def connect(_endpoint: object, *, timeout_seconds: float) -> Endpoint:
        assert timeout_seconds == 5
        return Endpoint()

    monkeypatch.setattr(privilege_local_channel, "open_verified_broker_socket", connect)
    request = InteractiveLaunchRequest(
        route_id=route,
        topology=InteractiveTopology.PIPES,
        argv=(b"/usr/bin/true",),
        cwd=b"/",
        environment=(),
    )
    with pytest.raises(InteractiveScopeRefusal, match="denied"):
        operation(request, (0, 1, 2), tmp_path / "marker")
    assert [packet[:5] for packet in sent] == [b"PILS\1"]

"""Constrain paired guests to a private Unix Ethernet link and measured inputs."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType
    from typing import TypeGuard


class PairModule(Protocol):
    PairError: type[Exception]
    GuestInputs: Callable[..., object]

    def sealed_collector(self, contents: bytes, expected: str) -> int: ...

    def collect_pair(self, **kwargs: object) -> Path: ...

    def network_record(self, role: Literal["main", "laptop"], nonce: str) -> bytes: ...
    def network_arguments(
        self, role: Literal["main", "laptop"], descriptor: int
    ) -> tuple[str, ...]: ...
    def qemu_arguments(
        self,
        role: Literal["main", "laptop"],
        directory: Path,
        descriptor: int,
        accelerator: str,
        qmp: Path | None = None,
    ) -> tuple[str, ...]: ...
    def verify_file(self, path: Path, expected: str) -> None: ...
    def verify_seed_record(
        self, seed: Path, role: Literal["main", "laptop"], nonce: str
    ) -> None: ...

    def verify_prepared_build(self, prepared: Path, expected: str) -> Path: ...
    def check_guest(
        self,
        role: Literal["main", "laptop"],
        nonce: str,
        expected: str,
        *,
        root: Path = ...,
        runner: object = ...,
    ) -> str: ...


def _interface(module: ModuleType) -> TypeGuard[PairModule]:
    return all(
        callable(getattr(module, name, None))
        for name in (
            "network_record",
            "network_arguments",
            "verify_file",
            "verify_prepared_build",
            "check_guest",
            "PairError",
        )
    )


def _module() -> PairModule:
    path = Path(__file__).resolve().parent.parent / "privilege/lab/upgrade-pair.py"
    spec = importlib.util.spec_from_file_location("upgrade_pair", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert _interface(module)
    return module


def _record(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _sha(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def test_network_records_bind_distinct_roles_and_one_peer() -> None:
    module = _module()
    main: object = json.loads(module.network_record("main", "a" * 64))
    laptop: object = json.loads(module.network_record("laptop", "a" * 64))
    assert isinstance(main, dict)
    assert isinstance(laptop, dict)
    assert main["address"] == "192.0.2.1/30"
    assert main["peer"] == "192.0.2.2"
    assert laptop["address"] == "192.0.2.2/30"
    assert laptop["peer"] == "192.0.2.1"
    assert main["accepted"] is False
    assert laptop["accepted"] is False
    assert main["gateway"] is None
    assert main["dns"] == []
    assert main["mac"] != laptop["mac"]
    with pytest.raises(module.PairError):
        module.network_record("main", "short")


def test_network_uses_only_preconnected_anonymous_unix_stream() -> None:
    module = _module()
    endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with endpoint, peer:
        for role in ("main", "laptop"):
            args = module.network_arguments(role, endpoint.fileno())
            assert args == (
                "-netdev",
                f"socket,id=pair,fd={endpoint.fileno()}",
                "-device",
                "virtio-net-pci,netdev=pair,mac="
                + ("52:54:00:70:61:01" if role == "main" else "52:54:00:70:61:02"),
            )
            assert not any(
                word in " ".join(args)
                for word in (
                    "hostfwd",
                    "bridge",
                    "tap",
                    "user,",
                    "listen=",
                    "connect=",
                    "addr.path",
                )
            )


def test_network_refuses_listening_or_internet_socket(tmp_path: Path) -> None:
    module = _module()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
        endpoint.bind(str(tmp_path / "listener"))
        endpoint.listen()
        with pytest.raises(module.PairError):
            module.network_arguments("main", endpoint.fileno())
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as endpoint,
        pytest.raises(module.PairError),
    ):
        module.network_arguments("main", endpoint.fileno())


def test_pinned_file_ignores_access_time_but_rejects_changed_bytes(
    tmp_path: Path,
) -> None:
    module = _module()
    path = tmp_path / "input"
    path.write_bytes(b"pinned")
    os.utime(path, ns=(1, 1))
    module.verify_file(path, _sha(b"pinned"))
    path.write_bytes(b"changed")
    with pytest.raises(module.PairError):
        module.verify_file(path, _sha(b"pinned"))


def test_pinned_file_refuses_symlink_parent(tmp_path: Path) -> None:
    module = _module()
    directory = tmp_path / "real"
    directory.mkdir()
    (directory / "input").write_bytes(b"pin")
    alias = tmp_path / "alias"
    alias.symlink_to(directory, target_is_directory=True)
    with pytest.raises(module.PairError):
        module.verify_file(alias / "input", _sha(b"pin"))


def test_prepared_manifest_cannot_add_unrelated_host_files(tmp_path: Path) -> None:
    module = _module()
    images = tmp_path / "images"
    images.mkdir()
    encoded = (
        "a" * 64 + "  ../../etc/passwd\n" + "b" * 64 + "  privilege-lab-data.raw\n"
    ).encode()
    (images / "prepared-disks.sha256").write_bytes(encoded)
    with pytest.raises(module.PairError):
        module.verify_prepared_build(tmp_path, _sha(encoded))


def _guest(root: Path, module: PairModule) -> str:
    nonce = "a" * 64
    for relative in (
        "etc",
        "sys/devices/virtual/dmi/id",
        "sys/class/net/lo",
        "sys/class/net/enp0s1",
        "sys/bus/usb/devices",
        "var/lib",
        "run/omarchy-privilege-lab-pair-seed",
    ):
        (root / relative).mkdir(parents=True, exist_ok=True)
    (root / "etc/omarchy-privilege-lab-guest").write_text("omarchy-privilege-lab-v1\n")
    (root / "sys/devices/virtual/dmi/id/product_name").write_text("PrivilegeLab\n")
    (root / "sys/devices/virtual/dmi/id/product_serial").write_text(
        "omarchy-privilege-lab-v1\n"
    )
    (root / "var/lib/omarchy-privilege-lab-prepared").touch()
    (root / "sys/class/net/enp0s1/device").mkdir()
    (root / "sys/class/net/enp0s1/device/modalias").write_text(
        "virtio:d00000001v00001AF4\n"
    )
    (root / "sys/class/net/enp0s1/address").write_text("52:54:00:70:61:01\n")
    encoded = module.network_record("main", nonce)
    (
        root / "run/omarchy-privilege-lab-pair-seed/upgrade-pair-network.json"
    ).write_bytes(encoded)
    return _sha(encoded)


def _runner(
    arguments: tuple[str, ...], **_kwargs: object
) -> subprocess.CompletedProcess[bytes]:
    result: object
    if "-6" in arguments:
        result = (
            [
                {"ifname": "lo", "addr_info": [{"local": "::1", "prefixlen": 128}]},
                {"ifname": "enp0s1", "addr_info": list[object]()},
            ]
            if "address" in arguments
            else [{"dst": "::1", "dev": "lo"}]
        )
        return subprocess.CompletedProcess(
            arguments, 0, json.dumps(result).encode(), b""
        )
    if "address" in arguments:
        result = [
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
            {
                "ifname": "enp0s1",
                "addr_info": [{"local": "192.0.2.1", "prefixlen": 30}],
            },
        ]
    else:
        result = [{"dst": "192.0.2.0/30", "dev": "enp0s1"}]
    return subprocess.CompletedProcess(arguments, 0, json.dumps(result).encode(), b"")


def test_guest_accepts_only_fixed_role_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    pin = _guest(tmp_path, module)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert (
        module.check_guest("main", "a" * 64, pin, root=tmp_path, runner=_runner)
        == "enp0s1"
    )
    with pytest.raises(module.PairError):
        module.check_guest("laptop", "a" * 64, pin, root=tmp_path, runner=_runner)


@pytest.mark.parametrize("mutation", ["nic", "usb", "mac"])
def test_guest_refuses_extra_hardware_or_substituted_mac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    module = _module()
    pin = _guest(tmp_path, module)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    if mutation == "nic":
        (tmp_path / "sys/class/net/enp0s2").mkdir()
    elif mutation == "usb":
        (tmp_path / "sys/bus/usb/devices/usb1").mkdir()
    else:
        (tmp_path / "sys/class/net/enp0s1/address").write_text("52:54:00:70:61:02\n")
    with pytest.raises(module.PairError):
        module.check_guest("main", "a" * 64, pin, root=tmp_path, runner=_runner)


def test_guest_refuses_default_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    pin = _guest(tmp_path, module)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def routed(
        arguments: tuple[str, ...], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        if "route" in arguments:
            return subprocess.CompletedProcess(
                arguments,
                0,
                b'[{"dst":"default","gateway":"192.0.2.2","dev":"enp0s1"}]',
                b"",
            )
        return _runner(arguments, **kwargs)

    with pytest.raises(module.PairError):
        module.check_guest("main", "a" * 64, pin, root=tmp_path, runner=routed)


def _host_inputs(
    tmp_path: Path, module: PairModule, *, hang: bool
) -> dict[str, object]:
    prepared = tmp_path / "prepared"
    images = prepared / "images"
    images.mkdir(parents=True)
    (images / "privilege-lab-overlay.qcow2").write_bytes(b"root")
    (images / "privilege-lab-data.raw").write_bytes(b"data")
    manifest = (
        _sha(b"root")
        + "  privilege-lab-overlay.qcow2\n"
        + _sha(b"data")
        + "  privilege-lab-data.raw\n"
    ).encode()
    (images / "prepared-disks.sha256").write_bytes(manifest)
    qemu_img = prepared / "tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
    qemu_img.parent.mkdir(parents=True)
    qemu_img.write_text(
        "#!/usr/bin/python3\nimport pathlib,sys\npathlib.Path(sys.argv[-1]).write_bytes(b'overlay')\n"
    )
    qemu_img.chmod(0o700)
    qemu = tmp_path / "fake-qemu"
    qemu.write_text(
        """#!/usr/bin/python3
import os,pathlib,socket,sys,time
arguments=sys.argv[1:]
backend=arguments[arguments.index('-netdev')+1]
fd=int(backend.split('fd=',1)[1])
stream=socket.socket(fileno=fd)
assert stream.family == socket.AF_UNIX
assert stream.getsockname() == ''
assert stream.getpeername() == ''
stream.sendall(b'peer')
assert stream.recv(4) == b'peer'
stream.close()
print('actual-child-serial',flush=True)
"""
        + (
            "pathlib.Path(__file__ + '.pid').write_text(str(os.getpid()))\ntime.sleep(60)\n"
            if hang
            else ""
        )
    )
    qemu.chmod(0o700)
    collector = (
        Path(__file__).resolve().parent.parent / "privilege/lab/upgrade-fixture.py"
    )
    guests: dict[str, object] = {}
    for role in ("main", "laptop"):
        seed_directory = tmp_path / (role + "-seed")
        seed_directory.mkdir()
        (seed_directory / "upgrade-pair-network.json").write_bytes(
            module.network_record(role, "a" * 64)
        )
        seed = tmp_path / (role + ".iso")
        subprocess.run(
            (
                "/usr/bin/xorriso",
                "-as",
                "mkisofs",
                "-quiet",
                "-rock",
                "-output",
                str(seed),
                str(seed_directory),
            ),
            check=True,
            capture_output=True,
            timeout=10,
        )
        guests[role] = module.GuestInputs(
            root=images / "privilege-lab-overlay.qcow2",
            root_sha256=_sha(b"root"),
            data=images / "privilege-lab-data.raw",
            data_sha256=_sha(b"data"),
            seed=seed,
            seed_sha256=_sha(seed.read_bytes()),
            data_format="raw",
        )
    return {
        "main": guests["main"],
        "laptop": guests["laptop"],
        "attempts": tmp_path / "attempts",
        "prepared": prepared,
        "prepared_sha256": _sha(manifest),
        "qemu": qemu,
        "qemu_sha256": _sha(qemu.read_bytes()),
        "qemu_img_sha256": _sha(qemu_img.read_bytes()),
        "collector": collector,
        "collector_sha256": _sha(collector.read_bytes()),
        "nonce": "a" * 64,
        "timeout": 5,
    }


def test_pair_reuses_serial_collector_and_retains_nonacceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    kwargs = _host_inputs(tmp_path, module, hang=False)
    attempt = module.collect_pair(**kwargs)
    for role in ("main", "laptop"):
        assert (attempt / role / "serial.log").read_text() == "actual-child-serial\n"
        assert (attempt / role / ".nobackup").is_file()
    status: object = json.loads((attempt / "collection.json").read_bytes())
    assert _record(status)
    assert status["accepted"] is False
    assert status["collection"] == "complete"
    assert status["collector_exit_codes"] == [0, 0]
    assert status["transport"] == "qemu-unix-socketpair"
    assert "endpoint" not in status


def test_pair_timeout_reaps_owned_child_and_retains_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    kwargs = _host_inputs(tmp_path, module, hang=True)
    kwargs["timeout"] = 1
    with pytest.raises(module.PairError, match="timed out"):
        module.collect_pair(**kwargs)
    attempts = list((tmp_path / "attempts").glob("pair.*"))
    assert len(attempts) == 1
    status: object = json.loads((attempts[0] / "collection.json").read_bytes())
    assert _record(status)
    assert status["collection"] == "failed"
    assert status["cleanup_failed"] is False
    assert status["accepted"] is False
    pid = int((tmp_path / "fake-qemu.pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


@pytest.mark.parametrize("observation", ["address", "route", "default"])
def test_guest_refuses_nonloopback_ipv6(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, observation: str
) -> None:
    module = _module()
    pin = _guest(tmp_path, module)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def ipv6(
        arguments: tuple[str, ...], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        if "-6" in arguments and (
            (observation == "address" and "address" in arguments)
            or (observation != "address" and "route" in arguments)
        ):
            result: object = (
                [
                    {
                        "ifname": "enp0s1",
                        "addr_info": [{"local": "fe80::1", "prefixlen": 64}],
                    }
                ]
                if observation == "address"
                else [
                    {
                        "dev": "enp0s1",
                        "dst": "default" if observation == "default" else "fe80::/64",
                    }
                ]
            )
            return subprocess.CompletedProcess(
                arguments, 0, json.dumps(result).encode(), b""
            )
        return _runner(arguments, **kwargs)

    with pytest.raises(module.PairError, match="IPv6"):
        module.check_guest("main", "a" * 64, pin, root=tmp_path, runner=ipv6)


def test_wrong_embedded_seed_role_refuses_before_any_collector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    kwargs = _host_inputs(tmp_path, module, hang=False)
    kwargs["laptop"] = kwargs["main"]
    with pytest.raises(module.PairError, match="embedded pair seed"):
        module.collect_pair(**kwargs)
    assert not (tmp_path / "attempts").exists()


def test_embedded_seed_nonce_and_missing_record_refuse(tmp_path: Path) -> None:
    module = _module()
    _host_inputs(tmp_path, module, hang=False)
    module.verify_seed_record(tmp_path / "main.iso", "main", "a" * 64)
    with pytest.raises(module.PairError, match="embedded pair seed"):
        module.verify_seed_record(tmp_path / "main.iso", "main", "b" * 64)
    directory = tmp_path / "empty-seed"
    directory.mkdir()
    (directory / "unrelated").write_bytes(b"not a network record")
    subprocess.run(
        (
            "/usr/bin/xorriso",
            "-as",
            "mkisofs",
            "-quiet",
            "-rock",
            "-output",
            str(tmp_path / "empty.iso"),
            str(directory),
        ),
        check=True,
        capture_output=True,
        timeout=10,
    )
    with pytest.raises(module.PairError, match="embedded pair seed"):
        module.verify_seed_record(tmp_path / "empty.iso", "main", "a" * 64)


def test_nested_record_does_not_satisfy_root_iso_record(tmp_path: Path) -> None:
    module = _module()
    directory = tmp_path / "seed"
    (directory / "nested").mkdir(parents=True)
    (directory / "nested/upgrade-pair-network.json").write_bytes(
        module.network_record("main", "a" * 64)
    )
    iso = tmp_path / "nested.iso"
    subprocess.run(
        (
            "/usr/bin/xorriso",
            "-as",
            "mkisofs",
            "-quiet",
            "-rock",
            "-output",
            str(iso),
            str(directory),
        ),
        check=True,
        capture_output=True,
        timeout=10,
    )
    with pytest.raises(module.PairError, match="embedded pair seed"):
        module.verify_seed_record(iso, "main", "a" * 64)


def test_laptop_qmp_preserves_anonymous_pair_network(tmp_path: Path) -> None:
    module = _module()
    endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with endpoint, peer:
        qmp = Path("/run/user/1000/pair-test/laptop.qmp")
        arguments = module.qemu_arguments(
            "laptop", tmp_path, endpoint.fileno(), "kvm", qmp
        )
        assert (
            arguments[arguments.index("-qmp") + 1] == f"unix:{qmp},server=on,wait=off"
        )
        assert (
            arguments[arguments.index("-netdev") + 1]
            == f"socket,id=pair,fd={endpoint.fileno()}"
        )
        assert "virtio-vga" in arguments
        assert "-display" in arguments
        with pytest.raises(module.PairError, match="laptop-only"):
            module.qemu_arguments("main", tmp_path, endpoint.fileno(), "kvm", qmp)


def test_only_main_fresh_child_is_resized_without_changing_backing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    kwargs = _host_inputs(tmp_path, module, hang=False)
    images = tmp_path / "prepared/images"
    kwargs["main"] = module.GuestInputs(
        root=images / "privilege-lab-overlay.qcow2",
        root_sha256=_sha(b"root"),
        data=images / "privilege-lab-data.raw",
        data_sha256=_sha(b"data"),
        seed=tmp_path / "main.iso",
        seed_sha256=_sha((tmp_path / "main.iso").read_bytes()),
        data_format="raw",
        data_size_bytes=4294967296,
    )
    tool = tmp_path / "prepared/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
    tool.write_text(
        "#!/usr/bin/python3\nimport pathlib,sys\nif sys.argv[1]=='create': pathlib.Path(sys.argv[-1]).write_bytes(b'overlay')\nelif sys.argv[1]=='resize':\n assert sys.argv[-1]=='4294967296'\n pathlib.Path(sys.argv[-2]).write_bytes(b'resized-child')\nelse: raise SystemExit(1)\n"
    )
    kwargs["qemu_img_sha256"] = _sha(tool.read_bytes())
    attempt = module.collect_pair(**kwargs)
    assert (attempt / "main/data.qcow2").read_bytes() == b"resized-child"
    assert (attempt / "laptop/data.qcow2").read_bytes() == b"overlay"
    assert (images / "privilege-lab-data.raw").read_bytes() == b"data"


def test_tools_collector_and_child_drop_hostile_host_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Actual ordinary subprocesses report their environment; no emulator boots."""
    module = _module()
    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    kwargs = _host_inputs(tmp_path, module, hang=False)
    tool = tmp_path / "prepared/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
    tool.write_text(
        tool.read_text()
        + "\nimport json,os\npathlib.Path(__file__+'.env.json').write_text(json.dumps(dict(os.environ)))\n"
    )
    qemu = tmp_path / "fake-qemu"
    qemu.write_text(
        qemu.read_text()
        + "\nimport json\npathlib.Path(__file__+'.env.json').write_text(json.dumps(dict(os.environ)))\n"
    )
    kwargs["qemu_img_sha256"] = _sha(tool.read_bytes())
    kwargs["qemu_sha256"] = _sha(qemu.read_bytes())
    hostile = {
        "LD_PRELOAD": "/host-loader.so",
        "LD_LIBRARY_PATH": "/host-libraries",
        "PYTHONPATH": "/host-python",
        "PYTHONHOME": "/host-python-home",
        "QEMU_MODULE_DIR": "/host-modules",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/host-bus",
        "SSH_AUTH_SOCK": "/host-agent",
        "BASH_ENV": "/host-script",
        "HOME": "/host-home",
        "PATH": "/host-bin",
    }
    for name, value in hostile.items():
        monkeypatch.setenv(name, value)
    kwargs["environment"] = hostile
    attempt = module.collect_pair(**kwargs)
    observed_tool: object = json.loads(Path(str(tool) + ".env.json").read_bytes())
    observed_child: object = json.loads(Path(str(qemu) + ".env.json").read_bytes())
    assert _record(observed_tool)
    assert _record(observed_child)
    assert observed_tool == {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/nonexistent",
    }
    assert observed_child == {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(attempt / "home"),
    }


def test_collector_memfd_is_sealed_and_executes_original_bytes(tmp_path: Path) -> None:
    raw = _module()
    contents = b"print('authenticated collector bytes')\n"
    descriptor = raw.sealed_collector(contents, _sha(contents))
    try:
        with pytest.raises(PermissionError):
            os.pwrite(descriptor, b"evil", 0)
        with pytest.raises(PermissionError):
            os.ftruncate(descriptor, 0)
        mutable = tmp_path / "collector.py"
        mutable.write_text("raise RuntimeError('unvetted file')\n")
        result = subprocess.run(
            ("/usr/bin/python3", "-B", "-I", "/proc/self/fd/" + str(descriptor)),
            pass_fds=(descriptor,),
            capture_output=True,
            check=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin"},
        )
        assert result.stdout == b"authenticated collector bytes\n"
    finally:
        os.close(descriptor)

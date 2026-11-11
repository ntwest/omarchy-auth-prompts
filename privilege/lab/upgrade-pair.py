"""Isolated two-guest Ethernet and bounded collection; never acceptance evidence."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import FrameType
    from typing import TypeGuard

Role = Literal["main", "laptop"]
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ADDRESS = {"main": "192.0.2.1", "laptop": "192.0.2.2"}
_MAC = {"main": "52:54:00:70:61:01", "laptop": "52:54:00:70:61:02"}
_MARKER = "omarchy-privilege-lab-v1"


class PairError(ValueError):
    """Pair inputs or observed isolation cannot establish this lab transport."""


@dataclass(frozen=True)
class GuestInputs:
    """Explicit measured backing inputs; the collector creates disposable overlays."""

    root: Path
    root_sha256: str
    data: Path
    data_sha256: str
    seed: Path
    seed_sha256: str
    data_format: Literal["raw", "qcow2"] = "qcow2"
    data_size_bytes: int | None = None


@dataclass(frozen=True)
class GraphicsInputs:
    module_directory: Path
    provenance: Path


def verify_graphics(inputs: GraphicsInputs) -> None:
    verify_file(
        inputs.provenance,
        "7e58f9d204b41135e3b11d11a645b8a638952e1755b7e1b4132f4df17a26bc0a",
    )
    for name, digest in (
        (
            "hw-display-virtio-gpu.so",
            "c66702567f97ad7997dab3d3c253dd0694277194c248659d9cf6601845b41ae5",
        ),
        (
            "hw-display-virtio-vga.so",
            "2c7a1cb94d06400f9f05512609eb7ff45d601acdcb29c53128270a7cb23ea598",
        ),
    ):
        verify_file(inputs.module_directory / name, digest)


def minimal_environment(*, home: Path = Path("/nonexistent")) -> dict[str, str]:
    """Never propagate host loaders, agents, buses, Python or QEMU settings."""
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(home),
    }


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _role(value: str) -> Role:
    if value == "main":
        return "main"
    if value == "laptop":
        return "laptop"
    raise PairError("unknown pair role")


def _digest(value: str) -> None:
    if _HASH.fullmatch(value) is None:
        raise PairError("invalid SHA256 or nonce")


def _path(path: Path) -> None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(char in str(path) for char in (",", "\n", "\r", "\0"))
        or any(part.is_symlink() for part in (path, *path.parents))
    ):
        raise PairError("unsafe pair path")


def verify_file(path: Path, expected: str) -> None:
    """Rehash exactly one pinned regular file, detecting metadata changes."""
    _digest(expected)
    _path(path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise PairError("pair input is not a regular file")
        sha = hashlib.sha256()
        while chunk := os.read(fd, 1024 * 1024):
            sha.update(chunk)
        after = os.fstat(fd)
        if (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_uid,
            before.st_gid,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_uid,
            after.st_gid,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ) or sha.hexdigest() != expected:
            raise PairError("pair input changed or digest differs")
    finally:
        os.close(fd)


def verify_prepared_build(prepared: Path, expected: str) -> Path:
    """Use the same pinned prepared-disk manifest and checker as upgrade-run.sh."""
    manifest = prepared / "images/prepared-disks.sha256"
    verify_file(manifest, expected)
    rows = manifest.read_text().splitlines()
    names = ("privilege-lab-overlay.qcow2", "privilege-lab-data.raw")
    if len(rows) != 2 or any(
        re.fullmatch(r"[0-9a-f]{64}  " + re.escape(name), row) is None
        for name, row in zip(names, rows, strict=True)
    ):
        raise PairError("unexpected prepared disk manifest")
    for row, name in zip(rows, names, strict=True):
        _path(prepared / "images" / name)
        verify_file(prepared / "images" / name, row[:64])
    subprocess.run(
        ("/usr/bin/sha256sum", "--check", "--status", "prepared-disks.sha256"),
        cwd=prepared / "images",
        check=True,
        timeout=300,
        env=minimal_environment(),
    )
    return prepared / "tools/qemu-img-11.1.2-1/usr/bin/qemu-img"


def network_record(role: Role, nonce: str) -> bytes:
    """Seed the fixed role, peer, MAC and /30 without creating any authority."""
    _role(role)
    _digest(nonce)
    peer: Role = "laptop" if role == "main" else "main"
    return (
        json.dumps(
            {
                "version": 1,
                "kind": "isolated-upgrade-pair",
                "accepted": False,
                "nonce": nonce,
                "role": role,
                "mac": _MAC[role],
                "address": _ADDRESS[role] + "/30",
                "peer": _ADDRESS[peer],
                "gateway": None,
                "dns": [],
                "transport": "qemu-unix-socketpair",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")


def network_arguments(role: Role, descriptor: int) -> tuple[str, ...]:
    """Use only the already-connected anonymous Unix endpoint created by this host."""
    _role(role)
    if type(descriptor) is not int or descriptor < 3:
        raise PairError("invalid pair descriptor")
    with socket.socket(fileno=os.dup(descriptor)) as endpoint:
        if (
            endpoint.family != socket.AF_UNIX
            or endpoint.type != socket.SOCK_STREAM
            or endpoint.getsockname()
            or endpoint.getpeername()
        ):
            raise PairError("pair endpoint must be an anonymous connected Unix stream")
    return (
        "-netdev",
        f"socket,id=pair,fd={descriptor}",
        "-device",
        "virtio-net-pci,netdev=pair,mac=" + _MAC[role],
    )


def verify_seed_record(seed: Path, role: Role, nonce: str) -> None:
    """Read exactly the embedded fixed record, bounding archive output and lifetime."""
    expected = network_record(role, nonce)
    _path(seed)
    fd = os.open(seed, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.pread(fd, 5, 32769) != b"CD001":
            raise PairError("pair seed is not an ISO9660 image")
        _verify_seed_descriptor(fd, expected)
    finally:
        os.close(fd)


def _verify_seed_descriptor(fd: int, expected: bytes) -> None:
    process = subprocess.Popen(
        ("/usr/bin/bsdtar", "-xOf", f"/proc/self/fd/{fd}", "upgrade-pair-network.json"),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        pass_fds=(fd,),
        env=minimal_environment(),
    )
    try:
        if process.stdout is None:
            raise PairError("seed extraction pipe unavailable")
        contents = bytearray()
        deadline = time.monotonic() + 10
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PairError("seed record extraction timed out")
                if not selector.select(min(remaining, 0.1)):
                    continue
                chunk = os.read(
                    process.stdout.fileno(), len(expected) + 1 - len(contents)
                )
                if not chunk:
                    break
                contents.extend(chunk)
                if len(contents) > len(expected):
                    raise PairError("seed record is oversized or duplicated")
        if (
            process.wait(timeout=max(0.001, deadline - time.monotonic())) != 0
            or bytes(contents) != expected
        ):
            raise PairError("embedded pair seed record differs")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        if process.stdout is not None:
            process.stdout.close()


def check_guest(
    role: Role,
    nonce: str,
    expected: str,
    *,
    root: Path = Path("/"),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> str:
    """Validate the real paired NIC after the guest owner configures its address."""
    if os.getuid() != 0 or os.geteuid() != 0:
        raise PairError("paired guest checks require root")
    seed = root / "run/omarchy-privilege-lab-pair-seed/upgrade-pair-network.json"
    verify_file(seed, expected)
    if seed.read_bytes() != network_record(role, nonce):
        raise PairError("paired guest seed differs")
    dmi = root / "sys/devices/virtual/dmi/id"
    if (
        (root / "etc/omarchy-privilege-lab-guest").read_text().strip() != _MARKER
        or (dmi / "product_name").read_text().strip() != "PrivilegeLab"
        or (dmi / "product_serial").read_text().strip() != _MARKER
        or not (root / "var/lib/omarchy-privilege-lab-prepared").is_file()
        or any((root / "sys/bus/usb/devices").glob("usb*"))
    ):
        raise PairError("paired guest identity differs")
    interfaces = list((root / "sys/class/net").iterdir())
    candidates = [path for path in interfaces if path.name != "lo"]
    if len(interfaces) != 2 or len(candidates) != 1:
        raise PairError("paired guest must have exactly loopback and one NIC")
    interface = candidates[0]
    if (
        interface / "device/modalias"
    ).read_text().strip() != "virtio:d00000001v00001AF4":
        raise PairError("paired guest NIC is not the expected virtio device")
    if (interface / "address").read_text().strip() != _MAC[role]:
        raise PairError("paired guest MAC differs")
    result = runner(
        ("/usr/bin/ip", "-j", "-4", "address", "show"),
        check=True,
        capture_output=True,
        timeout=5,
        env=minimal_environment(),
    )
    addresses: object = json.loads(result.stdout)
    if not _array(addresses) or len(addresses) != 2:
        raise PairError("paired guest address enumeration differs")
    observed: list[str] = []
    for entry in addresses:
        if not _object(entry) or not _array(entry.get("addr_info")):
            raise PairError("invalid paired address observation")
        entries = entry["addr_info"]
        if not _array(entries):
            raise PairError("invalid paired address list")
        for address in entries:
            if not _object(address):
                raise PairError("invalid paired address")
            if entry.get("ifname") == "lo":
                if address.get("local") != "127.0.0.1" or address.get("prefixlen") != 8:
                    raise PairError("unexpected loopback address")
            elif (
                entry.get("ifname") == interface.name and address.get("prefixlen") == 30
            ):
                local = address.get("local")
                if not isinstance(local, str):
                    raise PairError("invalid paired local address")
                observed.append(local)
            else:
                raise PairError("unexpected paired guest address")
    if observed != [_ADDRESS[role]]:
        raise PairError("paired guest address differs")
    routes = runner(
        ("/usr/bin/ip", "-j", "-4", "route", "show", "table", "all"),
        check=True,
        capture_output=True,
        timeout=5,
        env=minimal_environment(),
    )
    route_values: object = json.loads(routes.stdout)
    if not _array(route_values) or not route_values:
        raise PairError("paired routes missing")
    for route in route_values:
        if (
            not _object(route)
            or route.get("gateway") is not None
            or route.get("dev") not in {"lo", interface.name}
        ):
            raise PairError("unexpected paired guest route")
        if route.get("dst") not in {
            "127.0.0.0/8",
            "127.0.0.1",
            "127.255.255.255",
            "192.0.2.0/30",
            _ADDRESS[role],
            "192.0.2.0",
            "192.0.2.3",
        }:
            raise PairError("unexpected paired guest route destination")
    ipv6_addresses = runner(
        ("/usr/bin/ip", "-j", "-6", "address", "show"),
        check=True,
        capture_output=True,
        timeout=5,
        env=minimal_environment(),
    )
    observed_ipv6: object = json.loads(ipv6_addresses.stdout)
    if not _array(observed_ipv6):
        raise PairError("invalid IPv6 address enumeration")
    for entry in observed_ipv6:
        if not _object(entry):
            raise PairError("invalid IPv6 address observation")
        info = entry.get("addr_info")
        if not _array(info) or entry.get("ifname") not in {"lo", interface.name}:
            raise PairError("unexpected IPv6 interface")
        for address in info:
            if (
                not _object(address)
                or entry.get("ifname") != "lo"
                or address.get("local") != "::1"
                or address.get("prefixlen") != 128
            ):
                raise PairError("non-loopback IPv6 address is forbidden")
    ipv6_routes = runner(
        ("/usr/bin/ip", "-j", "-6", "route", "show", "table", "all"),
        check=True,
        capture_output=True,
        timeout=5,
        env=minimal_environment(),
    )
    observed_routes: object = json.loads(ipv6_routes.stdout)
    if not _array(observed_routes):
        raise PairError("invalid IPv6 route enumeration")
    for route in observed_routes:
        if (
            not _object(route)
            or route.get("dev") != "lo"
            or route.get("dst") not in {"::1", "::1/128"}
            or route.get("gateway") is not None
        ):
            raise PairError("non-loopback IPv6 route is forbidden")
    return interface.name


def qemu_arguments(
    role: Role,
    directory: Path,
    descriptor: int,
    accelerator: str,
    qmp: Path | None = None,
) -> tuple[str, ...]:
    if accelerator not in {"kvm", "tcg"}:
        raise PairError("unknown pair accelerator")
    args = (
        "-accel",
        accelerator,
        "-machine",
        "q35,usb=off",
        "-smbios",
        "type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=" + _MARKER,
        "-m",
        "4096",
        "-smp",
        "2",
        "-display",
        "none",
        "-monitor",
        "none",
        "-no-reboot",
        "-serial",
        "stdio",
        "-drive",
        f"file={directory}/root.qcow2,format=qcow2,if=none,id=lab_root",
        "-device",
        "virtio-blk-pci,drive=lab_root,bootindex=0",
        "-drive",
        f"file={directory}/data.qcow2,format=qcow2,if=none,id=lab_data",
        "-device",
        "virtio-blk-pci,drive=lab_data,serial=omarchy-lab-data",
        "-drive",
        f"file={directory}/seed.iso,format=raw,media=cdrom,readonly=on",
    )
    if role == "laptop":
        args += (
            "-vga",
            "none",
            "-device",
            "virtio-vga",
            "-device",
            "virtio-tablet-pci",
        )
    if qmp is not None:
        if role != "laptop":
            raise PairError("graphical QMP is laptop-only")
        _path(qmp)
        if len(os.fsencode(qmp)) >= 100:
            raise PairError("QMP socket path is too long")
        args += ("-qmp", f"unix:{qmp},server=on,wait=off")
    return args + network_arguments(role, descriptor)


_COLLECTOR_EXEC = "import os,sys; __file__=sys.argv.pop(1); fd=int(sys.argv.pop(1)); source=os.pread(fd,2097153,0); os.close(fd); exec(compile(source,__file__,'exec'))"


def sealed_collector(contents: bytes, expected: str) -> int:
    """Keep authenticated collector bytes immutable through child execution."""
    if (
        not contents
        or len(contents) > 2 * 1024 * 1024
        or hashlib.sha256(contents).hexdigest() != expected
    ):
        raise PairError("collector execution bytes differ")
    descriptor = os.memfd_create(
        "omarchy-pair-collector", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    )
    try:
        with os.fdopen(os.dup(descriptor), "wb") as output:
            output.write(contents)
            output.flush()
        # Linux UAPI fcntl.h: F_ADD_SEALS=1024+9; WRITE|GROW|SHRINK|SEAL=15.
        # Some Python builds omit the names while exposing fcntl().
        fcntl.fcntl(
            descriptor,
            1033,
            0x000F,
        )
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def collect_pair(
    *,
    main: GuestInputs,
    laptop: GuestInputs,
    attempts: Path,
    prepared: Path,
    prepared_sha256: str,
    qemu: Path,
    qemu_sha256: str,
    qemu_img_sha256: str,
    collector: Path,
    collector_sha256: str,
    nonce: str,
    collector_bytes: bytes | None = None,
    environment: Mapping[str, str] | None = None,
    timeout: float = 930,
    graphics: GraphicsInputs | None = None,
) -> Path:
    """Create disposable overlays and reuse the existing bounded serial collector."""
    if os.getuid() == 0 or os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        raise PairError("pair collection requires explicit unprivileged lab mode")
    _digest(nonce)
    if not 1 <= timeout <= 930:
        raise PairError("invalid paired collection timeout")
    _path(attempts)
    qemu_img = verify_prepared_build(prepared, prepared_sha256)
    tools = (
        (qemu, qemu_sha256),
        (qemu_img, qemu_img_sha256),
        (collector, collector_sha256),
    )
    for path, pin in tools:
        verify_file(path, pin)
    # Caller environment mappings are deliberately not forwarded.
    launch_environment = minimal_environment()
    if graphics is not None:
        if (
            qemu_sha256
            != "a2250f5e2b3b07c754473c0817df1cccf6c3c2443fc616dc474c4c311fa6ef1c"
        ):
            raise PairError("graphics modules require the reviewed QEMU binary")
        verify_graphics(graphics)
        launch_environment["QEMU_MODULE_DIR"] = str(graphics.module_directory)
    for role, guest in (("main", main), ("laptop", laptop)):
        if (
            (
                guest.data_size_bytes is not None
                and type(guest.data_size_bytes) is not int
            )
            or guest.data_size_bytes not in {None, 4294967296}
            or (guest.data_size_bytes is not None and role != "main")
        ):
            raise PairError("only the main disposable child may resize to 4GiB")
        if guest.data_format not in {"raw", "qcow2"}:
            raise PairError("unexpected paired data format")
        for path, pin in (
            (guest.root, guest.root_sha256),
            (guest.data, guest.data_sha256),
            (guest.seed, guest.seed_sha256),
        ):
            verify_file(path, pin)
        verify_seed_record(guest.seed, _role(role), nonce)
    attempts.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        stat.S_IMODE(attempts.stat().st_mode) != 0o700
        or attempts.stat().st_uid != os.getuid()
    ):
        raise PairError("pair attempts directory is not private")
    (attempts / ".nobackup").touch()
    attempt = Path(tempfile.mkdtemp(prefix="pair.", dir=attempts))
    (attempt / ".nobackup").touch()
    private_home = attempt / "home"
    private_home.mkdir(mode=0o700)
    (private_home / ".nobackup").touch()
    launch_environment["HOME"] = str(private_home)
    runtime: Path | None = None
    qmp: Path | None = None
    if graphics is not None:
        runtime_parent = Path(f"/run/user/{os.getuid()}")
        _path(runtime_parent)
        parent_metadata = runtime_parent.stat()
        if (
            parent_metadata.st_uid != os.getuid()
            or stat.S_IMODE(parent_metadata.st_mode) != 0o700
        ):
            raise PairError("pair graphical socket parent is not private")
        runtime = Path(tempfile.mkdtemp(prefix="omarchy-pair.", dir=runtime_parent))
        (runtime / ".nobackup").touch()
        qmp = runtime / "laptop.qmp"
        (attempt / "runtime-sockets.json").write_text(
            json.dumps({"laptop_qmp": str(qmp)}, sort_keys=True) + "\n"
        )
    print("Pair attempt: " + str(attempt), flush=True)
    accelerator = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    processes: list[subprocess.Popen[bytes]] = []
    interrupted = False

    def interrupt(signum: int, _frame: FrameType | None) -> None:
        nonlocal interrupted
        interrupted = True
        raise PairError(f"pair collection interrupted by signal {signum}")

    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    status: dict[str, object] = {
        "version": 1,
        "accepted": False,
        "nonce": nonce,
        "transport": "qemu-unix-socketpair",
        "collection": "preparing",
    }
    (attempt / "collection.json").write_text(
        json.dumps(status, sort_keys=True, separators=(",", ":")) + "\n"
    )
    try:
        for sig in handlers:
            signal.signal(sig, interrupt)
        with ExitStack() as stack:
            collector_fd = sealed_collector(
                collector.read_bytes() if collector_bytes is None else collector_bytes,
                collector_sha256,
            )
            stack.callback(os.close, collector_fd)
            main_endpoint, laptop_endpoint = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_STREAM
            )
            stack.enter_context(main_endpoint)
            stack.enter_context(laptop_endpoint)
            jobs: list[tuple[Role, Path, socket.socket]] = []
            for role, guest, endpoint in (
                ("main", main, main_endpoint),
                ("laptop", laptop, laptop_endpoint),
            ):
                typed_role = _role(role)
                directory = attempt / role
                directory.mkdir(mode=0o700)
                (directory / ".nobackup").touch()
                (directory / "upgrade-pair-network.json").write_bytes(
                    network_record(typed_role, nonce)
                )
                for name, backing, image_format in (
                    ("root", guest.root, "qcow2"),
                    ("data", guest.data, guest.data_format),
                ):
                    subprocess.run(
                        (
                            str(qemu_img),
                            "create",
                            "-q",
                            "-f",
                            "qcow2",
                            "-F",
                            image_format,
                            "-b",
                            str(backing),
                            str(directory / (name + ".qcow2")),
                        ),
                        check=True,
                        timeout=30,
                        env=minimal_environment(),
                    )
                if guest.data_size_bytes is not None:
                    subprocess.run(
                        (
                            str(qemu_img),
                            "resize",
                            "-q",
                            "-f",
                            "qcow2",
                            str(directory / "data.qcow2"),
                            str(guest.data_size_bytes),
                        ),
                        check=True,
                        timeout=30,
                        env=minimal_environment(),
                    )
                # A verified private copy keeps a seed replacement from redirecting QEMU.
                with (
                    guest.seed.open("rb") as source,
                    (directory / "seed.iso").open("xb") as destination,
                ):
                    while chunk := source.read(1024 * 1024):
                        destination.write(chunk)
                verify_file(directory / "seed.iso", guest.seed_sha256)
                verify_seed_record(directory / "seed.iso", typed_role, nonce)
                jobs.append((typed_role, directory, endpoint))
            # Bind and verify both private ISO copies before either QEMU starts.
            for typed_role, directory, endpoint in jobs:
                descriptor = endpoint.fileno()
                args = qemu_arguments(
                    typed_role,
                    directory,
                    descriptor,
                    accelerator,
                    qmp if typed_role == "laptop" else None,
                )
                command = (
                    "/usr/bin/python3",
                    "-B",
                    "-I",
                    "-c",
                    _COLLECTOR_EXEC,
                    str(collector),
                    str(collector_fd),
                    "collect-serial-pair-fd",
                    str(directory / "serial.log"),
                    str(descriptor),
                    str(qemu),
                    *args,
                )
                (directory / "qemu-argv.nul").write_bytes(
                    b"\0".join(os.fsencode(item) for item in (str(qemu), *args)) + b"\0"
                )
                stderr = stack.enter_context((directory / "collector.log").open("xb"))
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=stderr,
                    stderr=stderr,
                    env=launch_environment,
                    pass_fds=(descriptor, collector_fd),
                )
                processes.append(process)
                endpoint.close()
            status["collection"] = "running"
            deadline = time.monotonic() + timeout
            while any(process.poll() is None for process in processes):
                if any(process.poll() not in {None, 0} for process in processes):
                    raise PairError("paired guest collector failed")
                if time.monotonic() >= deadline:
                    raise PairError("paired guest collection timed out")
                time.sleep(0.1)
            if any(process.returncode != 0 for process in processes):
                raise PairError("paired guest collection failed")
            for path, pin in tools:
                verify_file(path, pin)
            for guest in (main, laptop):
                verify_file(guest.root, guest.root_sha256)
                verify_file(guest.data, guest.data_sha256)
                verify_file(guest.seed, guest.seed_sha256)
            verify_prepared_build(prepared, prepared_sha256)
            if graphics is not None:
                verify_graphics(graphics)
            status["collection"] = "complete"
    finally:
        # Complete cleanup even if a second interrupt arrives during its deadline.
        for sig in handlers:
            signal.signal(sig, signal.SIG_IGN)
        # The reused collector handles TERM by killing and reaping its QEMU group.
        for process in processes:
            if process.poll() is None:
                process.terminate()
        cleanup_failed = False
        for process in processes:
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                cleanup_failed = True
        if qmp is not None and qmp.exists() and not stat.S_ISSOCK(qmp.lstat().st_mode):
            cleanup_failed = True
        status["collector_exit_codes"] = [process.returncode for process in processes]
        status["cleanup_failed"] = cleanup_failed
        status["interrupted"] = interrupted
        if status["collection"] != "complete" or cleanup_failed:
            status["collection"] = "failed"
        (attempt / "collection.json").write_text(
            json.dumps(status, sort_keys=True, separators=(",", ":")) + "\n"
        )
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
        if not cleanup_failed and runtime is not None:
            if qmp is not None and qmp.exists():
                if not stat.S_ISSOCK(qmp.lstat().st_mode):
                    raise PairError("unexpected replacement at QMP endpoint")
                qmp.unlink()
            (runtime / ".nobackup").unlink()
            runtime.rmdir()
    if status["collection"] != "complete":
        raise PairError("pair collection incomplete; retained " + str(attempt))
    return attempt


def main() -> int:
    try:
        match sys.argv[1:]:
            case ["network-record", role, nonce]:
                sys.stdout.buffer.write(network_record(_role(role), nonce))
            case ["guest-check", role, nonce, expected]:
                print(check_guest(_role(role), nonce, expected))
            case _:
                return 64
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("upgrade pair: " + str(error), file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

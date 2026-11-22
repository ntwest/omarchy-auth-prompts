"""Root refresh, target-generation sync, key-stick authorization and the socket service."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, TypeIs, final, override

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from types import ModuleType

_OLD_SOURCE = "1" * 64
_NEW_SOURCE = "2" * 64
_OLD_PROFILE = "a" * 128
_NEW_PROFILE = "b" * 128
_CANDIDATE = "c" * 64
_MAPPINGS: list[dict[str, str]] = [
    {
        "action_id": "org.freedesktop.policykit.exec",
        "argv1": "/usr/bin/bash",
        "executable_path": "/usr/bin/bash",
    },
    {
        "action_id": "org.freedesktop.policykit.exec",
        "argv1": "/usr/bin/true",
        "executable_path": "/usr/bin/true",
    },
]


class _RefreshResult(Protocol):
    mode: str
    profile_changed: bool
    generation: int

    def line(self) -> str: ...


class _KeyStick(Protocol):
    def authorize(self) -> None: ...

    def read_stick(self, device: Path, filesystem: str, key_path: str) -> bytearray: ...


class _Module(Protocol):
    RootPreparationError: type[Exception]

    def ensure_runtime_polkit_targets(
        self, root: Path, *, required_uid: int = ...
    ) -> None: ...

    def set_aside_unreferenced_frozen_sources(
        self, frozen_root: Path, *, keep: str, staging_root: Path, required_uid: int
    ) -> Path | None: ...

    RefreshAuthorizationError: type[Exception]
    KeyStick: Callable[..., _KeyStick]

    def refresh(
        self,
        *,
        tools: object,
        staging_root: Path,
        destination_root: Path,
        required_uid: int,
        effective_uid: int,
        hostname: str,
        via_socket: bool = False,
        locked: bool = False,
        boot_sha256: str | None = None,
    ) -> _RefreshResult: ...

    def sync_target_generations(
        self,
        generations: Mapping[str, int],
        *,
        tools: object,
        staging_root: Path,
        destination_root: Path,
        required_uid: int,
        effective_uid: int,
    ) -> int: ...

    def handle_refresh_request(
        self,
        request: bytes,
        *,
        authorize: Callable[[], None],
        run_refresh: Callable[[], _RefreshResult],
    ) -> dict[str, object]: ...

    def serve_refresh(
        self, *, destination_root: Path, stick: _KeyStick, required_uid: int
    ) -> int: ...

    def rate_limited(
        self,
        authorize: Callable[[], None],
        failure_marker: Path,
        *,
        now: Callable[[], float],
    ) -> Callable[[], None]: ...

    def read_key_stick(self, device: str, filesystem: str, key_path: str) -> int: ...

    RefreshPolicyRefusal: type[Exception]

    def boot_refresh(
        self,
        *,
        destination_root: Path,
        stick: _KeyStick,
        boot_sha256: str,
        required_uid: int,
    ) -> int: ...

    def enable_boot_refresh(self, destination_root: Path = ...) -> None: ...

    REFRESH_BUDGET_SECONDS: int
    AUTHORIZATION_BUDGET_SECONDS: int

    def main(self, argv: Sequence[str] | None = None) -> int: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return all(
        hasattr(value, name)
        for name in ("refresh", "KeyStick", "serve_refresh", "handle_refresh_request")
    )


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/install-root.py"
    )
    loader = SourceFileLoader("privilege_refresh_root", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("root installer has an invalid refresh interface")
    return module


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _compact(value: object, *, sort: bool = True) -> bytes:
    return (
        json.dumps(value, sort_keys=sort, separators=(",", ":")).encode("utf-8") + b"\n"
    )


def _sha(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _inventory(source: str) -> bytes:
    return _compact(
        {"files": [], "source_tree_sha256": source, "state": "pending-review"}
    )


def _review(source: str, inventory_sha256: str) -> bytes:
    return _compact(
        {
            "version": 1,
            "inventory_sha256": inventory_sha256,
            "source_tree_sha256": source,
            "complete_dependency_review": True,
            "no_retained_authorization": True,
            "reviewed_mappings": _MAPPINGS,
        }
    )


def _manifest(source: str, review_sha256: str, profile_id: str, image: bytes) -> bytes:
    return _compact(
        {
            "state": "pending-activation",
            "inventory_sha256": "3" * 64,
            "source_tree_sha256": source,
            "review_sha256": review_sha256,
            "profile": {
                "profile": "inspected",
                "profile_id": profile_id,
                "source_tree_sha256": source,
                "image_sha256": _sha(image),
                "verity_sha256": "4" * 64,
            },
        }
    )


@dataclass
class _Machine:
    root: Path
    staging: Path
    etc: Path
    state: Path
    policy: Path

    def installed(self, name: str) -> bytes:
        return (self.policy / name).read_bytes()

    def snapshot(self) -> dict[str, bytes]:
        return {
            name: self.installed(name)
            for name in (
                "profile.squashfs",
                "policy.enrollment",
                "policy.review",
                "profile-manifest.json",
            )
        }


def _machine(tmp_path: Path, *, mode: str = "maintenance") -> _Machine:
    root = tmp_path / "root"
    staging = tmp_path / "stage"
    etc = root / "etc/omarchy-privilege"
    state = root / "var/lib/omarchy-privilege"
    policy = state / "policy"
    for directory in (etc, policy, root / "run", staging / _CANDIDATE):
        directory.mkdir(parents=True, mode=0o700)
    (etc / "installed").write_bytes(b"installed\n")
    (etc / "installed").chmod(0o644)
    (etc / "public-enrollment-v2.json").write_bytes(
        _compact({"version": 2, "local_machine": "main", "routes": []})
    )
    (etc / "root-policy-v1.json").write_bytes(
        _compact({"policy_generation": 4, "profile": _OLD_PROFILE})
    )
    (state / "mode").write_bytes(mode.encode() + b"\n")
    (state / "enrollment-plan.json").write_bytes(
        _compact({"candidate_sha256": _CANDIDATE})
    )
    review = _review(_OLD_SOURCE, "5" * 64)
    image = b"old-image"
    (policy / "profile.squashfs").write_bytes(image)
    (policy / "profile.squashfs").chmod(0o444)
    (policy / "policy.review").write_bytes(review)
    (policy / "policy.enrollment").write_bytes(
        f"version=1\nsource_tree_sha256={_OLD_SOURCE}\nreview_evidence_sha256={_sha(review)}\n"
        "mapping=/usr/bin/bash|org.freedesktop.policykit.exec|/usr/bin/bash\n".encode()
    )
    (policy / "profile-manifest.json").write_bytes(
        _manifest(_OLD_SOURCE, _sha(review), _OLD_PROFILE, image)
    )
    return _Machine(root, staging, etc, state, policy)


@final
@dataclass
class _Tools:
    machine: _Machine
    error: type[Exception]
    source: str = _NEW_SOURCE
    calls: list[str] = field(default_factory=list)
    seen_during_lifecycle: list[tuple[str, bytes]] = field(default_factory=list)
    quiesce_fails: bool = False
    rebind_failures: int = 0
    kill_on_rebind: bool = False
    sync_output: bytes = b'{"routes_raised":1}\n'
    stdin_seen: list[bytes | None] = field(default_factory=list)
    inventory: bytes = b""
    review_sha256: str = ""

    def collect_preview(self, candidate_sha256: str, machine: str) -> bytes:
        assert (candidate_sha256, machine) == (_CANDIDATE, "main")
        self.calls.append("collect")
        self.inventory = _inventory(self.source)
        return self.inventory

    def build_profile(
        self,
        candidate_sha256: str,
        source_sha256: str,
        review_sha256: str,
        machine: str,
    ) -> None:
        assert (candidate_sha256, source_sha256, machine) == (
            _CANDIDATE,
            self.source,
            "main",
        )
        self.calls.append("build")
        self.review_sha256 = review_sha256
        stored = (
            self.machine.staging / "policy-reviews/main" / f"{review_sha256}.json"
        ).read_bytes()
        assert _sha(stored) == review_sha256
        self.stage_profile(stored)

    def stage_profile(self, review: bytes) -> Path:
        review_sha256 = _sha(review)
        directory = (
            self.machine.staging / "profiles/main" / f"{self.source}-{review_sha256}"
        )
        directory.mkdir(parents=True, mode=0o700)
        image = b"new-image"
        (directory / "policy.squashfs").write_bytes(image)
        (directory / "policy.review").write_bytes(review)
        (directory / "policy.enrollment").write_bytes(
            f"version=1\nsource_tree_sha256={self.source}\n"
            f"review_evidence_sha256={review_sha256}\n"
            "mapping=/usr/bin/bash|org.freedesktop.policykit.exec|/usr/bin/bash\n".encode()
        )
        (directory / "manifest.json").write_bytes(
            _manifest(self.source, review_sha256, _NEW_PROFILE, image)
        )
        return directory

    def lifecycle(self, operation: str, stdin: bytes | None = None) -> bytes:
        self.calls.append(operation)
        self.stdin_seen.append(stdin)
        self.seen_during_lifecycle.append(
            (operation, self.machine.installed("profile-manifest.json"))
        )
        if operation == "quiesce" and self.quiesce_fails:
            raise self.error("installed lifecycle transition failed")
        if operation == "rebind" and self.kill_on_rebind:
            os.kill(os.getpid(), signal.SIGTERM)
        if operation == "rebind" and self.rebind_failures > 0:
            self.rebind_failures -= 1
            raise self.error("installed lifecycle transition failed")
        if operation == "sync-target-generations":
            return self.sync_output
        return b""


def _refresh(
    module: _Module,
    machine: _Machine,
    tools: _Tools,
    *,
    uid_offset: int = 0,
    hostname: str = "omarchy-main",
) -> _RefreshResult:
    uid = os.getuid()
    return module.refresh(
        tools=tools,
        staging_root=machine.staging,
        destination_root=machine.root,
        required_uid=uid + uid_offset,
        effective_uid=uid,
        hostname=hostname,
    )


def test_unchanged_sources_only_rebind_a_closed_installation(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError, source=_OLD_SOURCE)
    before = machine.snapshot()

    result = _refresh(module, machine, tools)

    assert tools.calls == ["collect", "rebind"]
    assert machine.snapshot() == before
    assert result.line() == "refresh=maintenance profile_changed=false generation=4"
    assert not (machine.staging / "policy-reviews").exists()


def test_unchanged_sources_leave_an_enabled_runtime_running(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError, source=_OLD_SOURCE)

    result = _refresh(module, machine, tools)

    assert tools.calls == ["collect"]
    assert result.line() == "refresh=enabled profile_changed=false generation=4"


def test_changed_sources_write_exact_review_build_install_then_rebind(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    old_image_inode = (machine.policy / "profile.squashfs").stat().st_ino
    old = machine.snapshot()

    result = _refresh(module, machine, tools)

    expected_review = _review(_NEW_SOURCE, _sha(_inventory(_NEW_SOURCE)))
    review_sha256 = _sha(expected_review)
    review_file = machine.staging / "policy-reviews/main" / f"{review_sha256}.json"
    assert review_file.read_bytes() == expected_review
    assert review_file.stat().st_mode & 0o777 == 0o600
    assert json.loads(expected_review)["reviewed_mappings"] == _MAPPINGS
    assert tools.calls == ["collect", "build", "rebind"]
    assert machine.installed("policy.review") == expected_review
    assert machine.installed("profile.squashfs") == b"new-image"
    assert machine.installed("profile-manifest.json") == _manifest(
        _NEW_SOURCE, review_sha256, _NEW_PROFILE, b"new-image"
    )
    assert (
        f"source_tree_sha256={_NEW_SOURCE}"
        in machine.installed("policy.enrollment").decode()
    )
    assert tools.seen_during_lifecycle[-1] == (
        "rebind",
        machine.installed("profile-manifest.json"),
    )
    backups = list(machine.staging.glob("refresh-*"))
    assert len(backups) == 1
    assert backups[0].stat().st_mode & 0o777 == 0o700
    for name, contents in old.items():
        assert (backups[0] / name).read_bytes() == contents
    assert (backups[0] / "profile.squashfs").stat().st_ino == old_image_inode
    assert result.line() == "refresh=maintenance profile_changed=true generation=4"


def test_an_enabled_runtime_is_quiesced_before_any_installed_file_changes(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError)
    old_manifest = machine.installed("profile-manifest.json")

    _refresh(module, machine, tools)

    assert tools.calls == ["collect", "build", "quiesce", "rebind"]
    assert tools.seen_during_lifecycle[0] == ("quiesce", old_manifest)
    assert tools.seen_during_lifecycle[1][1] != old_manifest


def test_a_runtime_that_cannot_be_closed_changes_nothing(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError, quiesce_fails=True)
    before = machine.snapshot()

    with pytest.raises(
        module.RootPreparationError, match="No profile file was changed"
    ):
        _refresh(module, machine, tools)

    assert machine.snapshot() == before
    assert "rebind" not in tools.calls
    assert not list(machine.staging.glob("refresh-*"))


def test_a_repeated_refresh_reuses_the_profile_it_already_built(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    review = _review(_NEW_SOURCE, _sha(_inventory(_NEW_SOURCE)))
    tools.stage_profile(review)

    _refresh(module, machine, tools)

    assert tools.calls == ["collect", "rebind"]
    assert machine.installed("profile.squashfs") == b"new-image"


@pytest.mark.parametrize(
    "tamper",
    ["noncanonical", "extra-key", "no-mappings", "not-complete"],
)
def test_a_review_that_is_not_canonical_evidence_is_refused_before_building(
    tmp_path: Path, tamper: str
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    document: dict[str, object] = json.loads(machine.installed("policy.review"))
    if tamper == "extra-key":
        document["note"] = "x"
    elif tamper == "no-mappings":
        document["reviewed_mappings"] = []
    elif tamper == "not-complete":
        document["complete_dependency_review"] = False
    contents = (
        json.dumps(document, indent=1).encode()
        if tamper == "noncanonical"
        else _compact(document)
    )
    (machine.policy / "policy.review").write_bytes(contents)
    tools = _Tools(machine, module.RootPreparationError)
    before = machine.snapshot()

    with pytest.raises(module.RootPreparationError, match="review"):
        _refresh(module, machine, tools)

    assert tools.calls == ["collect"]
    assert machine.snapshot() == before


def test_refresh_refuses_a_different_machine_and_a_non_root_caller(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)

    with pytest.raises(module.RootPreparationError, match="hostname"):
        _refresh(module, machine, tools, hostname="omarchy-basement")
    with pytest.raises(module.RootPreparationError, match="UID 0"):
        _refresh(module, machine, tools, uid_offset=1)

    assert tools.calls == []


def test_refresh_refuses_an_uninstalled_machine_and_an_unstaged_candidate(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    shutil.rmtree(machine.staging / _CANDIDATE)

    with pytest.raises(module.RootPreparationError, match="not staged"):
        _refresh(module, machine, tools)
    (machine.etc / "installed").unlink()
    with pytest.raises(module.RootPreparationError, match="not installed"):
        _refresh(module, machine, tools)

    assert tools.calls == []


def test_a_refresh_that_is_already_running_is_refused(tmp_path: Path) -> None:
    import fcntl

    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    lock = machine.root / "run/omarchy-privilege-refresh.lock"
    with lock.open("wb") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(module.RootPreparationError, match="already running"):
            _refresh(module, machine, tools)

    assert tools.calls == []


def test_a_review_name_held_by_other_content_is_refused(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    expected = _review(_NEW_SOURCE, _sha(_inventory(_NEW_SOURCE)))
    directory = machine.staging / "policy-reviews/main"
    directory.mkdir(parents=True, mode=0o700)
    (directory / f"{_sha(expected)}.json").write_bytes(b"other\n")

    with pytest.raises(module.RootPreparationError, match="different content"):
        _refresh(module, machine, tools)

    assert "build" not in tools.calls


def test_sync_sends_canonical_generations_and_reports_routes(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    uid = os.getuid()

    raised = module.sync_target_generations(
        {"main": 4, "laptop": 2},
        tools=tools,
        staging_root=machine.staging,
        destination_root=machine.root,
        required_uid=uid,
        effective_uid=uid,
    )

    assert raised == 1
    assert tools.calls == ["sync-target-generations"]
    assert tools.stdin_seen == [b'{"laptop":2,"main":4}']


@pytest.mark.parametrize(
    "generations",
    [{}, {"nobody": 3}, {"main": 0}, {"main": True}, {"main": 1 << 64}],
)
def test_sync_refuses_invalid_generations_before_calling_lifecycle(
    tmp_path: Path, generations: dict[str, int]
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    uid = os.getuid()

    with pytest.raises(module.RootPreparationError, match="invalid"):
        module.sync_target_generations(
            generations,
            tools=tools,
            staging_root=machine.staging,
            destination_root=machine.root,
            required_uid=uid,
            effective_uid=uid,
        )

    assert tools.calls == []


_UUID = "ABCD-1234"
_KEY = b"\x01secret-key-material\x02" * 8


@dataclass
class _Runner:
    """Stands in for mount, umount and cryptsetup; nothing real is touched."""

    stick_files: dict[str, bytes]
    luks: dict[str, bytes]
    mount_fails: bool = False
    calls: list[tuple[str, ...]] = field(default_factory=list)
    stdin_copies: list[bytes] = field(default_factory=list)
    stdin_objects: list[bytes | bytearray] = field(default_factory=list)
    mounted: list[Path] = field(default_factory=list)
    child: _KeyStick | None = None

    def __call__(
        self, argv: Sequence[str], stdin: bytes | bytearray | None, timeout: float
    ) -> subprocess.CompletedProcess[bytes]:
        command = tuple(argv)
        self.calls.append(command)
        assert timeout > 0
        name = Path(command[0]).name
        code = 0
        if name == "unshare":
            # The child process: same code, run here against the same fake commands.
            assert self.child is not None
            assert command[1:4] == ("--mount", "--propagation", "private")
            options = dict(zip(command[6::2], command[7::2], strict=True))
            try:
                key = self.child.read_stick(
                    Path(options["--device"]),
                    options["--fstype"],
                    options["--path"],
                )
            except Exception as error:
                return subprocess.CompletedProcess(
                    command, 2, _KEY + str(error).encode(), b""
                )
            return subprocess.CompletedProcess(command, 0, bytes(key), b"")
        if name == "mount":
            if self.mount_fails:
                code = 32
            else:
                mountpoint = Path(command[-1])
                self.mounted.append(mountpoint)
                for relative, contents in self.stick_files.items():
                    target = mountpoint / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if contents.startswith(b"symlink:"):
                        target.symlink_to(contents.removeprefix(b"symlink:").decode())
                    else:
                        target.write_bytes(contents)
        elif name == "umount":
            mountpoint = Path(command[-1])
            for child in mountpoint.iterdir():
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
        elif name == "blkid":
            kind = (
                b"crypto_LUKS\n" if Path(command[-1]).name in self.luks else b"ext4\n"
            )
            return subprocess.CompletedProcess(command, 0, kind, b"")
        elif command[1] == "luksOpen":
            assert stdin is not None
            self.stdin_objects.append(stdin)
            self.stdin_copies.append(bytes(stdin))
            code = 0 if self.luks.get(Path(command[-1]).name) == bytes(stdin) else 2
        return subprocess.CompletedProcess(command, code, b"", b"")


def _always_block(_path: Path) -> bool:
    return True


def _stick(
    module: _Module,
    tmp_path: Path,
    runner: _Runner,
    *,
    cmdline: str,
    devices: tuple[str, ...] = ("sdb1", "nvme0n1p2", "nvme1n1p1"),
    stick_present: bool = True,
) -> _KeyStick:
    proc = tmp_path / "cmdline"
    proc.write_text(cmdline + "\n")
    by_uuid = tmp_path / "by-uuid"
    by_uuid.mkdir(exist_ok=True)
    nodes = tmp_path / "dev"
    nodes.mkdir(exist_ok=True)
    for index, device in enumerate(devices):
        (nodes / device).write_bytes(b"")
        if device == "sdb1" and not stick_present:
            continue
        (by_uuid / (_UUID if device == "sdb1" else f"LUKS-{index}")).symlink_to(
            nodes / device
        )
    mounts = tmp_path / "mnt"
    mounts.mkdir(exist_ok=True)
    stick = module.KeyStick(
        cmdline=proc,
        by_uuid=by_uuid,
        mount_parent=mounts,
        runner=runner,
        is_block_device=_always_block,
    )
    runner.child = stick
    return stick


_CMDLINE = f"root=/dev/mapper/root cryptkey=UUID={_UUID}:vfat:/keys/root.key quiet"


def test_the_key_authorizes_when_it_unlocks_the_named_root_device(
    tmp_path: Path,
) -> None:
    module = _module()
    runner = _Runner({"keys/root.key": _KEY}, {"nvme0n1p2": _KEY})
    stick = _stick(
        module, tmp_path, runner, cmdline=_CMDLINE + " cryptdevice=UUID=LUKS-1:root"
    )

    stick.authorize()

    mount = next(call for call in runner.calls if Path(call[0]).name == "mount")
    assert mount[1:5] == ("-t", "vfat", "-o", "ro,nosuid,nodev,noexec")
    assert mount[5] == str((tmp_path / "by-uuid" / _UUID).resolve())
    unshare = next(call for call in runner.calls if Path(call[0]).name == "unshare")
    assert unshare[0] == "/usr/bin/unshare"
    assert unshare[1:5] == (
        "--mount",
        "--propagation",
        "private",
        "/usr/libexec/omarchy-privilege/install-root.py",
    )
    assert unshare[5] == "read-key-stick"
    names = [Path(call[0]).name for call in runner.calls]
    assert names.index("umount") < names.index("cryptsetup")
    assert runner.stdin_copies == [_KEY]
    assert all(byte == 0 for stdin in runner.stdin_objects for byte in stdin)
    assert all(_KEY.decode("latin-1") not in " ".join(call) for call in runner.calls)
    assert not list((tmp_path / "mnt").iterdir())
    assert not any(Path(call[0]).name == "blkid" for call in runner.calls)


def test_without_a_named_device_every_luks_device_is_tried(tmp_path: Path) -> None:
    module = _module()
    runner = _Runner({"keys/root.key": _KEY}, {"nvme1n1p1": _KEY})
    stick = _stick(module, tmp_path, runner, cmdline=_CMDLINE)

    stick.authorize()

    assert len(runner.stdin_copies) == 1


def test_a_wrong_key_is_refused_and_still_wiped(tmp_path: Path) -> None:
    module = _module()
    runner = _Runner({"keys/root.key": _KEY}, {"nvme0n1p2": b"another key"})
    stick = _stick(module, tmp_path, runner, cmdline=_CMDLINE)

    with pytest.raises(module.RefreshAuthorizationError, match="does not unlock"):
        stick.authorize()

    assert all(byte == 0 for stdin in runner.stdin_objects for byte in stdin)
    assert not list((tmp_path / "mnt").iterdir())


def test_an_absent_stick_is_refused_without_mounting_anything(tmp_path: Path) -> None:
    module = _module()
    runner = _Runner({}, {})
    stick = _stick(module, tmp_path, runner, cmdline=_CMDLINE, stick_present=False)

    with pytest.raises(module.RefreshAuthorizationError, match="not present"):
        stick.authorize()

    assert runner.calls == []


@pytest.mark.parametrize(
    "cmdline",
    [
        "root=/dev/mapper/root quiet",
        "cryptkey=/dev/sdb1:vfat:/keys/root.key",
        f"cryptkey=UUID={_UUID}:ntfs:/keys/root.key",
        f"cryptkey=UUID={_UUID}:vfat:keys/root.key",
        f"cryptkey=UUID={_UUID}:vfat:/keys/../root.key",
        "cryptkey=UUID=$(x):vfat:/k",
    ],
)
def test_a_command_line_without_a_safe_key_location_is_refused(
    tmp_path: Path, cmdline: str
) -> None:
    module = _module()
    runner = _Runner({"keys/root.key": _KEY}, {"nvme0n1p2": _KEY})
    stick = _stick(module, tmp_path, runner, cmdline=cmdline)

    with pytest.raises(module.RefreshAuthorizationError):
        stick.authorize()

    assert runner.calls == []


def test_a_failed_mount_a_symlinked_key_and_an_oversized_key_are_refused(
    tmp_path: Path,
) -> None:
    module = _module()
    cases: list[tuple[_Runner, str]] = [
        (_Runner({"keys/root.key": _KEY}, {}, mount_fails=True), "cannot be read"),
        (
            _Runner({"keys/root.key": b"symlink:/etc/passwd"}, {}),
            "cannot be read",
        ),
        (_Runner({"keys/root.key": b"k" * (32 * 1024 + 1)}, {}), "cannot be read"),
        (_Runner({"keys/root.key": b""}, {}), "cannot be read"),
    ]
    for index, (runner, message) in enumerate(cases):
        directory = tmp_path / f"case{index}"
        directory.mkdir()
        stick = _stick(module, directory, runner, cmdline=_CMDLINE)
        with pytest.raises(module.RefreshAuthorizationError, match=message):
            stick.authorize()
        assert not any(call[1:2] == ("luksOpen",) for call in runner.calls)
        assert not list((directory / "mnt").iterdir())


def _handle(
    module: _Module,
    request: bytes,
    *,
    authorize_error: Exception | None = None,
) -> tuple[dict[str, object], list[str]]:
    calls: list[str] = []

    def authorize() -> None:
        calls.append("authorize")
        if authorize_error is not None:
            raise authorize_error

    def run_refresh() -> _RefreshResult:
        calls.append("refresh")
        return _Result()

    return (
        module.handle_refresh_request(
            request, authorize=authorize, run_refresh=run_refresh
        ),
        calls,
    )


@final
class _Result:
    mode = "enabled"
    profile_changed = True
    generation = 5

    def line(self) -> str:
        return "refresh=enabled profile_changed=true generation=5"


def test_a_refresh_request_runs_only_after_authorization() -> None:
    module = _module()

    response, calls = _handle(module, b'{"op":"refresh"}')

    assert response == {
        "ok": True,
        "output": "refresh=enabled profile_changed=true generation=5",
    }
    assert calls == ["authorize", "refresh"]


def test_a_refused_key_points_to_the_pkexec_command_and_runs_nothing() -> None:
    module = _module()

    response, calls = _handle(
        module,
        b'{"op":"refresh"}',
        authorize_error=module.RefreshAuthorizationError(
            "the key stick is not present"
        ),
    )

    assert response["ok"] is False
    message = response["message"]
    assert isinstance(message, str)
    assert "not present" in message
    assert (
        "pkexec-queued /usr/libexec/omarchy-privilege/install-root.py refresh"
        in message
    )
    assert calls == ["authorize"]


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"not json",
        b"[]",
        b'{"op":"other"}',
        b'{"op":"refresh","extra":1}',
        b'{"op":"sync","generations":{"main":9}}',
        b'{"op":"sync"}',
    ],
)
def test_other_requests_including_sync_are_refused_before_the_key_is_read(
    request_bytes: bytes,
) -> None:
    module = _module()

    response, calls = _handle(module, request_bytes)

    assert response["ok"] is False
    assert calls == []


class _CountingStick:
    authorized: int
    error: Exception | None

    def __init__(self, error: Exception | None = None) -> None:
        self.authorized = 0
        self.error = error

    def authorize(self) -> None:
        self.authorized += 1
        if self.error is not None:
            raise self.error

    def read_stick(self, device: Path, filesystem: str, key_path: str) -> bytearray:
        raise AssertionError((device, filesystem, key_path))


def _serve(
    module: _Module,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    administrator_uid: int,
    request: bytes,
    stick: _KeyStick | None = None,
    hold_lock: bool = False,
) -> dict[str, object]:
    import fcntl

    root = tmp_path / "root"
    (root / "etc/omarchy-privilege").mkdir(parents=True)
    (root / "run").mkdir()
    (root / "etc/omarchy-privilege/administrator-enrollment-v1").write_bytes(
        f"version=1\nuid={administrator_uid}\n".encode()
    )
    server, client = socket.socketpair()

    def fake_dup(_descriptor: int) -> int:
        return server.detach()

    monkeypatch.setattr(os, "dup", fake_dup)
    client.sendall(request + b"\n")
    with (root / "run/omarchy-privilege-refresh.lock").open("wb") as held:
        if hold_lock:
            fcntl.flock(held, fcntl.LOCK_EX)
        assert (
            module.serve_refresh(
                destination_root=root,
                stick=_CountingStick() if stick is None else stick,
                required_uid=os.getuid(),
            )
            == 0
        )
    data = client.recv(65_536)
    client.close()
    reply: object = json.loads(data)
    assert _is_object(reply)
    return reply


def test_the_service_refuses_a_caller_that_is_not_the_administrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()

    reply = _serve(
        module,
        monkeypatch,
        tmp_path,
        administrator_uid=os.getuid() + 1,
        request=b'{"op":"refresh"}',
    )

    assert reply == {"ok": False, "message": "caller is refused"}


def test_the_service_answers_the_administrator_through_the_handler(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()

    reply = _serve(
        module,
        monkeypatch,
        tmp_path,
        administrator_uid=os.getuid(),
        request=b'{"op":"nope"}',
    )

    assert reply["ok"] is False
    assert reply["message"] == "request is invalid"


def test_the_socket_is_private_to_the_administrator_and_the_service_is_per_connection() -> (
    None
):
    packaging = Path(__file__).resolve().parent.parent / "privilege/packaging"
    socket_unit = (packaging / "omarchy-privilege-refresh.socket").read_text()
    service = (packaging / "omarchy-privilege-refresh@.service").read_text()

    for line in (
        "ListenStream=/run/omarchy-privilege-refresh/refresh.sock",
        "SocketUser=1000",
        "SocketMode=0600",
        "Accept=yes",
    ):
        assert line in socket_unit.splitlines()
    for line in (
        "User=root",
        "ExecStart=/usr/libexec/omarchy-privilege/install-root.py serve-refresh",
        "StandardInput=socket",
    ):
        assert line in service.splitlines()
    assert "PrivateMounts" not in service
    assert "KillMode=mixed" in service.splitlines()
    assert "TimeoutStopSec=600" in service.splitlines()


def test_the_refresh_command_prints_one_line_and_reports_a_socket_failure_without_failing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()

    @final
    class _Result:
        mode = "enabled"
        profile_changed = True
        generation = 6

        def line(self) -> str:
            return "refresh=enabled profile_changed=true generation=6"

    def fake_refresh() -> _RefreshResult:
        return _Result()

    def failing_socket() -> None:
        raise module.RootPreparationError("refresh socket wiring failed")

    monkeypatch.setattr(module, "refresh", fake_refresh, raising=True)
    monkeypatch.setattr(module, "_enable_refresh_socket", failing_socket, raising=True)

    assert module.main(["refresh"]) == 0

    captured = capsys.readouterr()
    assert captured.out == "refresh=enabled profile_changed=true generation=6\n"
    assert "refresh socket not enabled" in captured.err


def test_a_labelled_stick_and_partuuid_root_device_are_resolved(tmp_path: Path) -> None:
    """Basement names its stick by LABEL; every machine names root by PARTUUID."""
    module = _module()
    runner = _Runner({"keyfile": _KEY}, {"nvme0n1p2": _KEY, "nvme1n1p1": b"other"})
    stick = _stick(
        module,
        tmp_path,
        runner,
        cmdline="cryptdevice=PARTUUID=part-root:root cryptkey=LABEL=OLDTOWER-KEY:ext4:/keyfile",
    )
    (tmp_path / "by-label").mkdir()
    (tmp_path / "by-label" / "OLDTOWER-KEY").symlink_to(tmp_path / "dev" / "sdb1")
    (tmp_path / "by-partuuid").mkdir()
    (tmp_path / "by-partuuid" / "part-root").symlink_to(tmp_path / "dev" / "nvme0n1p2")

    stick.authorize()

    mount = next(call for call in runner.calls if Path(call[0]).name == "mount")
    assert mount[5] == str((tmp_path / "dev" / "sdb1").resolve())
    opened = [call[-1] for call in runner.calls if call[1:2] == ("luksOpen",)]
    assert opened == [str((tmp_path / "dev" / "nvme0n1p2").resolve())]
    assert not any(Path(call[0]).name == "blkid" for call in runner.calls)


@pytest.mark.parametrize(
    "spec", ["LABEL=../x", "SERIAL=abc", "UUID=", "LABEL=a/b", "PARTUUID=x y"]
)
def test_unsupported_or_unsafe_stick_specs_are_refused(
    tmp_path: Path, spec: str
) -> None:
    module = _module()
    runner = _Runner({"keyfile": _KEY}, {"nvme0n1p2": _KEY})
    stick = _stick(module, tmp_path, runner, cmdline=f"cryptkey={spec}:ext4:/keyfile")

    with pytest.raises(module.RefreshAuthorizationError):
        stick.authorize()

    assert not any(Path(call[0]).name == "mount" for call in runner.calls)


def test_the_lock_is_taken_before_the_key_is_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    stick = _CountingStick()

    reply = _serve(
        module,
        monkeypatch,
        tmp_path,
        administrator_uid=os.getuid(),
        request=b'{"op":"refresh"}',
        stick=stick,
        hold_lock=True,
    )

    assert reply == {"ok": False, "message": "another refresh is already running"}
    assert stick.authorized == 0


def test_a_failed_key_check_blocks_the_next_attempt_for_a_minute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    stick = _CountingStick(
        module.RefreshAuthorizationError("the key stick is not present")
    )
    first = _serve(
        module,
        monkeypatch,
        tmp_path,
        administrator_uid=os.getuid(),
        request=b'{"op":"refresh"}',
        stick=stick,
    )
    assert first["ok"] is False
    assert (tmp_path / "root/run/omarchy-privilege-refresh.failed").exists()
    assert stick.authorized == 1

    second = _serve_again(module, monkeypatch, tmp_path, stick)

    assert second["ok"] is False
    assert "try again after 60 s" in str(second["message"])
    assert "pkexec-queued" in str(second["message"])
    assert stick.authorized == 1


def _serve_again(
    module: _Module,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    stick: _KeyStick,
) -> dict[str, object]:
    root = tmp_path / "root"
    server, client = socket.socketpair()

    def fake_dup(_descriptor: int) -> int:
        return server.detach()

    monkeypatch.setattr(os, "dup", fake_dup)
    client.sendall(b'{"op":"refresh"}\n')
    assert (
        module.serve_refresh(
            destination_root=root, stick=stick, required_uid=os.getuid()
        )
        == 0
    )
    reply: object = json.loads(client.recv(65_536))
    client.close()
    assert _is_object(reply)
    return reply


def test_the_failure_window_ends_and_a_success_clears_the_record(
    tmp_path: Path,
) -> None:
    module = _module()
    marker = tmp_path / "failed"
    clock = [1000.0]
    outcomes = [False, True]
    calls: list[str] = []

    def authorize() -> None:
        calls.append("authorize")
        if not outcomes.pop(0):
            raise module.RefreshAuthorizationError("no")

    guarded = module.rate_limited(authorize, marker, now=lambda: clock[0])
    with pytest.raises(module.RefreshAuthorizationError, match=r"^no$"):
        guarded()
    clock[0] += 30
    with pytest.raises(module.RefreshAuthorizationError, match="30 s ago"):
        guarded()
    clock[0] += 31
    guarded()

    assert calls == ["authorize", "authorize"]
    assert not marker.exists()


def _write_marker(machine: _Machine, boot: str, *, mode: int = 0o600) -> None:
    directory = machine.root / "run/omarchy-privilege"
    directory.mkdir(mode=0o700, exist_ok=True)
    marker = directory / "boot-guard-maintenance"
    covered = (machine.state / "mode").stat()
    marker.write_bytes(
        f"{boot} {covered.st_dev} {covered.st_ino} {covered.st_mtime_ns}\n".encode()
    )
    marker.chmod(mode)


_BOOT = "e" * 64


def _socket_refresh(
    module: _Module, machine: _Machine, tools: _Tools, boot: str = _BOOT
) -> _RefreshResult:
    uid = os.getuid()
    return module.refresh(
        tools=tools,
        staging_root=machine.staging,
        destination_root=machine.root,
        required_uid=uid,
        effective_uid=uid,
        hostname="omarchy-main",
        via_socket=True,
        boot_sha256=boot,
    )


def test_the_socket_refreshes_an_enabled_machine(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError)

    _socket_refresh(module, machine, tools)

    assert tools.calls[-1] == "rebind"


def test_the_socket_reactivates_maintenance_only_after_this_boots_guard(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="maintenance")
    _write_marker(machine, _BOOT)
    tools = _Tools(machine, module.RootPreparationError)

    result = _socket_refresh(module, machine, tools)

    assert tools.calls[-1] == "rebind"
    assert result.profile_changed is True


@pytest.mark.parametrize(
    "case",
    ["no-marker", "other-boot", "loose-mode", "disabled", "disabled-with-marker"],
)
def test_the_socket_refuses_a_machine_that_was_closed_on_purpose(
    tmp_path: Path, case: str
) -> None:
    module = _module()
    machine = _machine(
        tmp_path, mode="disabled" if case.startswith("disabled") else "maintenance"
    )
    if case == "other-boot":
        _write_marker(machine, "f" * 64)
    elif case == "loose-mode":
        _write_marker(machine, _BOOT, mode=0o644)
    elif case == "disabled-with-marker":
        _write_marker(machine, _BOOT)
    tools = _Tools(machine, module.RootPreparationError)
    before = machine.snapshot()

    with pytest.raises(
        module.RootPreparationError, match="closed on purpose"
    ) as caught:
        _socket_refresh(module, machine, tools)

    assert (
        "pkexec-queued /usr/libexec/omarchy-privilege/install-root.py refresh"
        in str(caught.value)
    )
    assert tools.calls == []
    assert machine.snapshot() == before


@pytest.mark.parametrize("mode", ["maintenance", "disabled"])
def test_the_direct_root_path_still_reactivates_closed_machines(
    tmp_path: Path, mode: str
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode=mode)
    tools = _Tools(machine, module.RootPreparationError)

    _refresh(module, machine, tools)

    assert tools.calls[-1] == "rebind"


def test_refresh_and_sync_wait_for_a_running_upgrade(tmp_path: Path) -> None:
    import fcntl

    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    upgrades = machine.state / "upgrades"
    upgrades.mkdir(mode=0o700)
    lock = upgrades / "upgrade.lock"
    lock.write_bytes(b"")
    lock.chmod(0o600)
    uid = os.getuid()
    with lock.open("rb") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(module.RootPreparationError, match="upgrade is in progress"):
            _refresh(module, machine, tools)
        with pytest.raises(module.RootPreparationError, match="upgrade is in progress"):
            module.sync_target_generations(
                {"main": 2},
                tools=tools,
                staging_root=machine.staging,
                destination_root=machine.root,
                required_uid=uid,
                effective_uid=uid,
            )

    assert tools.calls == []
    _refresh(module, machine, tools)
    assert tools.calls[-1] == "rebind"


def test_an_unsafe_upgrade_lock_is_refused(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    upgrades = machine.state / "upgrades"
    upgrades.mkdir(mode=0o700)
    (upgrades / "upgrade.lock").write_bytes(b"")
    (upgrades / "upgrade.lock").chmod(0o644)

    with pytest.raises(module.RootPreparationError, match="upgrade lock is unsafe"):
        _refresh(module, machine, tools)

    assert tools.calls == []


def test_a_failed_rebind_restores_the_previous_files_and_says_so(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError, rebind_failures=1)
    before = machine.snapshot()

    with pytest.raises(module.RootPreparationError) as caught:
        _refresh(module, machine, tools)

    assert machine.snapshot() == before
    assert "previous profile files were restored" in str(caught.value)
    assert "closed" in str(caught.value)
    assert tools.calls == ["collect", "build", "quiesce", "rebind", "rebind"]
    assert (machine.policy / "profile.squashfs").read_bytes() == b"old-image"
    assert list(machine.policy.glob(".*")) == []


def test_a_rollback_whose_rebind_also_refuses_still_reports_the_restore(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError, rebind_failures=2)
    before = machine.snapshot()

    with pytest.raises(module.RootPreparationError, match="were restored"):
        _refresh(module, machine, tools)

    assert machine.snapshot() == before


def test_a_failure_while_backing_up_replaces_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    before = machine.snapshot()

    def refuse(*_arguments: object, **_keywords: object) -> None:
        raise module.RootPreparationError("backup refused")

    monkeypatch.setattr(module, "_install_refreshed_profile", refuse)

    with pytest.raises(module.RootPreparationError, match="no profile file had been"):
        _refresh(module, machine, tools)

    assert machine.snapshot() == before
    assert "rebind" not in tools.calls


def test_only_the_newest_three_refresh_backups_are_kept(tmp_path: Path) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)
    old = [f"refresh-2026010{day}T000000-0000000{day}" for day in range(1, 6)]
    for name in old:
        (machine.staging / name).mkdir(mode=0o700)
    (machine.staging / "refresh-notes").mkdir()
    (machine.staging / "profiles-keep").mkdir()

    _refresh(module, machine, tools)

    remaining = sorted(path.name for path in machine.staging.glob("refresh-*"))
    assert len(remaining) == 4  # three backups plus the unrelated refresh-notes
    assert "refresh-notes" in remaining
    assert old[0] not in remaining
    assert old[-1] in remaining
    assert (machine.staging / "profiles-keep").is_dir()


def test_timeouts_nest_from_the_steps_to_the_unit_to_the_user_command() -> None:
    module = _module()
    packaging = Path(__file__).resolve().parent.parent / "privilege/packaging"
    service = (packaging / "omarchy-privilege-refresh@.service").read_text()
    runtime = next(
        int(line.partition("=")[2])
        for line in service.splitlines()
        if line.startswith("RuntimeMaxSec=")
    )
    import privilege_refresh

    stop = next(
        int(line.partition("=")[2])
        for line in service.splitlines()
        if line.startswith("TimeoutStopSec=")
    )
    assert runtime > module.REFRESH_BUDGET_SECONDS
    assert runtime + stop < privilege_refresh.SOCKET_TIMEOUT_SECONDS
    assert (
        privilege_refresh.SOCKET_TIMEOUT_SECONDS < privilege_refresh.SSH_TIMEOUT_SECONDS
    )


def test_the_key_child_refuses_unsafe_arguments_and_non_root(
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()

    assert module.read_key_stick("/dev/sdb1", "vfat", "/key") == 2
    assert capsys.readouterr().out == ""


def test_a_failing_key_child_has_its_output_ignored(tmp_path: Path) -> None:
    module = _module()
    runner = _Runner({"keys/root.key": _KEY}, {}, mount_fails=True)
    stick = _stick(module, tmp_path, runner, cmdline=_CMDLINE)

    with pytest.raises(module.RefreshAuthorizationError) as caught:
        stick.authorize()

    assert str(caught.value) == "the key stick cannot be read"


def test_the_disk_scan_and_luks_tests_are_capped_at_four_devices(
    tmp_path: Path,
) -> None:
    module = _module()
    names = tuple(f"disk{index}" for index in range(8))
    runner = _Runner({"keys/root.key": _KEY}, dict.fromkeys(names, b"other"))
    stick = _stick(module, tmp_path, runner, cmdline=_CMDLINE, devices=("sdb1", *names))

    with pytest.raises(module.RefreshAuthorizationError, match="does not unlock"):
        stick.authorize()

    assert len(runner.stdin_copies) == 4
    assert module.AUTHORIZATION_BUDGET_SECONDS >= 90 + 4 * 120


def test_a_closed_machine_with_nothing_replaced_says_so_plainly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)

    def refuse(*_arguments: object, **_keywords: object) -> None:
        raise module.RootPreparationError("backup refused")

    monkeypatch.setattr(module, "_install_refreshed_profile", refuse)

    with pytest.raises(module.RootPreparationError) as caught:
        _refresh(module, machine, tools)

    assert "the runtime is closed" in str(caught.value)
    assert (
        "pkexec-queued /usr/libexec/omarchy-privilege/install-root.py refresh"
        in str(caught.value)
    )
    assert "rebind" not in tools.calls


def test_an_enabled_machine_with_nothing_replaced_restarts_its_intact_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError)

    def refuse(*_arguments: object, **_keywords: object) -> None:
        raise module.RootPreparationError("backup refused")

    monkeypatch.setattr(module, "_install_refreshed_profile", refuse)

    with pytest.raises(module.RootPreparationError) as caught:
        _refresh(module, machine, tools)

    assert tools.calls[-2:] == ["quiesce", "rebind"]
    assert "old profile was started again" in str(caught.value)


def test_a_backup_pruning_failure_does_not_fail_a_finished_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    machine = _machine(tmp_path)
    tools = _Tools(machine, module.RootPreparationError)

    def refuse(*_arguments: object, **_keywords: object) -> None:
        raise PermissionError

    monkeypatch.setattr(module, "_prune_refresh_backups", refuse)

    assert _refresh(module, machine, tools).profile_changed is True


def test_a_sigterm_during_rebind_takes_the_rollback_and_finishes_the_restore(
    tmp_path: Path,
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError, kill_on_rebind=True)
    before = machine.snapshot()

    def terminate(_signal: int, _frame: object) -> None:
        raise module.RootPreparationError("the refresh was terminated")

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        with pytest.raises(module.RootPreparationError, match="terminated") as caught:
            _refresh(module, machine, tools)
        assert signal.getsignal(signal.SIGTERM) is terminate
    finally:
        signal.signal(signal.SIGTERM, previous)

    assert machine.snapshot() == before
    assert "were restored" in str(caught.value)
    assert tools.calls[-2:] == ["rebind", "rebind"]


def test_serving_installs_a_sigterm_handler_and_puts_the_old_one_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    before = signal.getsignal(signal.SIGTERM)

    @final
    class _TermStick(_CountingStick):
        @override
        def authorize(self) -> None:
            os.kill(os.getpid(), signal.SIGTERM)

    reply = _serve(
        module,
        monkeypatch,
        tmp_path,
        administrator_uid=os.getuid(),
        request=b'{"op":"refresh"}',
        stick=_TermStick(),
    )

    assert reply == {"ok": False, "message": "the refresh was terminated"}
    assert signal.getsignal(signal.SIGTERM) == before


def test_the_key_is_checked_before_the_upgrade_lock_is_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    module = _module()
    stick = _CountingStick()
    upgrades = tmp_path / "root/var/lib/omarchy-privilege/upgrades"
    upgrades.mkdir(parents=True, mode=0o700)
    lock = upgrades / "upgrade.lock"
    lock.write_bytes(b"")
    lock.chmod(0o600)
    with lock.open("rb") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        reply = _serve(
            module,
            monkeypatch,
            tmp_path,
            administrator_uid=os.getuid(),
            request=b'{"op":"refresh"}',
            stick=stick,
        )

    assert stick.authorized == 1
    assert reply == {"ok": False, "message": "an upgrade is in progress"}


def test_key_checks_keep_ten_seconds_apart_whatever_their_outcome(
    tmp_path: Path,
) -> None:
    module = _module()
    marker = tmp_path / "failed"
    clock = [5000.0]
    calls: list[str] = []

    def authorize() -> None:
        calls.append("authorize")

    guarded = module.rate_limited(authorize, marker, now=lambda: clock[0])
    guarded()
    clock[0] += 4
    with pytest.raises(module.RefreshAuthorizationError, match="wait 10 s"):
        guarded()
    clock[0] += 7
    guarded()

    assert calls == ["authorize", "authorize"]
    assert not marker.exists()


def test_a_marker_for_a_rewritten_mode_file_no_longer_counts(tmp_path: Path) -> None:
    module = _module()
    for rewrite in ("same-inode-new-mtime", "replaced-file"):
        machine = _machine(tmp_path / rewrite, mode="maintenance")
        _write_marker(machine, _BOOT)
        mode_file = machine.state / "mode"
        if rewrite == "replaced-file":
            replacement = machine.state / "mode.new"
            replacement.write_bytes(b"maintenance\n")
            replacement.replace(mode_file)
        else:
            stamp = mode_file.stat().st_mtime_ns + 5_000_000_000
            os.utime(mode_file, ns=(stamp, stamp))
        tools = _Tools(machine, module.RootPreparationError)

        with pytest.raises(module.RootPreparationError, match="closed on purpose"):
            _socket_refresh(module, machine, tools)

        assert tools.calls == []


def test_a_clock_that_ran_backwards_never_blocks_a_key_check(tmp_path: Path) -> None:
    module = _module()
    marker = tmp_path / "failed"
    marker.write_bytes(b"")
    marker.with_suffix(".attempt").write_bytes(b"")
    stamp = marker.stat().st_mtime
    calls: list[str] = []

    def authorize() -> None:
        calls.append("authorize")

    guarded = module.rate_limited(authorize, marker, now=lambda: stamp - 500)
    guarded()

    assert calls == ["authorize"]


def test_the_fallback_scan_has_no_entry_cap_and_skips_non_luks_by_type(
    tmp_path: Path,
) -> None:
    module = _module()
    names = (*(f"plain{index}" for index in range(30)), "target")
    runner = _Runner({"keys/root.key": _KEY}, {"target": _KEY})
    stick = _stick(module, tmp_path, runner, cmdline=_CMDLINE, devices=("sdb1", *names))

    stick.authorize()

    blkid = [call for call in runner.calls if Path(call[0]).name == "blkid"]
    assert len(blkid) >= 31
    assert blkid[0][1:5] == ("-o", "value", "-s", "TYPE")
    assert len(runner.stdin_copies) == 1


def test_unreferenced_frozen_sources_are_set_aside_before_collecting(
    tmp_path: Path,
) -> None:
    """A tree left by a failed refresh must not block the enrolled collector's retry."""
    module = _module()
    frozen = tmp_path / "policy" / "main"
    keep, stale = "a" * 64, "b" * 64
    for name in (keep, stale, "not-a-digest"):
        (frozen / name).mkdir(parents=True, mode=0o700)
    (frozen / stale / "inventory.json").write_text("{}")

    aside = module.set_aside_unreferenced_frozen_sources(
        frozen, keep=keep, staging_root=tmp_path, required_uid=os.getuid()
    )

    assert aside is not None
    assert sorted(entry.name for entry in frozen.iterdir()) == [keep, "not-a-digest"]
    assert (aside / stale / "inventory.json").read_text() == "{}"
    assert (aside / ".nobackup").exists()
    assert aside.stat().st_mode & 0o777 == 0o700
    assert (
        module.set_aside_unreferenced_frozen_sources(
            frozen, keep=keep, staging_root=tmp_path, required_uid=os.getuid()
        )
        is None
    )


def test_runtime_polkit_targets_are_created_empty_and_kept(tmp_path: Path) -> None:
    module = _module()
    (tmp_path / "run").mkdir(mode=0o755)

    module.ensure_runtime_polkit_targets(tmp_path, required_uid=os.getuid())
    module.ensure_runtime_polkit_targets(tmp_path, required_uid=os.getuid())

    for name in ("actions", "rules.d"):
        target = tmp_path / "run/polkit-1" / name
        assert target.is_dir()
        assert target.stat().st_mode & 0o777 == 0o755
        assert not any(target.iterdir())


def _boot_refresh(
    module: _Module,
    machine: _Machine,
    monkeypatch: pytest.MonkeyPatch,
    stick: _KeyStick,
    tools: _Tools,
) -> int:
    uid = os.getuid()
    real = module.refresh

    def refresh_here(
        *,
        destination_root: Path,
        required_uid: int,
        via_socket: bool,
        locked: bool,
        boot_sha256: str | None,
    ) -> _RefreshResult:
        assert via_socket
        assert locked
        return real(
            tools=tools,
            staging_root=machine.staging,
            destination_root=destination_root,
            required_uid=required_uid,
            effective_uid=uid,
            hostname="omarchy-main",
            via_socket=True,
            locked=True,
            boot_sha256=boot_sha256,
        )

    monkeypatch.setattr(module, "refresh", refresh_here)
    return module.boot_refresh(
        destination_root=machine.root, stick=stick, boot_sha256=_BOOT, required_uid=uid
    )


def test_boot_refresh_refuses_pending_recovery_before_authorization(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    stick = _CountingStick()
    before = machine.snapshot()
    (machine.state / "interrupted-authentication-recovery-v1").symlink_to("missing")

    code = module.boot_refresh(
        destination_root=machine.root,
        stick=stick,
        boot_sha256=_BOOT,
        required_uid=os.getuid(),
    )

    assert code == 1
    assert "offline authentication recovery is pending" in capsys.readouterr().err
    assert stick.authorized == 0
    assert machine.snapshot() == before
    assert not (machine.root / "run/omarchy-privilege-refresh.lock").exists()


def test_boot_refresh_prints_the_refresh_line_for_an_enabled_machine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    stick = _CountingStick()
    tools = _Tools(machine, module.RootPreparationError)

    code = _boot_refresh(module, machine, monkeypatch, stick, tools)

    assert code == 0
    assert capsys.readouterr().out == (
        "refresh=enabled profile_changed=true generation=4\n"
    )
    assert stick.authorized == 1
    assert tools.calls[-1] == "rebind"


def test_boot_refresh_reactivates_a_machine_the_boot_guard_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="maintenance")
    _write_marker(machine, _BOOT)
    tools = _Tools(machine, module.RootPreparationError)

    code = _boot_refresh(module, machine, monkeypatch, _CountingStick(), tools)

    assert code == 0
    assert capsys.readouterr().out.startswith(
        "refresh=maintenance profile_changed=true"
    )


def test_boot_refresh_skips_quietly_when_the_stick_is_absent_or_the_key_is_wrong(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError)
    stick = _CountingStick(
        module.RefreshAuthorizationError("the key stick is not present")
    )

    code = _boot_refresh(module, machine, monkeypatch, stick, tools)

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert captured.out.startswith(
        "boot-refresh=skipped reason=the key stick is not present"
    )
    assert captured.out.count("\n") == 1
    assert tools.calls == []


@pytest.mark.parametrize("case", ["disabled", "deliberate-maintenance"])
def test_boot_refresh_skips_a_machine_that_was_closed_on_purpose(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    case: str,
) -> None:
    module = _module()
    machine = _machine(
        tmp_path, mode="disabled" if case == "disabled" else "maintenance"
    )
    tools = _Tools(machine, module.RootPreparationError)
    before = machine.snapshot()

    code = _boot_refresh(module, machine, monkeypatch, _CountingStick(), tools)

    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("boot-refresh=skipped reason=")
    assert "closed on purpose" in out
    assert tools.calls == []
    assert machine.snapshot() == before


def test_boot_refresh_fails_on_an_unexpected_refresh_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    tools = _Tools(machine, module.RootPreparationError, rebind_failures=2)

    code = _boot_refresh(module, machine, monkeypatch, _CountingStick(), tools)

    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert captured.err.startswith("boot-refresh=failed reason=")


def test_boot_refresh_keeps_the_sockets_spacing_between_key_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    machine = _machine(tmp_path, mode="enabled")
    stick = _CountingStick()
    tools = _Tools(machine, module.RootPreparationError)

    assert _boot_refresh(module, machine, monkeypatch, stick, tools) == 0
    capsys.readouterr()
    assert _boot_refresh(module, machine, monkeypatch, stick, tools) == 0

    assert "wait 10 s between checks" in capsys.readouterr().out
    assert stick.authorized == 1


def test_the_boot_refresh_unit_orders_after_the_guard_and_never_before_login() -> None:
    module = _module()
    unit = (
        Path(__file__).resolve().parent.parent
        / "privilege/packaging/omarchy-privilege-boot-refresh.service"
    ).read_text()
    lines = unit.splitlines()

    for line in (
        "ConditionPathExists=/etc/omarchy-privilege/installed",
        "After=omarchy-privilege-boot-disable.service polkit.service",
        "Wants=polkit.service",
        "Type=oneshot",
        "User=root",
        "ExecStart=/usr/libexec/omarchy-privilege/install-root.py boot-refresh",
        "KillMode=mixed",
        "TimeoutStopSec=600",
        "StandardOutput=journal",
        "WantedBy=multi-user.target",
    ):
        assert line in lines
    assert not any(line.startswith("Before=") for line in lines)
    assert "udev-settle" not in unit
    start = next(
        int(line.partition("=")[2])
        for line in lines
        if line.startswith("TimeoutStartSec=")
    )
    assert start > module.REFRESH_BUDGET_SECONDS


def test_enabling_approval_after_reboot_enables_but_does_not_start_the_unit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _module()
    commands: list[tuple[str, ...]] = []

    def run(
        argv: Sequence[str], **_keywords: object
    ) -> subprocess.CompletedProcess[bytes]:
        commands.append(tuple(argv))
        return subprocess.CompletedProcess(tuple(argv), 0)

    def no_check(*_arguments: object, **_keywords: object) -> None:
        return None

    monkeypatch.setattr(module, "_require_root_regular", no_check, raising=False)
    monkeypatch.setattr(subprocess, "run", run)

    module.enable_boot_refresh(tmp_path)

    assert commands == [
        ("/usr/bin/systemctl", "daemon-reload"),
        ("/usr/bin/systemctl", "enable", "omarchy-privilege-boot-refresh.service"),
    ]


def test_the_first_direct_refresh_also_enables_the_boot_unit_and_only_warns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    calls: list[str] = []

    @final
    class _Line:
        def line(self) -> str:
            return "refresh=enabled profile_changed=false generation=6"

    def fake_refresh() -> _Line:
        return _Line()

    def socket_ok() -> None:
        calls.append("socket")

    def boot_unit_fails() -> None:
        calls.append("boot-unit")
        raise module.RootPreparationError("boot refresh wiring failed")

    monkeypatch.setattr(module, "refresh", fake_refresh)
    monkeypatch.setattr(module, "_enable_refresh_socket", socket_ok)
    monkeypatch.setattr(module, "enable_boot_refresh", boot_unit_fails)

    assert module.main(["refresh"]) == 0

    assert calls == ["socket", "boot-unit"]
    assert "boot refresh not enabled" in capsys.readouterr().err

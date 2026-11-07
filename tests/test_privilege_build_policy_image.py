"""Pending reviewed policy image construction."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, final

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from types import ModuleType


class _Tools(Protocol):
    calls: list[tuple[str, ...]]

    def run(
        self, arguments: Sequence[str], *, pass_fds: tuple[int, ...] = ()
    ) -> bytes: ...


class _Module(Protocol):
    PolicyImageBuildError: type[Exception]

    def build(
        self,
        candidate_sha256: str,
        source_sha256: str,
        review_sha256: str,
        machine: str,
        *,
        root_path: Path,
        required_uid: int,
        hostname: str,
        tools: _Tools,
        directory_fsync: Callable[[Path], None] | None = None,
        filesystem_fragment_size: Callable[[Path], int] | None = None,
        source_preview: bool = False,
    ) -> Path: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return callable(getattr(value, "build", None)) and callable(
        getattr(value, "PolicyImageBuildError", None)
    )


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent
        / "privilege/packaging/build-policy-image.py"
    )
    loader = SourceFileLoader("privilege_build_policy_image", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("policy image builder has an invalid test interface")
    return module


@final
class _FakeTools:
    def __init__(
        self,
        source: str,
        *,
        fail: bool = False,
        native_replacement: tuple[Path, Path] | None = None,
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self._source = source
        self._fail = fail
        self._native_replacement = native_replacement
        self.native_descriptor_bytes: bytes | None = None
        self.native_pass_fds: tuple[int, ...] | None = None

    def run(self, arguments: Sequence[str], *, pass_fds: tuple[int, ...] = ()) -> bytes:
        command = tuple(arguments)
        self.calls.append(command)
        if self._fail:
            raise RuntimeError("tool failure")
        if command[0] == "/usr/bin/mksquashfs":
            Path(command[2]).write_bytes(b"fake-squashfs")
            return b""
        if command[0] == "/usr/bin/fsverity":
            return b"sha256: fake\n"
        if command[0].startswith("/proc/self/fd/"):
            if self._native_replacement is not None:
                replacement, target = self._native_replacement
                replacement.replace(target)
            self.native_descriptor_bytes = Path(command[0]).read_bytes()
            self.native_pass_fds = pass_fds
        return (
            (
                "profile=inspected profile_id="
                if command[1] == "inspect-image"
                else "profile=verified profile_id="
            )
            + "c" * 128
            + " source_tree_sha256="
            + self._source
            + " image_sha256="
            + "d" * 64
            + " verity_sha256="
            + "e" * 64
            + "\n"
        ).encode()


def _frozen(
    root: Path,
    source: str,
    *,
    review_source: str | None = None,
    review_version: object = 1,
    executable: str = "/usr/bin/true",
    argv1: str = "/usr/bin/true",
) -> str:
    frozen = root / "policy/main" / source
    policy = frozen / "tree/0/example.rules"
    policy.parent.mkdir(mode=0o700, parents=True)
    policy.write_text("rule\n")
    policy.chmod(0o640)
    (frozen / "tree/0").chmod(0o755)
    for number in range(1, 8):
        (frozen / "tree" / str(number)).mkdir(mode=0o700)
    (frozen / "tree/1").chmod(0o750)
    rule = frozen / "tree/1/example.rules"
    rule.write_text("rule-1\n")
    rule.chmod(0o640)
    record = {
        "path": "0/example.rules",
        "sha256": hashlib.sha256(b"rule\n").hexdigest(),
        "mode": 0o640,
        "gid": policy.stat().st_gid,
        "content": "rule\n",
    }
    rule_record = {
        "path": "1/example.rules",
        "sha256": hashlib.sha256(b"rule-1\n").hexdigest(),
        "mode": 0o640,
        "gid": rule.stat().st_gid,
        "content": "rule-1\n",
    }
    inventory = {
        "files": [
            record,
            rule_record,
            *({"path": str(number), "absent": True} for number in range(2, 8)),
        ],
        "source_tree_sha256": source,
        "state": "pending-review",
    }
    inventory_bytes = (
        json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    (frozen / "inventory.json").write_bytes(inventory_bytes)
    inventory_sha = hashlib.sha256(inventory_bytes).hexdigest()
    review = {
        "version": review_version,
        "inventory_sha256": inventory_sha,
        "source_tree_sha256": source if review_source is None else review_source,
        "complete_dependency_review": True,
        "no_retained_authorization": True,
        "reviewed_mappings": [
            {
                "executable_path": executable,
                "action_id": "org.freedesktop.policykit.exec",
                "argv1": argv1,
            }
        ],
    }
    review_bytes = (
        json.dumps(review, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    review_sha = hashlib.sha256(review_bytes).hexdigest()
    review_path = root / "policy-reviews/main"
    review_path.mkdir(mode=0o700, parents=True)
    (review_path / f"{review_sha}.json").write_bytes(review_bytes)
    return review_sha


def _candidate(
    root: Path,
    *,
    native_size: int | None = None,
    sparse_native: bool = False,
    native_byte: bytes = b"f",
) -> str:
    if len(native_byte) != 1:
        raise ValueError("test native preparer byte must be one byte")
    if sparse_native and native_size is None:
        raise ValueError("sparse test native preparer needs an explicit size")
    binary = (
        b"fake-native-preparer"
        if native_size is None
        else native_byte
        if sparse_native
        else native_byte * native_size
    )
    manifest = {
        "artifacts": {
            "policy_image_preparer": {
                "path": "native/policy-image-preparer",
                "sha256": "a" * 64
                if sparse_native
                else hashlib.sha256(binary).hexdigest(),
            }
        }
    }
    contents = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    candidate = hashlib.sha256(contents).hexdigest()
    directory = root / candidate / "native"
    directory.mkdir(mode=0o700, parents=True)
    preparer = directory / "policy-image-preparer"
    with preparer.open("wb") as output:
        output.write(binary)
        if sparse_native:
            output.truncate(native_size)
    preparer.chmod(0o700)
    (directory.parent / "manifest.json").write_bytes(contents)
    return candidate


def _build(
    module: _Module,
    root: Path,
    candidate: str,
    source: str,
    review: str,
    tools: _Tools,
    filesystem_fragment_size: Callable[[Path], int] | None = None,
    *,
    source_preview: bool = False,
) -> Path:
    return module.build(
        candidate,
        source,
        review,
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
        tools=tools,
        filesystem_fragment_size=filesystem_fragment_size,
        source_preview=source_preview,
    )


@pytest.mark.parametrize("source_preview", [False, True])
def test_builds_a_pending_profile_and_uses_only_fixed_commands(
    tmp_path: Path, source_preview: bool
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root)
    tools = _FakeTools(source)

    manifest_path = _build(
        module, root, candidate, source, review, tools, source_preview=source_preview
    )

    manifest = json.loads(manifest_path.read_text())
    assert manifest["state"] == "pending-activation"
    assert manifest["profile"]["profile"] == (
        "inspected" if source_preview else "verified"
    )
    assert tools.calls[-1][1] == ("inspect-image" if source_preview else "inspect")
    assert manifest["source_tree_sha256"] == source
    assert [call[0] for call in tools.calls] == [
        "/usr/bin/mksquashfs",
        "/usr/bin/fsverity",
        "/usr/bin/fsverity",
        tools.calls[-1][0],
    ]
    assert tools.calls[-1][0].startswith("/proc/self/fd/")
    assert tools.native_pass_fds is not None
    assert len(tools.native_pass_fds) == 1
    assert (
        manifest_path.parent / "image-root/etc/polkit-1/actions/example.rules"
    ).read_text() == "rule\n"
    actions = manifest_path.parent / "image-root/etc/polkit-1/actions"
    rules = manifest_path.parent / "image-root/etc/polkit-1/rules.d"
    assert actions.stat().st_mode & 0o777 == 0o755
    assert rules.stat().st_mode & 0o777 == 0o750
    assert (
        rules.stat().st_gid == (root / "policy/main" / source / "tree/1").stat().st_gid
    )
    assert (
        manifest_path.parent / "image-root/run/polkit-1/actions"
    ).stat().st_mode & 0o777 == 0o755
    assert (
        "mapping=/usr/bin/true|org.freedesktop.policykit.exec|/usr/bin/true"
        in (manifest_path.parent / "policy.enrollment").read_text()
    )


def test_build_accepts_a_native_preparer_above_the_report_bound(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root, native_size=4 * 1024 * 1024 + 1)
    tools = _FakeTools(source)

    manifest_path = _build(module, root, candidate, source, review, tools)

    assert manifest_path.is_file()
    assert tools.native_descriptor_bytes == b"f" * (4 * 1024 * 1024 + 1)


def test_build_refuses_a_native_preparer_above_the_native_bound_before_execution(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(
        root,
        native_size=64 * 1024 * 1024 + 1,
        sparse_native=True,
    )
    tools = _FakeTools(source)

    with pytest.raises(module.PolicyImageBuildError, match="native preparer is unsafe"):
        _build(module, root, candidate, source, review, tools)

    assert not any(call[0].startswith("/proc/self/fd/") for call in tools.calls)


def test_build_executes_the_verified_native_preparer_descriptor_after_replacement(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(
        root,
        native_size=len(b"fake-native-preparer"),
        native_byte=b"a",
    )
    native = root / candidate / "native/policy-image-preparer"
    replacement = tmp_path / "replacement-native"
    replacement.write_bytes(b"b" * len(b"fake-native-preparer"))
    replacement.chmod(0o700)
    tools = _FakeTools(source, native_replacement=(replacement, native))

    manifest_path = _build(module, root, candidate, source, review, tools)

    assert manifest_path.is_file()
    assert tools.native_descriptor_bytes == b"a" * len(b"fake-native-preparer")
    assert tools.native_pass_fds is not None
    assert len(tools.native_pass_fds) == 1


def test_tampered_frozen_file_refuses_without_publication(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root)
    (root / "policy/main" / source / "tree/0/example.rules").write_text("tampered\n")

    with pytest.raises(module.PolicyImageBuildError, match="differs"):
        _build(module, root, candidate, source, review, _FakeTools(source))

    assert (
        not list((root / "profiles").rglob("manifest.json"))
        if (root / "profiles").exists()
        else True
    )


def test_review_source_binding_refuses_without_publication(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source, review_source="c" * 64)
    candidate = _candidate(root)

    with pytest.raises(module.PolicyImageBuildError, match="does not bind"):
        _build(module, root, candidate, source, review, _FakeTools(source))

    assert not (root / "profiles/main" / f"{source}-{review}").exists()


def test_tool_failure_never_publishes_profile(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root)

    with pytest.raises(RuntimeError, match="tool failure"):
        _build(module, root, candidate, source, review, _FakeTools(source, fail=True))

    assert not (root / "profiles/main" / f"{source}-{review}").exists()


@pytest.mark.parametrize(
    ("version", "executable"),
    [(True, "/usr/bin/true"), (1, "/usr/bin/true\nnext")],
)
def test_review_type_and_mapping_line_injection_are_refused(
    tmp_path: Path, version: object, executable: str
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source, review_version=version, executable=executable)
    candidate = _candidate(root)

    with pytest.raises(module.PolicyImageBuildError, match="review"):
        _build(module, root, candidate, source, review, _FakeTools(source))

    assert not (root / "profiles/main" / f"{source}-{review}").exists()


def test_utf8_review_mapping_is_serialized_as_native_enrollment_bytes(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source, executable="/usr/bin/écho", argv1="héllo")
    candidate = _candidate(root)

    manifest = _build(module, root, candidate, source, review, _FakeTools(source))

    assert (
        b"mapping=/usr/bin/\xc3\xa9cho|org.freedesktop.policykit.exec|h\xc3\xa9llo\n"
        in (manifest.parent / "policy.enrollment").read_bytes()
    )


def test_parent_fsync_failure_preserves_the_published_profile(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root)
    expected = root / "profiles/main" / f"{source}-{review}" / "manifest.json"

    def failing_parent_fsync(path: Path) -> None:
        if path == root / "profiles/main":
            raise OSError("parent fsync failure")

    with pytest.raises(OSError, match="parent fsync failure"):
        module.build(
            candidate,
            source,
            review,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            tools=_FakeTools(source),
            directory_fsync=failing_parent_fsync,
        )

    assert expected.is_file()


@pytest.mark.parametrize(
    ("fragment_size", "option"),
    [(1024, "--block-size=1024"), (4096, "--block-size=4096")],
)
def test_fsverity_uses_the_image_filesystem_fragment_size(
    tmp_path: Path, fragment_size: int, option: str
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root)
    tools = _FakeTools(source)

    def image_fragment_size(_image: Path) -> int:
        return fragment_size

    _build(
        module,
        root,
        candidate,
        source,
        review,
        tools,
        filesystem_fragment_size=image_fragment_size,
    )

    assert next(call for call in tools.calls if call[1:2] == ("enable",))[2] == option

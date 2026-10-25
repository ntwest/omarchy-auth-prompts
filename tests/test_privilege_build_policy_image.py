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

    def run(self, arguments: Sequence[str]) -> bytes: ...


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
    def __init__(self, source: str, *, fail: bool = False) -> None:
        self.calls: list[tuple[str, ...]] = []
        self._source = source
        self._fail = fail

    def run(self, arguments: Sequence[str]) -> bytes:
        command = tuple(arguments)
        self.calls.append(command)
        if self._fail:
            raise RuntimeError("tool failure")
        if command[0] == "/usr/bin/mksquashfs":
            Path(command[2]).write_bytes(b"fake-squashfs")
            return b""
        if command[0] == "/usr/bin/fsverity":
            return b"sha256: fake\n"
        return (
            "profile=verified profile_id="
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


def _candidate(root: Path) -> str:
    binary = b"fake-native-preparer"
    manifest = {
        "artifacts": {
            "policy_image_preparer": {
                "path": "native/policy-image-preparer",
                "sha256": hashlib.sha256(binary).hexdigest(),
            }
        }
    }
    contents = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    candidate = hashlib.sha256(contents).hexdigest()
    directory = root / candidate / "native"
    directory.mkdir(mode=0o700, parents=True)
    preparer = directory / "policy-image-preparer"
    preparer.write_bytes(binary)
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
    )


def test_builds_a_pending_profile_and_uses_only_fixed_commands(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    source = "b" * 64
    review = _frozen(root, source)
    candidate = _candidate(root)
    tools = _FakeTools(source)

    manifest_path = _build(module, root, candidate, source, review, tools)

    manifest = json.loads(manifest_path.read_text())
    assert manifest["state"] == "pending-activation"
    assert manifest["source_tree_sha256"] == source
    assert [call[0] for call in tools.calls] == [
        "/usr/bin/mksquashfs",
        "/usr/bin/fsverity",
        "/usr/bin/fsverity",
        str(root / candidate / "native/policy-image-preparer"),
    ]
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

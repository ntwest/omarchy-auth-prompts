"""Review-only frozen policy source collection."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shlex
import stat
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard
from unittest.mock import patch

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from types import ModuleType


class _Module(Protocol):
    PolicyPreparationError: type[Exception]

    def collect(
        self,
        candidate_sha256: str,
        machine: str,
        *,
        root_path: Path,
        required_uid: int,
        hostname: str,
        sources: Sequence[Path],
        measurer: Callable[[bool], str] | None = None,
    ) -> Path: ...

    def collect_preview(
        self,
        candidate_sha256: str,
        machine: str,
        *,
        root_path: Path,
        required_uid: int,
        hostname: str,
        sources: Sequence[Path],
        live_measurer: Callable[[bool], str] | None = None,
        staged_measurer: Callable[[str, str, str], str] | None = None,
        snapshot_id: str | None = None,
    ) -> Path: ...

    def ensure_persistent_mount_targets(
        self,
        targets: Sequence[Path] = ...,
        *,
        required_uid: int = ...,
        boundary: Path = ...,
    ) -> None: ...

    def main(self, arguments: Sequence[str] | None = None) -> int: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return callable(getattr(value, "collect", None)) and callable(
        getattr(value, "PolicyPreparationError", None)
    )


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/prepare-policy.py"
    )
    loader = SourceFileLoader("privilege_prepare_policy", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("policy collector has an invalid test interface")
    return module


def _sources(tmp_path: Path) -> list[Path]:
    result: list[Path] = []
    for number in range(8):
        directory = tmp_path / f"source-{number}"
        directory.mkdir(mode=0o700)
        (directory / "policy.rules").write_text(f"rule-{number}\n")
        (directory / "policy.rules").chmod(0o640)
        result.append(directory)
    return result


def _measurer(_before: bool) -> str:
    return "a" * 64


def _collect(module: _Module, root: Path, sources: Sequence[Path]) -> Path:
    return module.collect(
        "b" * 64,
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
        sources=sources,
        measurer=_measurer,
    )


def _measurer_script_prefix(value: str, *, sentinel: Path | None = None) -> bytes:
    if len(value) != 1 or value not in "abcdef":
        raise ValueError("test measurer output is invalid")
    sentinel_write = (
        b"" if sentinel is None else f": > {shlex.quote(str(sentinel))}\n".encode()
    )
    return (
        b"#!/bin/sh\n"
        + sentinel_write
        + b"printf 'source_tree_sha256=%s\\n' "
        + b"'"
        + value.encode() * 64
        + b"'\nexit 0\n#"
    )


def _measurer_script_digest(
    size: int, *, value: str = "d", sentinel: Path | None = None
) -> str:
    prefix = _measurer_script_prefix(value, sentinel=sentinel)
    if size < len(prefix):
        raise ValueError("test native measurer is too small")
    digest = hashlib.sha256(prefix)
    remaining = size - len(prefix)
    while remaining:
        chunk_size = min(remaining, 65_536)
        digest.update(b"x" * chunk_size)
        remaining -= chunk_size
    return digest.hexdigest()


def _write_measurer_script(
    path: Path,
    size: int,
    *,
    sparse: bool,
    value: str = "d",
    sentinel: Path | None = None,
) -> None:
    prefix = _measurer_script_prefix(value, sentinel=sentinel)
    with path.open("wb") as output:
        output.write(prefix)
        if sparse:
            output.truncate(size)
        else:
            remaining = size - len(prefix)
            while remaining:
                chunk_size = min(remaining, 65_536)
                output.write(b"x" * chunk_size)
                remaining -= chunk_size


def _candidate(
    root: Path,
    *,
    measurer_size: int | None = None,
    sparse_measurer: bool = False,
    measurer_value: str = "d",
    measurer_sentinel: Path | None = None,
) -> str:
    recovery = b"<policyconfig>recovery</policyconfig>\n"
    manifest = {
        "artifacts": {
            "root_recovery_policy": {
                "path": "packaging/org.omarchy.privilege.recovery.policy",
                "sha256": hashlib.sha256(recovery).hexdigest(),
            }
        }
    }
    if measurer_size is not None:
        manifest["artifacts"]["policy_image_preparer"] = {
            "path": "native/policy-image-preparer",
            "sha256": (
                "a" * 64
                if sparse_measurer
                else _measurer_script_digest(
                    measurer_size,
                    value=measurer_value,
                    sentinel=measurer_sentinel,
                )
            ),
        }
    contents = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    digest = hashlib.sha256(contents).hexdigest()
    candidate = root / digest
    candidate.mkdir(mode=0o700)
    destination = candidate / "packaging"
    destination.mkdir(mode=0o700)
    (destination / "org.omarchy.privilege.recovery.policy").write_bytes(recovery)
    (destination / "org.omarchy.privilege.recovery.policy").chmod(0o600)
    if measurer_size is not None:
        binary = candidate / "native/policy-image-preparer"
        binary.parent.mkdir(mode=0o700)
        _write_measurer_script(
            binary,
            measurer_size,
            sparse=sparse_measurer,
            value=measurer_value,
            sentinel=measurer_sentinel,
        )
        binary.chmod(0o700)
    (candidate / "manifest.json").write_bytes(contents)
    (candidate / "manifest.json").chmod(0o600)
    return digest


def test_candidate_policy_measurer_accepts_a_native_binary_above_report_bound(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    candidate = _candidate(root, measurer_size=4 * 1024 * 1024 + 1)

    output = module.collect_preview(
        candidate,
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
        sources=_sources(tmp_path),
        snapshot_id="c" * 64,
    )

    assert output.is_file()


def test_preview_measurer_executes_the_verified_descriptor_after_replacement(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    candidate = _candidate(root, measurer_size=4 * 1024 * 1024 + 1)
    binary = root / candidate / "native/policy-image-preparer"
    substitute = tmp_path / "substitute"
    _write_measurer_script(
        substitute,
        4 * 1024 * 1024 + 1,
        sparse=False,
        value="e",
    )
    substitute.chmod(0o700)
    original_run = subprocess.run
    replaced = False

    def replace_before_preview_execution(
        arguments: tuple[str, ...],
        *,
        check: bool,
        env: dict[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        timeout: int,
        pass_fds: tuple[int, ...],
    ) -> subprocess.CompletedProcess[bytes]:
        nonlocal replaced
        if arguments[1] == "measure-staged-sources":
            substitute.replace(binary)
            replaced = True
        return original_run(
            arguments,
            check=check,
            env=env,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            pass_fds=pass_fds,
        )

    with patch.object(subprocess, "run", side_effect=replace_before_preview_execution):
        output = module.collect_preview(
            candidate,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=_sources(tmp_path),
            snapshot_id="c" * 64,
        )

    assert replaced
    assert output.parent.name == "d" * 64


def test_candidate_policy_measurer_refuses_a_binary_above_native_bound(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sentinel = tmp_path / "staged-executed"
    candidate = _candidate(
        root,
        measurer_size=64 * 1024 * 1024 + 1,
        sparse_measurer=True,
        measurer_sentinel=sentinel,
    )

    with pytest.raises(module.PolicyPreparationError, match="unsafe"):
        module.collect_preview(
            candidate,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=_sources(tmp_path),
            live_measurer=lambda _before: "a" * 64,
            snapshot_id="c" * 64,
        )

    assert not sentinel.exists()


def test_collect_refuses_an_oversized_native_measurer_before_execution(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sentinel = tmp_path / "live-executed"
    candidate = _candidate(
        root,
        measurer_size=64 * 1024 * 1024 + 1,
        sparse_measurer=True,
        measurer_sentinel=sentinel,
    )

    with pytest.raises(module.PolicyPreparationError, match="unsafe"):
        module.collect(
            candidate,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=_sources(tmp_path),
            measurer=None,
        )

    assert not sentinel.exists()


def test_collect_preview_injects_only_the_candidate_recovery_mapping(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sources = _sources(tmp_path)
    sources[6].chmod(0o755)
    (sources[7] / "policy.rules").unlink()
    sources[7].rmdir()
    candidate = _candidate(root)
    original = (sources[6] / "policy.rules").read_bytes()
    observed: list[Path] = []

    def staged(_candidate: str, _machine: str, snapshot: str) -> str:
        tree = root / "policy-previews/main" / snapshot / "tree"
        observed.append(tree)
        assert (tree / "6/org.omarchy.privilege.recovery.policy").read_bytes() == (
            b"<policyconfig>recovery</policyconfig>\n"
        )
        assert (tree / "6/policy.rules").read_bytes() == original
        assert stat.S_IMODE((tree / "6").stat().st_mode) == 0o755
        assert (tree / "6").stat().st_gid == sources[6].stat().st_gid
        assert not (tree / "7").exists()
        return "d" * 64

    output = module.collect_preview(
        candidate,
        "main",
        root_path=root,
        required_uid=os.getuid(),
        hostname="omarchy-main",
        sources=sources,
        live_measurer=lambda _before: "a" * 64,
        staged_measurer=staged,
        snapshot_id="c" * 64,
    )

    assert output == root / "policy/main" / ("d" * 64) / "inventory.json"
    assert observed == [root / "policy-previews/main" / ("c" * 64) / "tree"]
    assert (sources[6] / "policy.rules").read_bytes() == original
    assert not (root / "policy-previews/main" / ("c" * 64)).exists()


def test_collect_preview_reuses_an_already_frozen_tree_of_the_same_digest(
    tmp_path: Path,
) -> None:
    """Refreshing unchanged sources must not fail on the tree the last freeze left."""
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sources = _sources(tmp_path)
    candidate = _candidate(root)

    def preview(snapshot: str) -> Path:
        return module.collect_preview(
            candidate,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=sources,
            live_measurer=lambda _before: "a" * 64,
            staged_measurer=lambda _candidate, _machine, _snapshot: "d" * 64,
            snapshot_id=snapshot,
        )

    first = preview("c" * 64)
    report = first.read_bytes()
    second = preview("e" * 64)

    assert second == first
    assert second.read_bytes() == report
    assert not (root / "policy-previews/main" / ("e" * 64)).exists()


def test_collect_preview_refuses_a_substituted_candidate_policy(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    candidate = _candidate(root)
    artifact = root / candidate / "packaging/org.omarchy.privilege.recovery.policy"
    artifact.write_bytes(b"substituted\n")

    with pytest.raises(module.PolicyPreparationError, match="SHA-256"):
        module.collect_preview(
            candidate,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=_sources(tmp_path),
            live_measurer=lambda _before: "a" * 64,
            staged_measurer=lambda _candidate, _machine, _snapshot: "d" * 64,
            snapshot_id="c" * 64,
        )

    assert not (root / "policy-previews").exists()


def test_collect_preview_refuses_live_measurement_drift_before_publication(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    calls = 0

    def live(_before: bool) -> str:
        nonlocal calls
        calls += 1
        return ("a" if calls == 1 else "b") * 64

    with pytest.raises(module.PolicyPreparationError, match="changed"):
        module.collect_preview(
            _candidate(root),
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=_sources(tmp_path),
            live_measurer=live,
            staged_measurer=lambda _candidate, _machine, _snapshot: "d" * 64,
            snapshot_id="c" * 64,
        )

    assert not (root / "policy/main" / ("d" * 64)).exists()


def test_collect_preview_cli_requires_only_fixed_identifiers(
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()

    with pytest.raises(SystemExit) as raised:
        module.main(["collect-preview", "--candidate-sha256", "a" * 64])

    assert raised.value.code == 2
    assert "--machine" in capsys.readouterr().err


def test_collect_freezes_regular_sources_for_pending_review(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    output = _collect(module, root, _sources(tmp_path))

    inventory = json.loads(output.read_text())
    assert inventory["state"] == "pending-review"
    assert inventory["source_tree_sha256"] == "a" * 64
    assert len(inventory["files"]) == 8
    copied = output.parent / "tree/0/policy.rules"
    assert copied.read_text() == "rule-0\n"
    assert stat.S_IMODE(copied.stat().st_mode) == 0o640
    assert copied.stat().st_gid == (tmp_path / "source-0/policy.rules").stat().st_gid
    assert (output.parent / ".nobackup").is_file()


def test_collect_refuses_a_symlink_source_without_publication(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sources = _sources(tmp_path)
    target = sources[0] / "policy.rules"
    target.unlink()
    target.symlink_to(tmp_path / "other")

    with pytest.raises(module.PolicyPreparationError, match="symbolic"):
        _collect(module, root, sources)

    policy_root = root / "policy"
    assert not policy_root.exists() or not list(policy_root.rglob("inventory.json"))


def test_collect_refuses_measurement_drift_without_publication(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    calls = 0

    def drifting(_before: bool) -> str:
        nonlocal calls
        calls += 1
        return ("a" if calls == 1 else "b") * 64

    with pytest.raises(module.PolicyPreparationError, match="changed"):
        module.collect(
            "c" * 64,
            "main",
            root_path=root,
            required_uid=os.getuid(),
            hostname="omarchy-main",
            sources=_sources(tmp_path),
            measurer=drifting,
        )

    assert not (root / "policy/main" / ("a" * 64)).exists()


def test_collect_refuses_group_writable_source_without_publication(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sources = _sources(tmp_path)
    (sources[3] / "policy.rules").chmod(0o660)

    with pytest.raises(module.PolicyPreparationError, match="unsafe"):
        _collect(module, root, sources)

    assert not (root / "policy/main" / ("a" * 64)).exists()


def test_collect_records_absent_source_directory_as_empty_counterpart(
    tmp_path: Path,
) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sources = _sources(tmp_path)
    (sources[7] / "policy.rules").unlink()
    sources[7].rmdir()

    output = _collect(module, root, sources)

    inventory = json.loads(output.read_text())
    assert {"absent": True, "path": "7"} in inventory["files"]
    assert (output.parent / "tree/7").is_dir()
    assert not list((output.parent / "tree/7").iterdir())


def test_collect_refuses_an_existing_frozen_source_tree(tmp_path: Path) -> None:
    module = _module()
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    sources = _sources(tmp_path)
    published = _collect(module, root, sources)
    expected_report = published.read_bytes()

    with pytest.raises(module.PolicyPreparationError, match="already exists"):
        _collect(module, root, sources)

    assert published.read_bytes() == expected_report


def test_persistent_mount_targets_are_created_before_measurement(
    tmp_path: Path,
) -> None:
    """Activation would create these empty targets and change the measured tree later."""
    module = _module()
    root = tmp_path / "root"
    (root / "etc/polkit-1/rules.d").mkdir(parents=True, mode=0o755)
    targets = [
        root / "etc/polkit-1/actions",
        root / "etc/polkit-1/rules.d",
        root / "usr/local/share/polkit-1/actions",
        root / "usr/local/share/polkit-1/rules.d",
    ]

    module.ensure_persistent_mount_targets(
        targets, required_uid=os.getuid(), boundary=tmp_path
    )
    module.ensure_persistent_mount_targets(
        targets, required_uid=os.getuid(), boundary=tmp_path
    )

    for target in targets:
        assert target.is_dir()
        assert stat.S_IMODE(target.lstat().st_mode) == 0o755
        assert not any(target.iterdir())
    assert stat.S_IMODE((root / "usr/local/share/polkit-1").lstat().st_mode) == 0o755


def test_persistent_mount_targets_refuse_symlinks_and_writable_parents(
    tmp_path: Path,
) -> None:
    module = _module()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o755)
    linked = tmp_path / "linked"
    linked.symlink_to(elsewhere)
    with pytest.raises(module.PolicyPreparationError, match="unsafe"):
        module.ensure_persistent_mount_targets(
            [linked], required_uid=os.getuid(), boundary=tmp_path
        )
    writable = tmp_path / "writable"
    writable.mkdir()
    writable.chmod(0o777)
    with pytest.raises(module.PolicyPreparationError, match="unsafe"):
        module.ensure_persistent_mount_targets(
            [writable / "actions"], required_uid=os.getuid(), boundary=tmp_path
        )
    assert not (writable / "actions").exists()

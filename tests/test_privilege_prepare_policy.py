"""Review-only frozen policy source collection."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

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
        measurer: Callable[[bool], str],
    ) -> Path: ...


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

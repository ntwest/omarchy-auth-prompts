"""Controlled output-proof policy fixture coverage."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from types import ModuleType


_TRUE_RULE_NAME = "50-omarchy-privilege-lab-true.rules"
_TRUE_RULE = b"""polkit.addRule(function(action, subject) {
    if (action.id == \"org.freedesktop.policykit.exec\" &&
        action.lookup(\"program\") == \"/usr/bin/true\") {
        return polkit.Result.AUTH_ADMIN;
    }
});
"""
_OUTPUT_PROOF_RULE_NAME = "51-omarchy-privilege-lab-output-proof.rules"
_OUTPUT_PROOF_RULE = b"""polkit.addRule(function(action, subject) {
    if (action.id == \"org.freedesktop.policykit.exec\" &&
        action.lookup(\"program\") == \"/usr/bin/ls\") {
        return polkit.Result.AUTH_ADMIN;
    }
});
"""
_POSTCOMMIT_PROOF_RULE_NAME = "52-omarchy-privilege-lab-postcommit-proof.rules"
_POSTCOMMIT_PROOF_RULE = b"""polkit.addRule(function(action, subject) {
    if (action.id == \"org.freedesktop.policykit.exec\" &&
        action.lookup(\"program\") == \"/usr/bin/sleep\") {
        return polkit.Result.AUTH_ADMIN;
    }
});
"""


class _FixtureModule(Protocol):
    FixtureError: type[Exception]

    def install(
        self, *, output_proof: bool = False, postcommit_proof: bool = False
    ) -> None: ...

    def review(
        self,
        *,
        root: Path,
        source_sha256: str,
        output_proof: bool = False,
        postcommit_proof: bool = False,
    ) -> str: ...


def _is_fixture_module(value: ModuleType) -> TypeGuard[_FixtureModule]:
    return all(
        callable(getattr(value, name, None))
        for name in ("install", "review", "FixtureError")
    )


def _fixture_module() -> _FixtureModule:
    path = (
        Path(__file__).resolve().parent.parent
        / "privilege/lab/install-image-fixture.py"
    )
    loader = SourceFileLoader("privilege_install_image_fixture", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_fixture_module(module):
        raise RuntimeError("install image fixture has an invalid test interface")
    return module


def _record(path: str, contents: bytes, gid: int) -> dict[str, object]:
    return {
        "path": path,
        "sha256": hashlib.sha256(contents).hexdigest(),
        "mode": 0o640,
        "gid": gid,
        "content": contents.decode("utf-8"),
    }


def _frozen_policy(
    root: Path,
    source_sha256: str,
    *,
    output_records: list[dict[str, object]],
    gid: int,
) -> None:
    frozen = root / "policy" / "main" / source_sha256
    action = frozen / "tree" / "0" / "org.freedesktop.policykit.exec.policy"
    action.parent.mkdir(mode=0o700, parents=True)
    action.write_text(
        """<action id=\"org.freedesktop.policykit.exec\">\n"
        "<defaults><allow_any>auth_admin</allow_any>"
        "<allow_inactive>auth_admin</allow_inactive>"
        "<allow_active>auth_admin</allow_active></defaults>\n"
        "</action>\n"""
    )
    true_rule = frozen / "tree" / "1" / _TRUE_RULE_NAME
    true_rule.parent.mkdir(mode=0o750, parents=True)
    true_rule.write_bytes(_TRUE_RULE)
    true_rule.chmod(0o640)
    inventory = {
        "files": [_record(f"1/{_TRUE_RULE_NAME}", _TRUE_RULE, gid), *output_records],
        "source_tree_sha256": source_sha256,
        "state": "pending-review",
    }
    (frozen / "inventory.json").write_bytes(
        json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode("utf-8")
        + b"\n"
    )


def _review_document(root: Path, review_sha256: str) -> dict[str, object]:
    review = root / "policy-reviews" / "main" / f"{review_sha256}.json"
    return json.loads(review.read_text(encoding="utf-8"))


def _no_safe_directory(_path: Path, *, gid: int) -> None:
    return None


def _no_chown(_path: Path | int, _uid: int, _gid: int) -> None:
    return None


def test_install_output_proof_rule_requires_the_explicit_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Removing the opt-in must not install the extra executable rule."""
    module = _fixture_module()
    default_directory = tmp_path / "default-rules"
    output_proof_directory = tmp_path / "output-proof-rules"
    for directory in (default_directory, output_proof_directory):
        directory.mkdir(mode=0o750)

    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", os.getgid)
    monkeypatch.setattr(module, "_safe_directory", _no_safe_directory)
    monkeypatch.setattr(os, "fchown", _no_chown)
    monkeypatch.setattr(module, "_FIXTURE_RULE_DIRECTORY", default_directory)
    module.install()

    assert sorted(path.name for path in default_directory.iterdir()) == [
        _TRUE_RULE_NAME
    ]
    assert (default_directory / _TRUE_RULE_NAME).read_bytes() == _TRUE_RULE

    monkeypatch.setattr(module, "_FIXTURE_RULE_DIRECTORY", output_proof_directory)
    module.install(output_proof=True)

    assert sorted(path.name for path in output_proof_directory.iterdir()) == [
        _TRUE_RULE_NAME,
        _OUTPUT_PROOF_RULE_NAME,
    ]
    assert (
        output_proof_directory / _OUTPUT_PROOF_RULE_NAME
    ).read_bytes() == _OUTPUT_PROOF_RULE


def test_output_proof_review_binds_the_fixed_ls_record_and_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Changing rule bytes, metadata, or mapping must refuse the output proof."""
    module = _fixture_module()
    source_sha256 = "a" * 64
    gid = os.getgid()
    _frozen_policy(
        tmp_path,
        source_sha256,
        output_records=[
            _record(f"1/{_OUTPUT_PROOF_RULE_NAME}", _OUTPUT_PROOF_RULE, gid)
        ],
        gid=gid,
    )
    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", lambda: gid)
    monkeypatch.setattr(os, "chown", _no_chown)

    review_sha256 = module.review(
        root=tmp_path,
        source_sha256=source_sha256,
        output_proof=True,
    )

    assert _review_document(tmp_path, review_sha256)["reviewed_mappings"] == [
        {
            "executable_path": "/usr/bin/true",
            "action_id": "org.freedesktop.policykit.exec",
            "argv1": "/usr/bin/true",
        },
        {
            "executable_path": "/usr/bin/ls",
            "action_id": "org.freedesktop.policykit.exec",
            "argv1": "/usr/bin/ls",
        },
    ]


def test_postcommit_proof_requires_output_proof_and_binds_sleep_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The post-commit fixture adds only its exact reviewed sleep rule."""
    module = _fixture_module()
    source_sha256 = "e" * 64
    gid = os.getgid()
    rules_directory = tmp_path / "postcommit-proof-rules"
    rules_directory.mkdir(mode=0o750)
    _frozen_policy(
        tmp_path,
        source_sha256,
        output_records=[
            _record(f"1/{_OUTPUT_PROOF_RULE_NAME}", _OUTPUT_PROOF_RULE, gid),
            _record(f"1/{_POSTCOMMIT_PROOF_RULE_NAME}", _POSTCOMMIT_PROOF_RULE, gid),
        ],
        gid=gid,
    )
    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", lambda: gid)
    monkeypatch.setattr(module, "_safe_directory", _no_safe_directory)
    monkeypatch.setattr(module, "_FIXTURE_RULE_DIRECTORY", rules_directory)
    monkeypatch.setattr(os, "fchown", _no_chown)
    monkeypatch.setattr(os, "chown", _no_chown)

    with pytest.raises(module.FixtureError):
        module.install(postcommit_proof=True)
    with pytest.raises(module.FixtureError):
        module.review(root=tmp_path, source_sha256=source_sha256, postcommit_proof=True)

    module.install(output_proof=True, postcommit_proof=True)
    review_sha256 = module.review(
        root=tmp_path,
        source_sha256=source_sha256,
        output_proof=True,
        postcommit_proof=True,
    )

    assert sorted(path.name for path in rules_directory.iterdir()) == [
        _TRUE_RULE_NAME,
        _OUTPUT_PROOF_RULE_NAME,
        _POSTCOMMIT_PROOF_RULE_NAME,
    ]
    assert (
        rules_directory / _POSTCOMMIT_PROOF_RULE_NAME
    ).read_bytes() == _POSTCOMMIT_PROOF_RULE
    assert _review_document(tmp_path, review_sha256)["reviewed_mappings"] == [
        {
            "executable_path": "/usr/bin/true",
            "action_id": "org.freedesktop.policykit.exec",
            "argv1": "/usr/bin/true",
        },
        {
            "executable_path": "/usr/bin/ls",
            "action_id": "org.freedesktop.policykit.exec",
            "argv1": "/usr/bin/ls",
        },
        {
            "executable_path": "/usr/bin/sleep",
            "action_id": "org.freedesktop.policykit.exec",
            "argv1": "/usr/bin/sleep",
        },
    ]


def test_postcommit_proof_rule_cannot_be_reviewed_as_output_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sleep policy record is refused without its post-commit review flag."""
    module = _fixture_module()
    source_sha256 = "f" * 64
    gid = os.getgid()
    _frozen_policy(
        tmp_path,
        source_sha256,
        output_records=[
            _record(f"1/{_OUTPUT_PROOF_RULE_NAME}", _OUTPUT_PROOF_RULE, gid),
            _record(f"1/{_POSTCOMMIT_PROOF_RULE_NAME}", _POSTCOMMIT_PROOF_RULE, gid),
        ],
        gid=gid,
    )
    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", lambda: gid)

    with pytest.raises(module.FixtureError):
        module.review(root=tmp_path, source_sha256=source_sha256, output_proof=True)

    assert not (tmp_path / "policy-reviews").exists()


def test_output_proof_rule_requires_the_explicit_review_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A captured ls rule must not be reviewed through the true-only path."""
    module = _fixture_module()
    source_sha256 = "c" * 64
    gid = os.getgid()
    _frozen_policy(
        tmp_path,
        source_sha256,
        output_records=[
            _record(f"1/{_OUTPUT_PROOF_RULE_NAME}", _OUTPUT_PROOF_RULE, gid)
        ],
        gid=gid,
    )
    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", lambda: gid)
    monkeypatch.setattr(os, "chown", _no_chown)

    with pytest.raises(module.FixtureError):
        module.review(root=tmp_path, source_sha256=source_sha256)

    assert not (tmp_path / "policy-reviews").exists()


def test_default_review_preserves_the_true_only_review_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The unflagged review must retain the pre-output-proof artifact bytes."""
    module = _fixture_module()
    source_sha256 = "d" * 64
    gid = os.getgid()
    _frozen_policy(tmp_path, source_sha256, output_records=[], gid=gid)
    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", lambda: gid)
    monkeypatch.setattr(os, "chown", _no_chown)

    review_sha256 = module.review(root=tmp_path, source_sha256=source_sha256)

    inventory = (
        tmp_path / "policy" / "main" / source_sha256 / "inventory.json"
    ).read_bytes()
    expected = (
        b'{"complete_dependency_review":true,"inventory_sha256":"'
        + hashlib.sha256(inventory).hexdigest().encode("ascii")
        + b'","no_retained_authorization":true,"reviewed_mappings":['
        b'{"action_id":"org.freedesktop.policykit.exec","argv1":"/usr/bin/true",'
        b'"executable_path":"/usr/bin/true"}],"source_tree_sha256":"'
        + source_sha256.encode("ascii")
        + b'","version":1}\n'
    )
    review_path = tmp_path / "policy-reviews" / "main" / f"{review_sha256}.json"

    assert review_path.read_bytes() == expected
    assert review_sha256 == hashlib.sha256(expected).hexdigest()


@pytest.mark.parametrize(
    "output_records",
    [
        [],
        [
            _record(
                f"1/{_OUTPUT_PROOF_RULE_NAME}",
                _OUTPUT_PROOF_RULE,
                os.getgid(),
            ),
            _record(
                f"1/{_OUTPUT_PROOF_RULE_NAME}",
                _OUTPUT_PROOF_RULE,
                os.getgid(),
            ),
        ],
        [
            _record(
                f"1/{_OUTPUT_PROOF_RULE_NAME}",
                b"substituted output-proof rule\\n",
                os.getgid(),
            )
        ],
    ],
    ids=["missing", "extra", "substituted"],
)
def test_output_proof_review_rejects_missing_extra_or_substituted_rule_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    output_records: list[dict[str, object]],
) -> None:
    """One exact captured output-proof record is required before review publication."""
    module = _fixture_module()
    source_sha256 = "b" * 64
    gid = os.getgid()
    _frozen_policy(tmp_path, source_sha256, output_records=output_records, gid=gid)
    monkeypatch.setattr(module, "_require_lab_guest", lambda: None)
    monkeypatch.setattr(module, "_polkit_gid", lambda: gid)

    with pytest.raises(module.FixtureError):
        module.review(root=tmp_path, source_sha256=source_sha256, output_proof=True)

    assert not (tmp_path / "policy-reviews").exists()

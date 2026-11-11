"""Red contracts for a pure, fail-closed remote privilege lifecycle planner."""

from __future__ import annotations

import os
import stat
from typing import TYPE_CHECKING

import privilege_root_lifecycle
import pytest

if TYPE_CHECKING:
    from pathlib import Path


def _proof(root: Path) -> privilege_root_lifecycle.RootPathProof:
    return privilege_root_lifecycle.RootPathProof(root=root, required_uid=os.getuid())


def _write(root: Path, relative: str, contents: str) -> None:
    path = root / relative
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o600)


def _install(root: Path, mode: str) -> None:
    _write(root, "etc/omarchy-privilege/installed", "installed\n")
    _write(root, "var/lib/omarchy-privilege/mode", f"{mode}\n")


def test_check_classifies_never_installed_disabled_and_maintenance(tmp_path: Path) -> None:
    proof = _proof(tmp_path)

    never = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    _install(tmp_path, "disabled")
    disabled = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)
    (tmp_path / "var/lib/omarchy-privilege/mode").write_text("maintenance\n", encoding="utf-8")
    maintenance = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    assert never.state is privilege_root_lifecycle.LifecycleState.NEVER_INSTALLED
    assert never.routing is privilege_root_lifecycle.RoutingDecision.LOCAL
    assert disabled.state is privilege_root_lifecycle.LifecycleState.DISABLED
    assert disabled.routing is privilege_root_lifecycle.RoutingDecision.LOCAL
    assert maintenance.state is privilege_root_lifecycle.LifecycleState.MAINTENANCE
    assert maintenance.routing is privilege_root_lifecycle.RoutingDecision.REFUSE


def test_check_refuses_partial_malformed_symlink_and_writable_root_inputs(tmp_path: Path) -> None:
    proof = _proof(tmp_path)
    _write(tmp_path, "etc/omarchy-privilege/installed", "installed\n")

    partial = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    _write(tmp_path, "var/lib/omarchy-privilege/mode", "unexpected\n")
    malformed = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    (tmp_path / "var/lib/omarchy-privilege/mode").unlink()
    target = tmp_path / "mode-target"
    target.write_text("disabled\n", encoding="utf-8")
    (tmp_path / "var/lib/omarchy-privilege/mode").symlink_to(target)
    linked = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    (tmp_path / "var/lib/omarchy-privilege/mode").unlink()
    _write(tmp_path, "var/lib/omarchy-privilege/mode", "disabled\n")
    (tmp_path / "var/lib/omarchy-privilege").chmod(0o720)
    writable = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    assert partial.state is privilege_root_lifecycle.LifecycleState.REFUSE
    assert malformed.state is privilege_root_lifecycle.LifecycleState.REFUSE
    assert linked.state is privilege_root_lifecycle.LifecycleState.REFUSE
    assert writable.state is privilege_root_lifecycle.LifecycleState.REFUSE


def test_check_refuses_an_unsafe_missing_control_file_ancestor(tmp_path: Path) -> None:
    proof = _proof(tmp_path)
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir(mode=0o700)
    (tmp_path / "etc").symlink_to(unsafe, target_is_directory=True)

    status = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    assert status.state is privilege_root_lifecycle.LifecycleState.REFUSE


@pytest.mark.parametrize("relative", ["etc/omarchy-privilege", "var/lib/omarchy-privilege"])
def test_check_refuses_residual_lifecycle_directories_without_both_controls(
    tmp_path: Path, relative: str,
) -> None:
    proof = _proof(tmp_path)
    (tmp_path / relative).mkdir(mode=0o700, parents=True)

    status = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    assert status.state is privilege_root_lifecycle.LifecycleState.REFUSE


def test_check_refuses_an_os_error_instead_of_treating_it_as_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    proof = _proof(tmp_path)
    original_open = privilege_root_lifecycle.os.open

    def denied(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        if path == tmp_path:
            raise PermissionError("denied for test")
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(privilege_root_lifecycle.os, "open", denied)

    status = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    assert status.state is privilege_root_lifecycle.LifecycleState.REFUSE


def test_check_reads_the_opened_control_file_when_its_path_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install(tmp_path, "disabled")
    proof = _proof(tmp_path)
    mode = tmp_path / "var/lib/omarchy-privilege/mode"
    replacement = tmp_path / "replacement"
    replacement.write_text("enabled\n", encoding="utf-8")
    original_open = privilege_root_lifecycle.os.open

    def replace_after_open(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode_flags: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        descriptor = original_open(path, flags, mode_flags, dir_fd=dir_fd)
        if path == "mode":
            mode.unlink()
            mode.symlink_to(replacement)
        return descriptor

    monkeypatch.setattr(privilege_root_lifecycle.os, "open", replace_after_open)

    status = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    assert status.state is privilege_root_lifecycle.LifecycleState.DISABLED


def test_enabled_refuses_without_live_broker_and_authority_confirmation(tmp_path: Path) -> None:
    _install(tmp_path, "enabled")
    proof = _proof(tmp_path)

    absent = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)
    incomplete = privilege_root_lifecycle.check_lifecycle(
        root=tmp_path,
        proof=proof,
        confirmation=privilege_root_lifecycle.LiveAuthorityConfirmation(
            broker_active=True, authority_active=False,
        ),
    )
    confirmed = privilege_root_lifecycle.check_lifecycle(
        root=tmp_path,
        proof=proof,
        confirmation=privilege_root_lifecycle.LiveAuthorityConfirmation(
            broker_active=True, authority_active=True,
        ),
    )

    assert absent.state is privilege_root_lifecycle.LifecycleState.REFUSE
    assert incomplete.state is privilege_root_lifecycle.LifecycleState.REFUSE
    assert confirmed.state is privilege_root_lifecycle.LifecycleState.ENABLED
    assert confirmed.routing is privilege_root_lifecycle.RoutingDecision.REMOTE


def test_inspect_lifecycle_identifies_enabled_without_granting_a_route(tmp_path: Path) -> None:
    _install(tmp_path, "enabled")

    candidate = privilege_root_lifecycle.inspect_lifecycle(
        root=tmp_path, proof=_proof(tmp_path)
    )

    assert candidate.state is privilege_root_lifecycle.LifecycleState.ENABLED
    assert candidate.routing is privilege_root_lifecycle.RoutingDecision.REFUSE


def test_proof_rejects_a_different_root_or_ownership_mismatch(tmp_path: Path) -> None:
    _install(tmp_path, "disabled")

    wrong_root = privilege_root_lifecycle.RootPathProof(root=tmp_path / "other", required_uid=os.getuid())
    wrong_owner = privilege_root_lifecycle.RootPathProof(root=tmp_path, required_uid=os.getuid() + 1)

    assert (
        privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=wrong_root, confirmation=None).state
        is privilege_root_lifecycle.LifecycleState.REFUSE
    )
    assert (
        privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=wrong_owner, confirmation=None).state
        is privilege_root_lifecycle.LifecycleState.REFUSE
    )


@pytest.mark.parametrize(
    ("operation", "expected"),
    [
        (
            "maintenance",
            (
                "persist_maintenance_refusal",
                "close_scopes",
                "settle_authentication",
                "settle_outcomes",
                "remove_policy_binds",
                "restart_stock_polkit",
            ),
        ),
        (
            "disable",
            (
                "persist_maintenance_refusal",
                "close_scopes",
                "settle_authentication",
                "settle_outcomes",
                "remove_policy_binds",
                "restart_stock_polkit",
                "write_disabled_after_closure",
            ),
        ),
        (
            "rollback",
            (
                "persist_maintenance_refusal",
                "close_scopes",
                "settle_authentication",
                "settle_outcomes",
                "remove_policy_binds",
                "restart_stock_polkit",
                "write_disabled_after_closure",
                "remove_installed_marker_last",
            ),
        ),
    ],
)
def test_plans_never_mutate_and_keep_the_marker_removal_last(
    tmp_path: Path, operation: str, expected: tuple[str, ...],
) -> None:
    _install(tmp_path, "enabled")
    proof = _proof(tmp_path)
    confirmed = privilege_root_lifecycle.LiveAuthorityConfirmation(
        broker_active=True, authority_active=True,
    )
    before = {
        path.relative_to(tmp_path): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    plan = privilege_root_lifecycle.plan_lifecycle(
        operation=privilege_root_lifecycle.LifecycleOperation(operation),
        status=privilege_root_lifecycle.check_lifecycle(
            root=tmp_path, proof=proof, confirmation=confirmed,
        ),
    )

    after = {
        path.relative_to(tmp_path): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert tuple(action.value for action in plan.actions) == expected
    assert before == after


def test_planning_refuses_unconfirmed_or_closed_lifecycle_state(tmp_path: Path) -> None:
    _install(tmp_path, "enabled")
    proof = _proof(tmp_path)
    refused = privilege_root_lifecycle.check_lifecycle(root=tmp_path, proof=proof, confirmation=None)

    with pytest.raises(privilege_root_lifecycle.LifecyclePlanError, match="admitted enabled lifecycle"):
        privilege_root_lifecycle.plan_lifecycle(
            operation=privilege_root_lifecycle.LifecycleOperation.DISABLE,
            status=refused,
        )


def test_planning_refuses_an_unknown_operation(tmp_path: Path) -> None:
    _install(tmp_path, "enabled")
    proof = _proof(tmp_path)
    admitted = privilege_root_lifecycle.check_lifecycle(
        root=tmp_path,
        proof=proof,
        confirmation=privilege_root_lifecycle.LiveAuthorityConfirmation(
            broker_active=True, authority_active=True,
        ),
    )

    with pytest.raises(privilege_root_lifecycle.LifecyclePlanError, match="unsupported"):
        privilege_root_lifecycle.plan_lifecycle(operation="unknown", status=admitted)


def test_recovery_plan_settles_outcomes_before_unbinding_policy(tmp_path: Path) -> None:
    """Removing outcome settlement would permit a policy change with an unknown job result."""
    _install(tmp_path, "enabled")
    admitted = privilege_root_lifecycle.check_lifecycle(
        root=tmp_path,
        proof=_proof(tmp_path),
        confirmation=privilege_root_lifecycle.LiveAuthorityConfirmation(
            broker_active=True,
            authority_active=True,
        ),
    )

    plan = privilege_root_lifecycle.plan_lifecycle(
        operation=privilege_root_lifecycle.LifecycleOperation.RECOVER_TO_DISABLED,
        status=admitted,
    )

    assert tuple(action.value for action in plan.actions) == (
        "persist_maintenance_refusal",
        "close_scopes",
        "settle_authentication",
        "settle_outcomes",
        "remove_policy_binds",
        "restart_stock_polkit",
        "write_disabled_after_closure",
    )


def test_recovery_plan_accepts_a_valid_maintenance_control_state(tmp_path: Path) -> None:
    """Refusing maintenance would make the inputless recovery operation unusable after a crash."""
    _install(tmp_path, "maintenance")
    status = privilege_root_lifecycle.check_lifecycle(
        root=tmp_path,
        proof=_proof(tmp_path),
        confirmation=None,
    )

    plan = privilege_root_lifecycle.plan_lifecycle(
        operation=privilege_root_lifecycle.LifecycleOperation.RECOVER_TO_DISABLED,
        status=status,
    )

    assert tuple(action.value for action in plan.actions)[-1] == "write_disabled_after_closure"

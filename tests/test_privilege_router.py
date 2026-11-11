"""The wrapper keeps local auth only for proven unscoped callers."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import privilege_router
import pytest
from privilege_root_lifecycle import RootPathProof, RoutingDecision

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(slots=True)
class _Broker:
    disposition: bytes
    requests: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.requests.append(message)
        payload = self.disposition
        return b"PRPS\x01\x03" + len(payload).to_bytes(4, "big") + payload


def _install(root: Path, mode: str) -> None:
    marker = root / "etc/omarchy-privilege/installed"
    state = root / "var/lib/omarchy-privilege/mode"
    marker.parent.mkdir(parents=True, mode=0o700)
    state.parent.mkdir(parents=True, mode=0o700)
    marker.write_text("installed\n", encoding="utf-8")
    state.write_text(f"{mode}\n", encoding="utf-8")
    marker.chmod(0o600)
    state.chmod(0o600)


def test_classification_preserves_only_the_authenticated_remote_route(
    tmp_path: Path,
) -> None:
    _install(tmp_path, "enabled")
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    broker = _Broker(b"\x01" + b"r" * 16)

    selected = privilege_router.classify_scope_with_broker(tmp_path, proof, broker)

    assert selected.decision is RoutingDecision.REMOTE
    assert selected.route_id == b"r" * 16
    assert broker.requests == [b"PRPC\x01\x03"]


def test_local_classification_carries_no_remote_route(tmp_path: Path) -> None:
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    broker = _Broker(b"\x01" + b"r" * 16)

    selected = privilege_router.classify_scope_with_broker(tmp_path, proof, broker)

    assert selected.decision is RoutingDecision.LOCAL
    assert selected.route_id is None
    assert not broker.requests


def test_enabled_scope_uses_broker_classification_without_local_fallback(
    tmp_path: Path,
) -> None:
    _install(tmp_path, "enabled")
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())

    remote = _Broker(b"\x01" + b"r" * 16)
    local = _Broker(b"\x00")
    refused = _Broker(b"\x02")

    assert (
        privilege_router.classify_with_broker(tmp_path, proof, remote)
        is RoutingDecision.REMOTE
    )
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, local)
        is RoutingDecision.LOCAL
    )
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, refused)
        is RoutingDecision.REFUSE
    )
    assert remote.requests == [b"PRPC\x01\x03"]
    assert local.requests == [b"PRPC\x01\x03"]
    assert refused.requests == [b"PRPC\x01\x03"]


@pytest.fixture(autouse=True)
def _desk_cgroup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        privilege_router,
        "caller_cgroup",
        lambda: "/user.slice/user-1000.slice/session-2.scope",
    )


@dataclass(slots=True)
class _UnavailableBroker:
    def exchange(self, message: bytes) -> bytes:
        del message
        raise OSError("broker unavailable")


def test_missing_broker_keeps_desk_local_and_malformed_reply_refuses(
    tmp_path: Path,
) -> None:
    _install(tmp_path, "enabled")
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())

    assert (
        privilege_router.classify_with_broker(tmp_path, proof, _UnavailableBroker())
        is RoutingDecision.LOCAL
    )
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, _Broker(b"\x07"))
        is RoutingDecision.REFUSE
    )


def test_local_states_do_not_contact_broker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    broker = _Broker(b"\x01" + b"r" * 16)

    assert (
        privilege_router.classify_with_broker(tmp_path, proof, broker)
        is RoutingDecision.LOCAL
    )
    _install(tmp_path, "disabled")
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, broker)
        is RoutingDecision.LOCAL
    )
    (tmp_path / "var/lib/omarchy-privilege/mode").write_text(
        "maintenance\n", encoding="utf-8"
    )
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, broker)
        is RoutingDecision.LOCAL
    )
    assert broker.requests == []

    def unavailable_factory() -> _Broker:
        raise AssertionError("local mode must not construct a root broker channel")

    monkeypatch.setattr(privilege_router, "LocalBrokerChannel", unavailable_factory)
    (tmp_path / "var/lib/omarchy-privilege/mode").write_text(
        "disabled\n", encoding="utf-8"
    )
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, None)
        is RoutingDecision.LOCAL
    )


@pytest.mark.parametrize(
    "cgroup",
    [
        "/omarchy-privilege/s-0123456789abcdef0123456789abcdef",
        "/omarchy-privilege",
        "/omarchy-privilege/anything",
        None,
    ],
)
def test_managed_or_unknown_caller_never_falls_back_to_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cgroup: str | None
) -> None:
    monkeypatch.setattr(privilege_router, "caller_cgroup", lambda: cgroup)
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    _install(tmp_path, "maintenance")
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, _Broker(b"\x00"))
        is RoutingDecision.REFUSE
    )
    (tmp_path / "var/lib/omarchy-privilege/mode").write_text(
        "enabled\n", encoding="utf-8"
    )
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, _UnavailableBroker())
        is RoutingDecision.REFUSE
    )


def test_malformed_mode_still_refuses_the_desk(tmp_path: Path) -> None:
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    _install(tmp_path, "unknown")
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, _Broker(b"\x00"))
        is RoutingDecision.REFUSE
    )


@pytest.mark.parametrize(
    ("contents", "expected"),
    [
        (b"0::/user.slice/session-2.scope\n", "/user.slice/session-2.scope"),
        (b"0::/omarchy-privilege/s-ab\n", "/omarchy-privilege/s-ab"),
        (b"1:name=systemd:/x\n0::/y\n", None),
        (b"0::relative\n", None),
        (b"", None),
        (b"0::/" + b"a" * 5000 + b"\n", None),
        (b"0::/\xff\n", None),
    ],
)
def test_caller_cgroup_accepts_only_one_unified_absolute_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    contents: bytes,
    expected: str | None,
) -> None:
    monkeypatch.undo()
    source = tmp_path / "cgroup"
    source.write_bytes(contents)
    _initial_namespace(tmp_path, monkeypatch)
    monkeypatch.setattr(privilege_router, "_SELF_CGROUP", source)
    assert privilege_router.caller_cgroup() == expected


def test_unreadable_cgroup_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.undo()
    _initial_namespace(tmp_path, monkeypatch)
    monkeypatch.setattr(privilege_router, "_SELF_CGROUP", tmp_path / "missing")
    assert privilege_router.caller_cgroup() is None


def _initial_namespace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    namespace = tmp_path / "ns-cgroup"
    namespace.write_bytes(b"")
    monkeypatch.setattr(privilege_router, "_SELF_CGROUP_NAMESPACE", namespace)
    monkeypatch.setattr(
        privilege_router, "_INITIAL_CGROUP_NAMESPACE_INODE", namespace.stat().st_ino
    )


def test_private_cgroup_namespace_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """unshare --cgroup shows 0::/ inside; that must not read as a desk caller."""
    monkeypatch.undo()
    source = tmp_path / "cgroup"
    source.write_bytes(b"0::/\n")
    namespace = tmp_path / "ns-cgroup"
    namespace.write_bytes(b"")
    monkeypatch.setattr(privilege_router, "_SELF_CGROUP", source)
    monkeypatch.setattr(privilege_router, "_SELF_CGROUP_NAMESPACE", namespace)
    monkeypatch.setattr(
        privilege_router, "_INITIAL_CGROUP_NAMESPACE_INODE", namespace.stat().st_ino + 1
    )
    assert privilege_router.caller_cgroup() is None


def test_real_process_reads_its_own_cgroup() -> None:
    """On a host in the initial namespace the production reader returns a path."""
    cgroup = privilege_router.caller_cgroup()
    assert cgroup is None or cgroup.startswith("/")


@pytest.mark.parametrize(
    "cgroup", ["/", "/omarchy-privilegeX", "/omarchy-privilege-foo"]
)
def test_lookalike_cgroups_are_desk_callers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cgroup: str
) -> None:
    monkeypatch.setattr(privilege_router, "caller_cgroup", lambda: cgroup)
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    _install(tmp_path, "maintenance")
    assert (
        privilege_router.classify_with_broker(tmp_path, proof, _Broker(b"\x00"))
        is RoutingDecision.LOCAL
    )


@dataclass(slots=True)
class _ModeFlippingBroker:
    """Answers remote, but maintenance is written before the router rereads the mode."""

    root: Path

    def exchange(self, message: bytes) -> bytes:
        del message
        (self.root / "var/lib/omarchy-privilege/mode").write_text(
            "maintenance\n", encoding="utf-8"
        )
        payload = b"\x01" + b"r" * 16
        return b"PRPS\x01\x03" + len(payload).to_bytes(4, "big") + payload


@pytest.mark.parametrize(
    ("cgroup", "expected"),
    [
        ("/user.slice/session-2.scope", RoutingDecision.LOCAL),
        ("/omarchy-privilege/s-ab", RoutingDecision.REFUSE),
    ],
)
def test_maintenance_after_broker_answer_never_routes_remote(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cgroup: str,
    expected: RoutingDecision,
) -> None:
    monkeypatch.setattr(privilege_router, "caller_cgroup", lambda: cgroup)
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())
    _install(tmp_path, "enabled")
    selected = privilege_router.classify_scope_with_broker(
        tmp_path, proof, _ModeFlippingBroker(tmp_path)
    )
    assert selected.decision is expected
    assert selected.route_id is None

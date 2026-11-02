"""The wrapper keeps local auth only for proven unscoped callers."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import privilege_router
from privilege_root_lifecycle import RootPathProof, RoutingDecision

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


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


def test_missing_broker_or_malformed_reply_refuses_enabled_scope(
    tmp_path: Path,
) -> None:
    _install(tmp_path, "enabled")
    proof = RootPathProof(root=tmp_path, required_uid=os.getuid())

    @dataclass(slots=True)
    class BrokenBroker:
        def exchange(self, message: bytes) -> bytes:
            del message
            raise OSError("broker unavailable")

    assert (
        privilege_router.classify_with_broker(tmp_path, proof, BrokenBroker())
        is RoutingDecision.REFUSE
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
        is RoutingDecision.REFUSE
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

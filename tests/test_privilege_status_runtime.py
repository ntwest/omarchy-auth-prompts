"""Detached CLI recovery composes distinct pinned relays without command dispatch."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest
from privilege_cli import ParsedRequest, parse_request
from privilege_protocol import PublicKey
from privilege_requester_status_proof_wire import (
    RequesterStatusProofSuccess,
    decode_requester_status_proof_request,
    encode_requester_status_proof_response,
)
from privilege_status import (
    SignedStatusEnvelope,
    StatusChallengeEnrollment,
    StatusSignaturePurpose,
    VerifiedStatusRecord,
    decode_status_challenge,
    encode_status_challenge,
)
from privilege_status_wire import (
    StatusAnswerResponse,
    StatusIssueRequest,
    StatusIssueResponse,
    decode_status_wire_request,
    encode_status_wire_response,
)

_REQUEST = b"q" * 16
_ROUTE = b"r" * 16
_NONCE = b"n" * 32
_TARGET = PublicKey(b"target broker")
_REQUESTER = b"requester broker"


def _challenge(*, policy_generation: int = 7, requester_broker: bytes = _REQUESTER) -> bytes:
    return encode_status_challenge(
        request_id=_REQUEST,
        route_id=_ROUTE,
        target_nonce=_NONCE,
        target_boot_identity=b"b" * 32,
        policy_generation=policy_generation,
        target_broker=_TARGET.value,
        requester_broker=requester_broker,
        requester_uid=1000,
        response_deadline_ns=120_000_000_000,
    )


def _verify(
    record: bytes, signature: bytes, key: PublicKey, purpose: StatusSignaturePurpose
) -> VerifiedStatusRecord:
    if signature != b"valid fixture signature":
        raise ValueError("bad signature")
    return VerifiedStatusRecord(record, key, purpose)


@dataclass
class _Target:
    policy_generation: int = 7
    requester_broker: bytes = _REQUESTER
    calls: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.calls.append(message)
        if isinstance(decode_status_wire_request(message), StatusIssueRequest):
            return encode_status_wire_response(
                StatusIssueResponse(
                    SignedStatusEnvelope(
                        _challenge(
                            policy_generation=self.policy_generation,
                            requester_broker=self.requester_broker,
                        ),
                        b"valid fixture signature",
                    )
                )
            )
        record = (
            b"PST\1\3"
            + _REQUEST
            + _ROUTE
            + _NONCE
            + hashlib.sha256(
                _challenge(
                    policy_generation=self.policy_generation,
                    requester_broker=self.requester_broker,
                )
            ).digest()
            + b"\3"
            + (2).to_bytes(4, "big")
        )
        return encode_status_wire_response(
            StatusAnswerResponse(
                SignedStatusEnvelope(record, b"valid fixture signature")
            )
        )


@dataclass
class _Requester:
    calls: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.calls.append(message)
        request = decode_requester_status_proof_request(message)
        challenge = decode_status_challenge(request.challenge.record)
        proof = (
            b"PST\1\2"
            + _REQUEST
            + _ROUTE
            + _NONCE
            + hashlib.sha256(request.challenge.record).digest()
            + len(challenge.requester_broker).to_bytes(4, "big")
            + challenge.requester_broker
            + (1000).to_bytes(4, "big")
        )
        return encode_requester_status_proof_response(
            RequesterStatusProofSuccess(
                SignedStatusEnvelope(proof, b"requester signature")
            )
        )


@dataclass
class _RefusingRequester:
    calls: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.calls.append(message)
        raise PermissionError("native requester rejected a stale target challenge")


@pytest.mark.parametrize("generation", [7, 8])
def test_status_uses_root_generation_and_preserves_authenticated_nonzero_exit(
    generation: int,
) -> None:
    from privilege_status_runtime import DetachedStatusRuntime, StatusRuntimeContext

    target = _Target()
    requester = _Requester()

    @dataclass
    class Resolver:
        def resolve(self, request: ParsedRequest) -> StatusRuntimeContext:
            assert request.operation == "status"
            return StatusRuntimeContext(
                StatusChallengeEnrollment(
                    _TARGET, _ROUTE, _REQUESTER, 1000, generation
                ),
                target,
                requester,
            )

    runtime = DetachedStatusRuntime(resolver=Resolver(), native_verify=_verify)
    response = runtime.request(
        parse_request(("status", "--on", "main", "--request", _REQUEST.hex()))
    )

    assert response.exit_status == (2 if generation == 7 else 74)
    assert len(target.calls) == (2 if generation == 7 else 1)
    assert len(requester.calls) == (1 if generation == 7 else 0)
    assert ("exited 2" if generation == 7 else "unknown") in (response.message or "")


def test_self_requesting_status_uses_a_verified_target_generation() -> None:
    """A seat at generation three recovers a target's current generation two status."""
    from privilege_status_runtime import DetachedStatusRuntime, StatusRuntimeContext

    target = _Target(policy_generation=2, requester_broker=_TARGET.value)
    requester = _Requester()

    @dataclass
    class Resolver:
        def resolve(self, request: ParsedRequest) -> StatusRuntimeContext:
            assert request.operation == "status"
            return StatusRuntimeContext(
                StatusChallengeEnrollment(_TARGET, _ROUTE, _TARGET.value, 1000, None),
                target,
                requester,
            )

    response = DetachedStatusRuntime(resolver=Resolver(), native_verify=_verify).request(
        parse_request(("status", "--on", "main", "--request", _REQUEST.hex()))
    )

    assert response.exit_status == 2
    assert len(target.calls) == 2
    assert len(requester.calls) == 1


def test_self_requesting_status_refuses_when_native_requester_rejects_challenge() -> None:
    """Delegated target generation never bypasses the live native requester proof."""
    from privilege_status_runtime import DetachedStatusRuntime, StatusRuntimeContext

    target = _Target(policy_generation=2, requester_broker=_TARGET.value)
    requester = _RefusingRequester()

    @dataclass
    class Resolver:
        def resolve(self, request: ParsedRequest) -> StatusRuntimeContext:
            assert request.operation == "status"
            return StatusRuntimeContext(
                StatusChallengeEnrollment(_TARGET, _ROUTE, _TARGET.value, 1000, None),
                target,
                requester,
            )

    response = DetachedStatusRuntime(resolver=Resolver(), native_verify=_verify).request(
        parse_request(("status", "--on", "main", "--request", _REQUEST.hex()))
    )

    assert response.exit_status == 74
    assert len(target.calls) == 1
    assert len(requester.calls) == 1


def test_missing_status_transport_is_unknown_without_implicit_authentication() -> None:
    from privilege_status_runtime import DetachedStatusRuntime, StatusRuntimeContext

    calls: list[str] = []

    @dataclass
    class Resolver:
        def resolve(self, request: ParsedRequest) -> StatusRuntimeContext:
            del request
            calls.append("resolve")
            raise ValueError("no checked master")

    runtime = DetachedStatusRuntime(resolver=Resolver(), native_verify=_verify)
    response = runtime.request(
        parse_request(("status", "--on", "main", "--request", _REQUEST.hex()))
    )

    assert response.exit_status == 74
    assert "unknown" in (response.message or "")
    assert calls == ["resolve"]


def test_production_resolver_requires_existing_masters_and_distinct_relay_instances(
    tmp_path: Path,
) -> None:
    import json
    import os
    import time

    from privilege_connection import ConnectionStatus
    from privilege_enrollment import SelectedRoute, load_root_owned
    from privilege_enrollment_builder import render_enrollment
    from privilege_ssh import PrivilegeSshLease, PrivilegeSshPaths, ProcessEntry
    from privilege_status_runtime import ProductionStatusResolver
    from test_privilege_enrollment_builder import enrollment_request

    path = tmp_path / "enrollment.json"
    rendered = enrollment_request()
    rendered = replace(rendered, profile=replace(rendered.profile, generation=3))
    path.write_bytes(render_enrollment(rendered).public_enrollment.contents)
    path.chmod(0o600)
    enrollment = load_root_owned(path, owner_uid=os.getuid())
    calls: list[str] = []
    relays: list[_Target] = []

    @dataclass
    class Provider:
        selected: SelectedRoute

        def status(self) -> ConnectionStatus:
            calls.append("status")
            lease = PrivilegeSshLease(
                PrivilegeSshPaths.for_runtime(Path("/fixture/ssh")),
                self.selected.host,
                time.monotonic() + 30,
                ProcessEntry(123, 456, 1000),
                1,
                2,
            )
            return ConnectionStatus("connected", 30, lease)

        def ensure(self) -> None:
            raise AssertionError("status must never authenticate or renew")

    def exchange(selected: SelectedRoute, lease: PrivilegeSshLease) -> _Target:
        assert selected.host == lease.host
        relay = _Target()
        relays.append(relay)
        return relay

    resolver = ProductionStatusResolver(
        enrollment_loader=lambda: enrollment,
        provider_factory=Provider,
        exchange_factory=exchange,
    )
    context = resolver.resolve(
        parse_request(("status", "--on", "main", "--request", _REQUEST.hex()))
    )
    assert context.enrollment.policy_generation is None
    assert context.target_relay is not context.requester_relay
    assert len(relays) == len(calls) == 2
    assert all(not relay.calls for relay in relays)

    document = json.loads(path.read_bytes())
    document["version"] = 2
    del document["policy_generation"]
    path.write_text(json.dumps(document), encoding="utf-8")
    legacy = load_root_owned(path, owner_uid=os.getuid())
    calls.clear()
    resolver = ProductionStatusResolver(
        enrollment_loader=lambda: legacy,
        provider_factory=Provider,
        exchange_factory=exchange,
    )
    with pytest.raises(ValueError, match="generation"):
        resolver.resolve(
            parse_request(("status", "--on", "main", "--request", _REQUEST.hex()))
        )
    assert not calls

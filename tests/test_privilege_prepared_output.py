"""Output must attach before approval and retain exact verified control facts."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

import pytest
from privilege_entry_contracts import ExecutionOutputBinding, OutputCompletion
from privilege_prepared_output import (
    PreparedOutputObserver,
    PreparedOutputSessionFactory,
)
from privilege_requester_proof_client import RequesterProofClient, RequesterProofRoute
from privilege_requester_proof_wire import invocation_digest
from privilege_run_session import RunSessionUnknownOutcome
from test_privilege_entry_runtime import (
    checked_command_scope_fixture,
    command_route_fixture,
)
from test_privilege_run_session import (
    REQUEST_ID,
    REQUESTER_BROKER,
    REQUESTER_IDENTITY,
    ROUTE_ID,
    TARGET_BROKER,
    TARGET_IDENTITY,
    TARGET_NONCE,
    RelayFixture,
    SeatFixture,
    VerifierFixture,
    invocation_fixture,
    run_session_fixture,
)

if TYPE_CHECKING:
    from pathlib import Path

    from privilege_entry_contracts import ByteSink, CheckedCommandScope
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )
    from privilege_transport import PrivateRoutePlan


@dataclass
class _Sink:
    def write(self, data: bytes) -> int:
        return len(data)


@dataclass
class _Context:
    """A fixture receipt; it grants no native authority."""


@dataclass
class _Pump:
    events: list[str]
    finishes: int = 0
    completion: OutputCompletion = field(
        default_factory=lambda: OutputCompletion(True, None)
    )

    def finished(self, *, result: SignedTargetExecutionResult) -> OutputCompletion:
        del result
        self.events.append("output-finished")
        self.finishes += 1
        return self.completion

    def close(self) -> None:
        self.events.append("pump-close")


@dataclass
class _Capability:
    events: list[str]
    pump: _Pump
    failure: str | None = None
    substitute: str | None = None

    def preflight(self, *, plan: PrivateRoutePlan) -> None:
        del plan

    def bind_prepared(
        self,
        *,
        scope: CheckedCommandScope,
        challenge: SignedTargetChallenge,
        invocation_digest: bytes,
    ) -> ExecutionOutputBinding:
        self.events.append("output-bind")
        assert scope.route_id == ROUTE_ID
        if self.failure == "bind":
            raise RuntimeError("native attachment rejected")
        binding = ExecutionOutputBinding(
            request_id=REQUEST_ID,
            route_id=ROUTE_ID,
            invocation_digest=invocation_digest,
            target_preflight_nonce=TARGET_NONCE,
            challenge_digest=hashlib.sha256(challenge.frame).digest(),
            verified_root_context=_Context(),
        )
        if self.substitute is not None:
            length = 16 if self.substitute in {"request_id", "route_id"} else 32
            binding = replace(binding, **{self.substitute: b"z" * length})
        return binding

    def start(
        self,
        *,
        binding: ExecutionOutputBinding,
        stdout: ByteSink,
        stderr: ByteSink,
        deadline_monotonic: float,
    ) -> _Pump:
        del binding, stdout, stderr
        assert deadline_monotonic == 10.0
        self.events.append("output-start")
        if self.failure == "start":
            raise RuntimeError("native stream rejected")
        return self.pump


def _observer(
    tmp_path: Path, *, failure: str | None = None, substitute: str | None = None
) -> tuple[PreparedOutputObserver, _Capability]:
    events: list[str] = []
    capability = _Capability(events, _Pump(events), failure, substitute)
    scope = checked_command_scope_fixture(
        replace(command_route_fixture(), route_id=ROUTE_ID), tmp_path
    )
    observer = PreparedOutputObserver(
        scope=scope,
        capability=capability,
        stdout=_Sink(),
        stderr=_Sink(),
        deadline_monotonic=10.0,
    )
    return observer, capability


def test_output_starts_before_seat_and_binding_comes_from_preparation(
    tmp_path: Path,
) -> None:
    observer, capability = _observer(tmp_path)
    session, relay, events = run_session_fixture(prepared_observer=observer)
    capability.events = events
    capability.pump.events = events
    result = session.run(request_id=REQUEST_ID, invocation=invocation_fixture())
    assert (
        events.index("prepare")
        < events.index("output-bind")
        < events.index("output-start")
        < events.index("seat-open")
    )
    expected = observer.expected_binding(request_id=REQUEST_ID)
    assert expected.request_id == REQUEST_ID
    assert expected.route_id == ROUTE_ID
    assert expected.target_preflight_nonce == TARGET_NONCE
    assert relay.latest_challenge is not None
    assert (
        expected.challenge_digest
        == hashlib.sha256(relay.latest_challenge.frame).digest()
    )
    assert observer.completion(
        request_id=REQUEST_ID, result=result
    ) == OutputCompletion(True, None)
    observer.completion(request_id=REQUEST_ID, result=result)
    assert capability.pump.finishes == 1
    observer.close()
    observer.close()
    assert events.count("pump-close") == 1


@pytest.mark.parametrize("failure", ["bind", "start"])
def test_native_attachment_rejection_prevents_all_approval(
    tmp_path: Path, failure: str
) -> None:
    observer, capability = _observer(tmp_path, failure=failure)
    session, _relay, events = run_session_fixture(prepared_observer=observer)
    capability.events = events
    with pytest.raises(RunSessionUnknownOutcome):
        session.run(request_id=REQUEST_ID, invocation=invocation_fixture())
    assert "seat-open" not in events
    assert "seat" not in events
    assert "approve" not in events
    observer.close()


@pytest.mark.parametrize(
    "field_name",
    [
        "request_id",
        "route_id",
        "invocation_digest",
        "target_preflight_nonce",
        "challenge_digest",
    ],
)
def test_substituted_native_correlation_never_starts_output(
    tmp_path: Path, field_name: str
) -> None:
    observer, capability = _observer(tmp_path, substitute=field_name)
    session, _relay, events = run_session_fixture(prepared_observer=observer)
    capability.events = events
    with pytest.raises(RunSessionUnknownOutcome):
        session.run(request_id=REQUEST_ID, invocation=invocation_fixture())
    assert "output-start" not in events
    assert "seat-open" not in events


def test_duplicate_and_noncanonical_preparation_refuse(tmp_path: Path) -> None:
    observer, _capability = _observer(tmp_path)
    session, relay, _events = run_session_fixture(prepared_observer=observer)
    session.run(request_id=REQUEST_ID, invocation=invocation_fixture())
    assert relay.latest_challenge is not None
    with pytest.raises(ValueError):
        observer.prepared(
            challenge=relay.latest_challenge,
            invocation_digest=invocation_digest(invocation_fixture()),
        )
    other, _capability = _observer(tmp_path)
    with pytest.raises(ValueError):
        other.prepared(
            challenge=replace(relay.latest_challenge, frame=b"substituted"),
            invocation_digest=invocation_digest(invocation_fixture()),
        )


def test_wrong_terminal_binding_cannot_drain_output(tmp_path: Path) -> None:
    observer, capability = _observer(tmp_path)
    session, _relay, _events = run_session_fixture(prepared_observer=observer)
    result = session.run(request_id=REQUEST_ID, invocation=invocation_fixture())
    foreign = replace(
        result,
        state=replace(
            result.state,
            outcome=replace(result.state.outcome, target_preflight_nonce=b"z" * 32),
        ),
    )
    with pytest.raises(ValueError):
        observer.completion(request_id=REQUEST_ID, result=foreign)
    assert capability.pump.finishes == 0


def test_session_factory_injects_output_before_hardware_approval(
    tmp_path: Path,
) -> None:
    observer, capability = _observer(tmp_path)
    events: list[str] = []
    relay = RelayFixture(events=events, digest=invocation_digest(invocation_fixture()))
    capability.events = events
    capability.pump.events = events
    factory = PreparedOutputSessionFactory(observer=observer)
    session = factory(
        relay_channel=relay,
        route_id=ROUTE_ID,
        target_identity=TARGET_IDENTITY,
        requester_identity=REQUESTER_IDENTITY,
        target_broker_pin=TARGET_BROKER,
        target_verifier=VerifierFixture(),
        requester_proofs=RequesterProofClient(
            route=RequesterProofRoute(
                route_id=ROUTE_ID, requester_broker=REQUESTER_BROKER
            ),
            channel=relay,
        ),
        seat=SeatFixture(events),
        deadline_monotonic=10.0,
        clock=lambda: 0.0,
    )
    result = session.run(request_id=REQUEST_ID, invocation=invocation_fixture())
    assert result.state.outcome.code == 0
    assert (
        events.index("output-start")
        < events.index("seat-open")
        < events.index("approve")
    )
    assert observer.completion(request_id=REQUEST_ID, result=result).output_complete
    observer.close()
    assert events[-2:] == ["output-finished", "pump-close"]

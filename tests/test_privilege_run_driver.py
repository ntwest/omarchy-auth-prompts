"""The run driver must preserve one checked route through cleanup."""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_run_driver
import pytest
from privilege_enrollment import KeyEnrollment, MachineEnrollment, SelectedRoute
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_protocol import Invocation, PublicKey
from privilege_requester_proof_wire import (
    RequesterProofRequest,
    RequesterProofSuccess,
    encode_origin_record,
    encode_requester_proof_request,
    encode_requester_proof_response,
    invocation_digest,
)
from privilege_run_driver import PrivilegeRunDriver, PrivilegeRunDriverError
from privilege_run_session import RunSessionUnknownOutcome
from privilege_ssh import (
    HostEnrollment,
    LocalRuntimeInspector,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
)
from privilege_target_exchange import (
    SignedTargetExecutionResult,
    TargetExchangeOperation,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_origin_relay_client import OriginRelayChannel
    from privilege_run_session import (
        RequesterProofSession,
        SeatApprovalOperation,
        SeatApprovalSession,
    )
    from privilege_ssh import RuntimeInspector, SshRunner
    from privilege_target_client import (
        TargetExchangeClient,
        TargetExchangeSignatureVerifier,
    )
    from privilege_target_exchange import SignedTargetChallenge


ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
REQUESTER_BROKER = PublicKey(b"r" * 51)
TARGET_BROKER = PublicKey(b"t" * 51)


def _security_key_public(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    return (
        f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}",
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("="),
    )


def _selected_route() -> SelectedRoute:
    public_key, fingerprint = _security_key_public(6)
    host = HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_0406"),
        identity_public_key=public_key,
        identity_fingerprint=fingerprint,
    )
    return SelectedRoute(
        requester=MachineEnrollment("main", "Main", REQUESTER_BROKER),
        target=MachineEnrollment("basement", "Basement", TARGET_BROKER),
        seat=MachineEnrollment("laptop", "Laptop", PublicKey(b"s" * 51)),
        key=KeyEnrollment(fingerprint, "0406", public_key),
        host=host,
        route_id=ROUTE_ID,
    )


def _lease(tmp_path: Path) -> PrivilegeSshLease:
    lease = PrivilegeSshLease.open(
        paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
        host=_selected_route().host,
        now=10.0,
        lifetime_seconds=120,
    )
    return replace(
        lease,
        owner=ProcessEntry(pid=123, start_time=456, uid=1_000),
        control_device=22,
        control_inode=33,
    )


def _result() -> SignedTargetExecutionResult:
    state = TargetExecutionResult(
        operation=TargetExchangeOperation.APPROVE,
        outcome=TargetExecutionOutcome(
            request_id=REQUEST_ID,
            route_id=ROUTE_ID,
            target_preflight_nonce=bytes(32),
            challenge_digest=bytes(32),
            kind=TargetOutcomeKind.COMMITTED,
        ),
    )
    return SignedTargetExecutionResult(
        state=state,
        record=b"result",
        signature=b"signature",
        signer=TARGET_BROKER,
    )


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id",),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"environment-policy-v1",
        output_machine=REQUESTER_BROKER.value,
        output_uid=1_000,
    )


def _notice(invocation: Invocation) -> OriginRelayPreflightSuccess:
    return OriginRelayPreflightSuccess(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        target_nonce=b"n" * 32,
        target_boot_identity=b"b" * 32,
        policy_generation=7,
        invocation_digest=invocation_digest(invocation),
    )


def _requester_proof_response(
    invocation: Invocation, *, requester_broker: PublicKey = REQUESTER_BROKER
) -> bytes:
    notice = _notice(invocation)
    proof = OriginProof(
        route_id=ROUTE_ID,
        request_id=REQUEST_ID,
        target_preflight_nonce=notice.target_nonce,
        caller_uid=1_000,
        caller_pid=77,
        caller_start_identity=88,
        invocation_digest=notice.invocation_digest,
        requester_broker=requester_broker,
    )
    return encode_requester_proof_response(
        RequesterProofSuccess(
            proof=proof,
            sidecar=OriginProofSidecar(
                record=encode_origin_record(proof), signature=b"origin-signature"
            ),
        )
    )


@dataclass(slots=True)
class _Relay:
    plan: PrivateRoutePlan
    lease: PrivilegeSshLease
    requester_proof_response: bytes | None = None
    exchanges: list[bytes] = field(default_factory=list)
    closed: bool = False
    close_failure: OSError | None = None

    def exchange(self, request: bytes) -> bytes:
        self.exchanges.append(request)
        if self.requester_proof_response is None:
            raise AssertionError(f"unexpected remote exchange: {request!r}")
        return self.requester_proof_response

    def close(self) -> None:
        self.closed = True
        if self.close_failure is not None:
            raise self.close_failure


@dataclass(slots=True)
class _Runner:
    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        del argv, environment
        raise AssertionError("fixture relay factory must not start SSH")


@dataclass(slots=True)
class _RelayFactory:
    relay: _Relay
    calls: int = 0
    plan: PrivateRoutePlan | None = None
    lease: PrivilegeSshLease | None = None
    ssh: str | None = None
    clock: Callable[[], float] | None = None
    uid: int | None = None
    inspector: RuntimeInspector | None = None
    runner: SshRunner | None = None
    environment: Mapping[str, str] | None = None

    def __call__(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        ssh: str,
        clock: Callable[[], float],
        uid: int,
        inspector: RuntimeInspector,
        runner: SshRunner,
        environment: Mapping[str, str],
    ) -> _Relay:
        self.calls += 1
        self.plan = plan
        self.lease = lease
        self.ssh = ssh
        self.clock = clock
        self.uid = uid
        self.inspector = inspector
        self.runner = runner
        self.environment = environment
        return self.relay


@dataclass(slots=True)
class _RequesterBroker:
    response: bytes | None = None
    exchanges: list[bytes] = field(default_factory=list)

    def exchange(self, request: bytes) -> bytes:
        self.exchanges.append(request)
        if self.response is None:
            raise AssertionError("the fixture session does not request a proof")
        return self.response


@dataclass(slots=True)
class _Seat:
    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: TargetExchangeClient,
    ) -> SeatApprovalOperation:
        del challenge, origin, target
        raise AssertionError("the fixture session does not request approval")


@dataclass(slots=True)
class _Session:
    result: SignedTargetExecutionResult
    failure: BaseException | None = None
    submit_proof: bool = False
    requester_proofs: RequesterProofSession | None = None
    calls: int = 0

    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        self.calls += 1
        assert request_id == REQUEST_ID
        assert invocation == _invocation()
        if self.failure is not None:
            raise self.failure
        if self.submit_proof:
            assert self.requester_proofs is not None
            self.requester_proofs.submit(
                notice=_notice(invocation), invocation=invocation
            )
        return self.result


@dataclass(slots=True)
class _SessionFactory:
    session: _Session
    calls: int = 0
    relay: OriginRelayChannel | None = None
    route_id: bytes | None = None
    target_identity: bytes | None = None
    requester_identity: bytes | None = None
    target_broker: PublicKey | None = None
    requester_proofs: RequesterProofSession | None = None
    deadline_monotonic: float | None = None
    clock: Callable[[], float] | None = None

    def __call__(
        self,
        *,
        relay_channel: OriginRelayChannel,
        route_id: bytes,
        target_identity: bytes,
        requester_identity: bytes,
        target_broker_pin: PublicKey,
        target_verifier: TargetExchangeSignatureVerifier,
        requester_proofs: RequesterProofSession,
        seat: SeatApprovalSession,
        deadline_monotonic: float,
        clock: Callable[[], float],
    ) -> _Session:
        del target_verifier, seat
        self.calls += 1
        self.relay = relay_channel
        self.route_id = route_id
        self.target_identity = target_identity
        self.requester_identity = requester_identity
        self.target_broker = target_broker_pin
        self.requester_proofs = requester_proofs
        self.deadline_monotonic = deadline_monotonic
        self.clock = clock
        self.session.requester_proofs = requester_proofs
        return self.session


def _driver(
    tmp_path: Path, *, session: _Session | None = None, lease_is_bound: bool = True
) -> tuple[PrivilegeRunDriver, _Relay, _SessionFactory, _RelayFactory]:
    selected = _selected_route()
    lease = _lease(tmp_path)
    if not lease_is_bound:
        lease = replace(lease, owner=None)
    relay = _Relay(plan=PrivateRoutePlan.from_selected_route(selected), lease=lease)
    relay_factory = _RelayFactory(relay)
    factory = _SessionFactory(
        session=_Session(_result()) if session is None else session
    )
    return (
        PrivilegeRunDriver(
            selected_route=selected,
            lease=lease,
            ssh="/usr/bin/ssh",
            clock=lambda: 10.0,
            uid=1_000,
            inspector=LocalRuntimeInspector(),
            runner=_Runner(),
            environment={"LANG": "C"},
            requester_broker=_RequesterBroker(),
            seat=_Seat(),
            session_factory=factory,
            relay_factory=relay_factory,
        ),
        relay,
        factory,
        relay_factory,
    )


def _unbrokered_driver(
    *,
    selected: SelectedRoute,
    lease: PrivilegeSshLease,
    relay: _Relay,
    session: _Session,
) -> tuple[PrivilegeRunDriver, _SessionFactory]:
    factory = _SessionFactory(session=session)
    return (
        PrivilegeRunDriver(
            selected_route=selected,
            lease=lease,
            ssh="/usr/bin/ssh",
            clock=lambda: 10.0,
            uid=1_000,
            inspector=LocalRuntimeInspector(),
            runner=_Runner(),
            environment={"LANG": "C"},
            seat=_Seat(),
            session_factory=factory,
            relay_factory=_RelayFactory(relay),
        ),
        factory,
    )


def test_driver_binds_the_selected_route_and_closes_the_relay(tmp_path: Path) -> None:
    driver, relay, factory, relay_factory = _driver(tmp_path)

    assert driver.run(request_id=REQUEST_ID, invocation=_invocation()) == _result()
    assert relay.closed
    assert factory.calls == 1
    assert factory.relay is relay
    assert factory.route_id == ROUTE_ID
    assert factory.target_identity == b"basement"
    assert factory.requester_identity == b"main"
    assert factory.target_broker == TARGET_BROKER
    assert factory.requester_proofs is not None
    assert factory.deadline_monotonic == relay.lease.deadline_monotonic
    assert factory.clock is relay_factory.clock
    assert relay_factory.calls == 1
    assert relay_factory.plan == relay.plan
    assert relay_factory.lease == relay.lease
    assert relay_factory.ssh == "/usr/bin/ssh"
    assert relay_factory.uid == 1_000
    assert relay_factory.environment == {"LANG": "C"}


def test_direct_route_uses_the_same_target_relay_for_requester_proof(
    tmp_path: Path,
) -> None:
    selected = _selected_route()
    selected = replace(selected, requester=selected.target)
    lease = _lease(tmp_path)
    relay = _Relay(
        plan=PrivateRoutePlan.from_selected_route(selected),
        lease=lease,
        requester_proof_response=_requester_proof_response(
            _invocation(), requester_broker=TARGET_BROKER
        ),
    )
    driver, factory = _unbrokered_driver(
        selected=selected,
        lease=lease,
        relay=relay,
        session=_Session(_result(), submit_proof=True),
    )

    assert driver.run(request_id=REQUEST_ID, invocation=_invocation()) == _result()

    assert relay.exchanges == [
        encode_requester_proof_request(
            RequesterProofRequest(notice=_notice(_invocation()), invocation=_invocation())
        )
    ]
    assert factory.requester_proofs is not None


def test_onward_route_without_an_injected_broker_keeps_local_requester_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    selected = _selected_route()
    lease = _lease(tmp_path)
    relay = _Relay(plan=PrivateRoutePlan.from_selected_route(selected), lease=lease)
    local = _RequesterBroker(response=_requester_proof_response(_invocation()))
    monkeypatch.setattr(
        privilege_run_driver, "_LocalRequesterProofChannel", lambda: local
    )
    driver, _factory = _unbrokered_driver(
        selected=selected,
        lease=lease,
        relay=relay,
        session=_Session(_result(), submit_proof=True),
    )

    assert driver.run(request_id=REQUEST_ID, invocation=_invocation()) == _result()

    assert relay.exchanges == []
    assert local.exchanges == [
        encode_requester_proof_request(
            RequesterProofRequest(notice=_notice(_invocation()), invocation=_invocation())
        )
    ]


def test_driver_refuses_an_unbound_lease_before_constructing_a_session(
    tmp_path: Path,
) -> None:
    driver, relay, factory, relay_factory = _driver(tmp_path, lease_is_bound=False)

    with pytest.raises(PrivilegeRunDriverError, match="not bound"):
        driver.run(request_id=REQUEST_ID, invocation=_invocation())

    assert not relay.closed
    assert factory.calls == 0
    assert relay_factory.calls == 0


def test_driver_refuses_a_relay_for_a_different_checked_lease(tmp_path: Path) -> None:
    driver, relay, factory, relay_factory = _driver(tmp_path)
    relay.lease = replace(relay.lease, control_inode=34)

    with pytest.raises(PrivilegeRunDriverError, match="does not match"):
        driver.run(request_id=REQUEST_ID, invocation=_invocation())

    assert relay.closed
    assert factory.calls == 0
    assert relay_factory.calls == 1


def test_driver_preserves_unknown_outcome_without_retrying_and_closes(
    tmp_path: Path,
) -> None:
    failure = RunSessionUnknownOutcome(
        "target approval ended without a final signed result"
    )
    driver, relay, factory, relay_factory = _driver(
        tmp_path, session=_Session(_result(), failure=failure)
    )

    with pytest.raises(RunSessionUnknownOutcome, match="without a final"):
        driver.run(request_id=REQUEST_ID, invocation=_invocation())

    assert relay.closed
    assert factory.calls == 1
    assert factory.session.calls == 1
    assert relay_factory.calls == 1


def test_driver_keeps_a_signed_result_when_relay_cleanup_fails(tmp_path: Path) -> None:
    driver, relay, _factory, relay_factory = _driver(tmp_path)
    relay.close_failure = OSError("relay teardown failed")

    assert driver.run(request_id=REQUEST_ID, invocation=_invocation()) == _result()
    assert relay.closed
    assert relay_factory.calls == 1


def test_driver_keeps_an_existing_unknown_outcome_when_cleanup_fails(
    tmp_path: Path,
) -> None:
    failure = RunSessionUnknownOutcome("target result was lost")
    driver, relay, factory, _relay_factory = _driver(
        tmp_path, session=_Session(_result(), failure=failure)
    )
    relay.close_failure = OSError("relay teardown failed")

    with pytest.raises(RunSessionUnknownOutcome) as captured:
        driver.run(request_id=REQUEST_ID, invocation=_invocation())

    assert captured.value is failure
    assert relay.closed
    assert factory.session.calls == 1


def test_driver_classifies_cleanup_failure_without_a_result_as_unknown(
    tmp_path: Path,
) -> None:
    driver, relay, _factory, _relay_factory = _driver(
        tmp_path,
        session=_Session(_result(), failure=ValueError("relay exchange failed")),
    )
    relay.close_failure = OSError("relay teardown failed")

    with pytest.raises(RunSessionUnknownOutcome, match="without a final") as captured:
        driver.run(request_id=REQUEST_ID, invocation=_invocation())

    assert isinstance(captured.value.__cause__, OSError)
    assert relay.closed


def test_driver_keeps_keyboard_interrupt_when_relay_cleanup_fails(
    tmp_path: Path,
) -> None:
    failure = KeyboardInterrupt()
    driver, relay, factory, _relay_factory = _driver(
        tmp_path, session=_Session(_result(), failure=failure)
    )
    relay.close_failure = OSError("relay teardown failed")

    with pytest.raises(KeyboardInterrupt) as captured:
        driver.run(request_id=REQUEST_ID, invocation=_invocation())

    assert captured.value is failure
    assert relay.closed
    assert factory.session.calls == 1

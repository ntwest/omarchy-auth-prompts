"""Tests for the single-use direct queued controller preparation client."""

from __future__ import annotations

import hashlib
import inspect
from dataclasses import dataclass, field, replace

import pytest
from privilege_direct_queued_controller import (
    DirectQueuedControllerClient,
    DirectQueuedControllerEmptyQueue,
    DirectQueuedControllerRoute,
    DirectQueuedControllerUnknownOutcome,
)
from privilege_direct_queued_wire import (
    DirectQueuedRefusal,
    PreparedCommandBinding,
    QueuedCommandDispatch,
    QueuedCommandMode,
    QueuedOriginProofSuccess,
    ReadQueuedDispatchRequest,
    decode_direct_queued_prepare_bind_request,
    decode_queued_origin_proof_request,
    decode_read_queued_dispatch_request,
    encode_direct_queued_prepare_bind_reply,
    encode_queued_origin_proof_reply,
    encode_read_queued_dispatch_reply,
)
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_relay_client import OriginRelayRefused as PublicOriginRelayRefused
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_origin_wire import (
    OriginRelayActivateSuccess,
    OriginRelayErrorCode,
    OriginRelayOperation,
    OriginRelayPreflightRequest,
    OriginRelayRefusal,
    decode_origin_relay_request,
    encode_origin_relay_response,
)
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_queued_requester_wire import (
    QueryQueuedCommandRequest,
    QueuedCommandPhase,
    QueuedCommandReadiness,
    encode_queued_readiness_reply,
    encode_queued_readiness_request,
)
from privilege_requester_proof_wire import (
    encode_invocation_record,
    encode_origin_record,
)
from privilege_route_client import BrokerErrorCode
from privilege_target_client import (
    TargetExchangeClient,
    TargetExchangeRefused,
    TargetExchangeRoute,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    TargetExchangeError,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExchangeRefusal,
    TargetPrepareRequest,
    TargetPrepareSuccess,
    decode_target_exchange_request,
    encode_target_exchange_response,
)


@dataclass(slots=True)
class _Channel:
    responses: list[bytes]
    sent: list[bytes] = field(default_factory=list)
    interruption: BaseException | None = None

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(request)
        if self.interruption is not None:
            interruption = self.interruption
            self.interruption = None
            raise interruption
        if not self.responses:
            raise AssertionError("unexpected controller exchange")
        return self.responses.pop(0)


@dataclass(slots=True)
class _Verifier:
    accepts: bool = True

    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value, broker_pin, route_id, request_id
        return self.accepts

    def verify_result(self, value: object, **kwargs: object) -> bool:
        del value, kwargs
        return False


@dataclass(frozen=True, slots=True)
class _Fixture:
    route: DirectQueuedControllerRoute
    dispatch: QueuedCommandDispatch
    notice: OriginRelayPreflightSuccess
    challenge: SignedTargetChallenge


def _fixture() -> _Fixture:
    route_id = bytes(range(1, 17))
    request_id = bytes(range(21, 37))
    nonce = bytes(range(41, 73))
    invocation = Invocation(
        argv=(b"/usr/bin/true",),
        executable_path=b"/usr/bin/true",
        executable_identity=b"device:inode:mode",
        working_directory=b"/",
        environment_policy=b"environment-v1",
        output_machine=b"requester-broker",
        output_uid=1_000,
    )
    canonical_invocation = encode_invocation_record(invocation)
    invocation_digest = hashlib.sha256(canonical_invocation).digest()
    requester_pin = PublicKey(b"requester-broker")
    target_pin = PublicKey(b"target-broker")
    proof = OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=nonce,
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=invocation_digest,
        requester_broker=requester_pin,
    )
    record = encode_origin_record(proof)
    signature = b"origin-signature"
    challenge_value = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=request_id,
        target_preflight_nonce=nonce,
        broker_boot_identity=b"b" * 32,
        policy_generation=7,
        route_id=route_id,
        approval_deadline_ns=120_000_000_000,
        requester=b"requester-machine",
        target=b"target-machine",
        seat=b"seat-machine",
        attested_original_caller_uid=proof.caller_uid,
        attested_original_caller_pid=proof.caller_pid,
        attested_original_caller_start_identity=proof.caller_start_identity,
        execution_uid=0,
        selected_key=b"SHA256:0406",
        administrator_policy=b"administrator-policy-v1",
        origin_proof_binding=origin_proof_binding_digest(record, signature),
        invocation=invocation,
    )
    challenge = SignedTargetChallenge(
        challenge=challenge_value,
        frame=encode_challenge_v2(challenge_value),
        signature=b"target-signature",
        signer=target_pin,
        origin_record=record,
        origin_signature=signature,
        origin_signer=requester_pin,
    )
    target = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=route_id,
            target_identity=b"target-machine",
            requester_identity=b"requester-machine",
            target_broker_pin=target_pin,
        ),
        channel=_Channel([]),
        verifier=_Verifier(),
    )
    return _Fixture(
        route=DirectQueuedControllerRoute(
            route_id=route_id,
            requester_broker_pin=requester_pin,
            target_broker_pin=target_pin,
            target=target,
        ),
        dispatch=QueuedCommandDispatch(
            request_id=request_id,
            ticket=b"t" * 32,
            route_id=route_id,
            invocation=invocation,
            canonical_invocation=canonical_invocation,
            invocation_digest=invocation_digest,
            target_broker_pin=target_pin.value,
            requester_broker_pin=requester_pin.value,
            mode=QueuedCommandMode.direct,
            remaining_lifetime_ns=1,
        ),
        notice=OriginRelayPreflightSuccess(
            request_id=request_id,
            route_id=route_id,
            target_nonce=nonce,
            target_boot_identity=b"b" * 32,
            policy_generation=7,
            invocation_digest=invocation_digest,
        ),
        challenge=challenge,
    )


def _controller(
    fixture: _Fixture, channel: _Channel, *, verifier_accepts: bool = True
) -> DirectQueuedControllerClient:
    target = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=fixture.route.route_id,
            target_identity=b"target-machine",
            requester_identity=b"requester-machine",
            target_broker_pin=fixture.route.target_broker_pin,
        ),
        channel=channel,
        verifier=_Verifier(accepts=verifier_accepts),
    )
    route = DirectQueuedControllerRoute(
        route_id=fixture.route.route_id,
        requester_broker_pin=fixture.route.requester_broker_pin,
        target_broker_pin=fixture.route.target_broker_pin,
        target=target,
    )
    return DirectQueuedControllerClient.for_test(route=route, channel=channel)


def _origin(
    fixture: _Fixture,
    *,
    proof: OriginProof | None = None,
    requester_broker: PublicKey | None = None,
) -> QueuedOriginProofSuccess:
    selected_requester_broker = requester_broker or fixture.route.requester_broker_pin
    selected_proof = proof or OriginProof(
        route_id=fixture.route.route_id,
        request_id=fixture.dispatch.request_id,
        target_preflight_nonce=fixture.notice.target_nonce,
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=fixture.dispatch.invocation_digest,
        requester_broker=selected_requester_broker,
    )
    return QueuedOriginProofSuccess(
        proof=selected_proof,
        sidecar=OriginProofSidecar(
            record=encode_origin_record(selected_proof),
            signature=fixture.challenge.origin_signature,
        ),
        requester_broker=selected_requester_broker,
    )


def _successful_responses(fixture: _Fixture) -> list[bytes]:
    digest = approval_record_v2_for_challenge(
        fixture.challenge.challenge
    ).challenge_digest
    return [
        encode_read_queued_dispatch_reply(fixture.dispatch),
        encode_origin_relay_response(fixture.notice),
        encode_queued_origin_proof_reply(_origin(fixture)),
        encode_target_exchange_response(TargetPrepareSuccess(fixture.challenge)),
        encode_direct_queued_prepare_bind_reply(
            PreparedCommandBinding(
                request_id=fixture.dispatch.request_id,
                route_id=fixture.route.route_id,
                target_preflight_nonce=fixture.notice.target_nonce,
                challenge_digest=digest,
            )
        ),
    ]


_EXCHANGE_PREFIXES = (b"PIRN\x01", b"PRAQ\x01", b"PIRO\x01", b"PTXQ\x01", b"PIPB\x01")


def _assert_exchange_prefix(channel: _Channel, count: int) -> None:
    assert [packet[:5] for packet in channel.sent] == list(_EXCHANGE_PREFIXES[:count])
    assert all(not packet.startswith(b"PIRC\x01") for packet in channel.sent)
    assert all(not packet.startswith(b"PTXQ\x01\x02") for packet in channel.sent)
    assert all(not packet.startswith(b"PRAQ\x01\x00") for packet in channel.sent)


def test_prepare_next_binds_the_exact_queued_owner_sequence() -> None:
    fixture = _fixture()
    expected_digest = approval_record_v2_for_challenge(
        fixture.challenge.challenge
    ).challenge_digest
    channel = _Channel(_successful_responses(fixture))

    prepared = _controller(fixture, channel).prepare_next()

    assert prepared.request_id == fixture.dispatch.request_id
    assert prepared.route_id == fixture.route.route_id
    assert prepared.ticket_digest == hashlib.sha256(fixture.dispatch.ticket).digest()
    assert prepared.ticket_digest != fixture.dispatch.ticket
    assert prepared.target_preflight_nonce == fixture.notice.target_nonce
    assert prepared.challenge_digest == expected_digest
    assert prepared.challenge == fixture.challenge
    assert decode_read_queued_dispatch_request(
        channel.sent[0]
    ) == ReadQueuedDispatchRequest(route_id=fixture.route.route_id)
    assert decode_origin_relay_request(channel.sent[1]) == OriginRelayPreflightRequest(
        request_id=fixture.dispatch.request_id,
        invocation_digest=fixture.dispatch.invocation_digest,
    )
    assert (
        decode_queued_origin_proof_request(channel.sent[2]).ticket
        == fixture.dispatch.ticket
    )
    prepared_request = decode_target_exchange_request(
        channel.sent[3], metadata=TargetExchangePacketMetadata()
    )
    assert isinstance(prepared_request, TargetPrepareRequest)
    assert prepared_request.invocation == fixture.dispatch.invocation
    assert decode_direct_queued_prepare_bind_request(channel.sent[4]) == (
        fixture.route.route_id,
        fixture.dispatch.request_id,
        fixture.dispatch.ticket,
        fixture.challenge,
    )


def test_readiness_uses_retained_ticket_only_after_direct_preparation() -> None:
    """Changing the saved ticket must make the frontend PIRT query fail at native binding."""
    fixture = _fixture()
    readiness = QueuedCommandReadiness(
        request_id=fixture.dispatch.request_id,
        route_id=fixture.route.route_id,
        phase=QueuedCommandPhase.turn_confirmed,
        remaining_lifetime_ns=1_000_000,
    )
    channel = _Channel(
        [*_successful_responses(fixture), encode_queued_readiness_reply(readiness)]
    )
    controller = _controller(fixture, channel)

    prepared = controller.prepare_next()

    assert controller.readiness(prepared) == readiness
    assert channel.sent[-1] == encode_queued_readiness_request(
        QueryQueuedCommandRequest(
            request_id=fixture.dispatch.request_id,
            ticket=fixture.dispatch.ticket,
            route_id=fixture.route.route_id,
        )
    )


def test_readiness_refuses_a_copied_prepared_value_before_pirt() -> None:
    """Replacing one prepared field must not turn a copied PIRD view into PIRT authority."""
    fixture = _fixture()
    channel = _Channel(_successful_responses(fixture))
    controller = _controller(fixture, channel)
    prepared = controller.prepare_next()

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        controller.readiness(replace(prepared, ticket_digest=b"x" * 32))
    assert len(channel.sent) == 5


def test_prepare_next_refuses_a_dispatch_digest_before_preflight() -> None:
    fixture = _fixture()
    altered = replace(fixture.dispatch, invocation_digest=b"x" * 32)
    channel = _Channel([encode_read_queued_dispatch_reply(altered)])

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    assert len(channel.sent) == 1


def test_prepare_next_rejects_a_changed_preflight_before_claiming_owner() -> None:
    fixture = _fixture()
    changed = OriginRelayPreflightSuccess(
        request_id=b"r" * 16,
        route_id=fixture.notice.route_id,
        target_nonce=fixture.notice.target_nonce,
        target_boot_identity=fixture.notice.target_boot_identity,
        policy_generation=fixture.notice.policy_generation,
        invocation_digest=fixture.notice.invocation_digest,
    )
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(changed),
        ]
    )

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    assert len(channel.sent) == 2


def test_prepare_next_preserves_a_typed_preflight_refusal() -> None:
    fixture = _fixture()
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(
                OriginRelayRefusal(
                    operation=OriginRelayOperation.preflight,
                    code=OriginRelayErrorCode.denied,
                )
            ),
        ]
    )

    with pytest.raises(PublicOriginRelayRefused) as refusal:
        _controller(fixture, channel).prepare_next()

    assert refusal.value.code is OriginRelayErrorCode.denied
    assert len(channel.sent) == 2


def test_prepare_next_rejects_a_preflight_refusal_for_another_operation() -> None:
    fixture = _fixture()
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(
                OriginRelayRefusal(
                    operation=OriginRelayOperation.activate,
                    code=OriginRelayErrorCode.denied,
                )
            ),
        ]
    )

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    assert len(channel.sent) == 2


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("broker_boot_identity", b"c" * 32),
        ("policy_generation", 8),
    ],
)
def test_prepare_next_rejects_changed_target_policy_facts(
    field: str, replacement: bytes | int
) -> None:
    fixture = _fixture()
    changed_value = replace(fixture.challenge.challenge, **{field: replacement})
    changed_challenge = replace(
        fixture.challenge,
        challenge=changed_value,
        frame=encode_challenge_v2(changed_value),
    )
    responses = _successful_responses(fixture)
    responses[3] = encode_target_exchange_response(
        TargetPrepareSuccess(changed_challenge)
    )
    channel = _Channel(responses)

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    assert len(channel.sent) == 4


def test_production_constructor_does_not_accept_a_test_channel() -> None:
    assert "channel" not in inspect.signature(DirectQueuedControllerClient).parameters


def test_prepare_next_does_not_bind_output_after_target_refusal() -> None:
    fixture = _fixture()
    responses = _successful_responses(fixture)
    responses[3] = encode_target_exchange_response(
        TargetExchangeRefusal(
            operation=TargetExchangeOperation.PREPARE,
            error=TargetExchangeError.DENIED,
        )
    )
    channel = _Channel(responses)

    with pytest.raises(TargetExchangeRefused):
        _controller(fixture, channel).prepare_next()

    assert len(channel.sent) == 4


def test_prepare_next_rejects_a_changed_output_binding() -> None:
    fixture = _fixture()
    responses = _successful_responses(fixture)
    responses[4] = encode_direct_queued_prepare_bind_reply(
        PreparedCommandBinding(
            request_id=fixture.dispatch.request_id,
            route_id=fixture.route.route_id,
            target_preflight_nonce=fixture.notice.target_nonce,
            challenge_digest=b"d" * 32,
        )
    )
    channel = _Channel(responses)

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    assert len(channel.sent) == 5


def test_prepare_next_is_single_use_after_a_refusal() -> None:
    fixture = _fixture()
    channel = _Channel([b"PIRD\x01\x01\x02"])
    client = _controller(fixture, channel)

    with pytest.raises(DirectQueuedRefusal):
        client.prepare_next()
    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        client.prepare_next()

    assert len(channel.sent) == 1


@pytest.mark.parametrize(
    ("response", "error_type"),
    [
        (b"", DirectQueuedControllerUnknownOutcome),
        (b"malformed", DirectQueuedControllerUnknownOutcome),
        (
            encode_read_queued_dispatch_reply(BrokerErrorCode.denied),
            DirectQueuedRefusal,
        ),
    ],
)
def test_prepare_next_stops_at_each_dispatch_terminal_reply(
    response: bytes, error_type: type[BaseException]
) -> None:
    fixture = _fixture()
    channel = _Channel([response])

    with pytest.raises(error_type):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 1)


@pytest.mark.parametrize(
    "change", ["route", "mode", "target_pin", "requester_pin", "digest"]
)
def test_prepare_next_rejects_each_changed_dispatch_binding(change: str) -> None:
    fixture = _fixture()
    if change == "route":
        changed = replace(fixture.dispatch, route_id=b"r" * 16)
    elif change == "mode":
        changed = replace(fixture.dispatch, mode=QueuedCommandMode.onward)
    elif change == "target_pin":
        changed = replace(fixture.dispatch, target_broker_pin=b"other-target")
    elif change == "requester_pin":
        changed = replace(fixture.dispatch, requester_broker_pin=b"other-requester")
    else:
        changed = replace(fixture.dispatch, invocation_digest=b"d" * 32)
    channel = _Channel([encode_read_queued_dispatch_reply(changed)])

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 1)


@pytest.mark.parametrize(
    ("response", "error_type"),
    [
        (b"", DirectQueuedControllerUnknownOutcome),
        (b"malformed", DirectQueuedControllerUnknownOutcome),
        (
            encode_origin_relay_response(
                OriginRelayRefusal(
                    operation=OriginRelayOperation.preflight,
                    code=OriginRelayErrorCode.denied,
                )
            ),
            PublicOriginRelayRefused,
        ),
    ],
)
def test_prepare_next_stops_at_each_preflight_terminal_reply(
    response: bytes, error_type: type[BaseException]
) -> None:
    fixture = _fixture()
    channel = _Channel([encode_read_queued_dispatch_reply(fixture.dispatch), response])

    with pytest.raises(error_type):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 2)


@pytest.mark.parametrize("change", ["route", "request", "digest"])
def test_prepare_next_rejects_each_changed_preflight_binding(change: str) -> None:
    fixture = _fixture()
    if change == "route":
        notice = replace(fixture.notice, route_id=b"r" * 16)
    elif change == "request":
        notice = replace(fixture.notice, request_id=b"q" * 16)
    else:
        notice = replace(fixture.notice, invocation_digest=b"d" * 32)
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(notice),
        ]
    )

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 2)


def test_prepare_next_rejects_a_preflight_success_for_another_operation() -> None:
    fixture = _fixture()
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(
                OriginRelayActivateSuccess(fixture.route.route_id)
            ),
        ]
    )

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 2)


@pytest.mark.parametrize(
    ("response", "error_type"),
    [
        (b"", DirectQueuedControllerUnknownOutcome),
        (b"malformed", DirectQueuedControllerUnknownOutcome),
        (encode_queued_origin_proof_reply(BrokerErrorCode.denied), DirectQueuedRefusal),
    ],
)
def test_prepare_next_stops_at_each_origin_proof_terminal_reply(
    response: bytes, error_type: type[BaseException]
) -> None:
    fixture = _fixture()
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(fixture.notice),
            response,
        ]
    )

    with pytest.raises(error_type):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 3)


@pytest.mark.parametrize(
    "change", ["route", "request", "nonce", "digest", "requester_pin"]
)
def test_prepare_next_rejects_each_changed_origin_proof_binding(change: str) -> None:
    fixture = _fixture()
    proof = _origin(fixture).proof
    if change == "route":
        origin = _origin(fixture, proof=replace(proof, route_id=b"r" * 16))
    elif change == "request":
        origin = _origin(fixture, proof=replace(proof, request_id=b"q" * 16))
    elif change == "nonce":
        origin = _origin(
            fixture, proof=replace(proof, target_preflight_nonce=b"n" * 32)
        )
    elif change == "digest":
        origin = _origin(fixture, proof=replace(proof, invocation_digest=b"d" * 32))
    else:
        origin = _origin(fixture, requester_broker=PublicKey(b"other-requester"))
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(fixture.notice),
            encode_queued_origin_proof_reply(origin),
        ]
    )

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 3)


@pytest.mark.parametrize(
    ("response", "error_type"),
    [
        (b"", DirectQueuedControllerUnknownOutcome),
        (b"malformed", DirectQueuedControllerUnknownOutcome),
        (
            encode_target_exchange_response(
                TargetExchangeRefusal(
                    operation=TargetExchangeOperation.PREPARE,
                    error=TargetExchangeError.DENIED,
                )
            ),
            TargetExchangeRefused,
        ),
    ],
)
def test_prepare_next_stops_at_each_target_prepare_terminal_reply(
    response: bytes, error_type: type[BaseException]
) -> None:
    fixture = _fixture()
    channel = _Channel(
        [
            encode_read_queued_dispatch_reply(fixture.dispatch),
            encode_origin_relay_response(fixture.notice),
            encode_queued_origin_proof_reply(_origin(fixture)),
            response,
        ]
    )

    with pytest.raises(error_type):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 4)


@pytest.mark.parametrize("change", ["route", "request", "nonce", "boot", "generation"])
def test_prepare_next_rejects_each_changed_target_prepared_fact(change: str) -> None:
    fixture = _fixture()
    challenge_value = fixture.challenge.challenge
    origin_record = fixture.challenge.origin_record
    if change == "route":
        challenge_value = replace(challenge_value, route_id=b"r" * 16)
        origin_record = encode_origin_record(
            replace(_origin(fixture).proof, route_id=b"r" * 16)
        )
    elif change == "request":
        challenge_value = replace(challenge_value, request_id=b"q" * 16)
        origin_record = encode_origin_record(
            replace(_origin(fixture).proof, request_id=b"q" * 16)
        )
    elif change == "nonce":
        challenge_value = replace(challenge_value, target_preflight_nonce=b"n" * 32)
        origin_record = encode_origin_record(
            replace(_origin(fixture).proof, target_preflight_nonce=b"n" * 32)
        )
    elif change == "boot":
        challenge_value = replace(challenge_value, broker_boot_identity=b"c" * 32)
    else:
        challenge_value = replace(challenge_value, policy_generation=8)
    challenge_value = replace(
        challenge_value,
        origin_proof_binding=origin_proof_binding_digest(
            origin_record, fixture.challenge.origin_signature
        ),
    )
    challenge = replace(
        fixture.challenge,
        challenge=challenge_value,
        frame=encode_challenge_v2(challenge_value),
        origin_record=origin_record,
    )
    responses = _successful_responses(fixture)
    responses[3] = encode_target_exchange_response(TargetPrepareSuccess(challenge))
    channel = _Channel(responses)

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 4)


def test_prepare_next_rejects_a_target_challenge_that_fails_verification() -> None:
    fixture = _fixture()
    channel = _Channel(_successful_responses(fixture))

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel, verifier_accepts=False).prepare_next()

    _assert_exchange_prefix(channel, 4)


@pytest.mark.parametrize(
    ("response", "error_type"),
    [
        (b"", DirectQueuedControllerUnknownOutcome),
        (b"malformed", DirectQueuedControllerUnknownOutcome),
        (
            encode_direct_queued_prepare_bind_reply(BrokerErrorCode.denied),
            DirectQueuedRefusal,
        ),
    ],
)
def test_prepare_next_stops_at_each_output_binding_terminal_reply(
    response: bytes, error_type: type[BaseException]
) -> None:
    fixture = _fixture()
    responses = _successful_responses(fixture)
    responses[4] = response
    channel = _Channel(responses)

    with pytest.raises(error_type):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 5)


@pytest.mark.parametrize("change", ["route", "request", "nonce", "digest"])
def test_prepare_next_rejects_each_changed_output_binding_field(change: str) -> None:
    fixture = _fixture()
    digest = approval_record_v2_for_challenge(
        fixture.challenge.challenge
    ).challenge_digest
    binding = PreparedCommandBinding(
        request_id=fixture.dispatch.request_id,
        route_id=fixture.route.route_id,
        target_preflight_nonce=fixture.notice.target_nonce,
        challenge_digest=digest,
    )
    if change == "route":
        binding = replace(binding, route_id=b"r" * 16)
    elif change == "request":
        binding = replace(binding, request_id=b"q" * 16)
    elif change == "nonce":
        binding = replace(binding, target_preflight_nonce=b"n" * 32)
    else:
        binding = replace(binding, challenge_digest=b"d" * 32)
    responses = _successful_responses(fixture)
    responses[4] = encode_direct_queued_prepare_bind_reply(binding)
    channel = _Channel(responses)

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _controller(fixture, channel).prepare_next()

    _assert_exchange_prefix(channel, 5)


def test_prepare_next_is_single_use_after_success() -> None:
    fixture = _fixture()
    channel = _Channel(_successful_responses(fixture))
    client = _controller(fixture, channel)

    client.prepare_next()
    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        client.prepare_next()

    _assert_exchange_prefix(channel, 5)


def test_prepare_next_is_single_use_after_an_unknown_outcome() -> None:
    fixture = _fixture()
    channel = _Channel([b"malformed"])
    client = _controller(fixture, channel)

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        client.prepare_next()
    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        client.prepare_next()

    _assert_exchange_prefix(channel, 1)


def test_prepare_failure_after_a_valid_dispatch_carries_its_request_diagnostic() -> (
    None
):
    """A lost post-dispatch reply must retain only the verified request correlation."""
    fixture = _fixture()
    responses = _successful_responses(fixture)
    responses[1] = b"malformed"

    with pytest.raises(DirectQueuedControllerUnknownOutcome) as failure:
        _controller(fixture, _Channel(responses)).prepare_next()

    assert failure.value.diagnostic.stage == "prepare"
    assert failure.value.diagnostic.request_id == fixture.dispatch.request_id


def test_prepare_next_does_not_retry_after_keyboard_interrupt() -> None:
    fixture = _fixture()
    channel = _Channel([], interruption=KeyboardInterrupt())
    client = _controller(fixture, channel)

    with pytest.raises(KeyboardInterrupt):
        client.prepare_next()
    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        client.prepare_next()

    _assert_exchange_prefix(channel, 1)


def test_only_initial_dispatch_unavailable_is_an_empty_queue() -> None:
    fixture = _fixture()
    channel = _Channel([b"PIRD\x01\x01\x05"])
    controller = _controller(fixture, channel)
    with pytest.raises(DirectQueuedControllerEmptyQueue):
        controller.prepare_next()
    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        controller.prepare_next()
    assert len(channel.sent) == 1


def test_later_unavailable_refusal_is_never_an_empty_queue() -> None:
    fixture = _fixture()
    responses = _successful_responses(fixture)
    responses[-1] = b"PIPV\x01\x01\x05"
    channel = _Channel(responses)
    with pytest.raises(DirectQueuedRefusal) as refusal:
        _controller(fixture, channel).prepare_next()
    assert refusal.value.code is BrokerErrorCode.unavailable
    assert len(channel.sent) == 5

"""Native verification for target-broker target-exchange signatures."""

from __future__ import annotations

from typing import Protocol, final

from privilege_protocol import (
    BrokerPurpose,
    CryptoError,
    PublicKey,
    VerifiedBrokerRecord,
    verify_broker_record,
)
from privilege_protocol_v2 import (
    ProtocolV2Error,
    decode_challenge_v2,
    encode_challenge_v2,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetExchangeProtocolError,
    decode_target_execution_result_record,
    encode_target_execution_result_record,
)


class BrokerRecordVerifier(Protocol):
    """The pinned native verifier for one broker-signed canonical record."""

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        """Return exactly the native-verified record, signer, and purpose."""
        raise NotImplementedError


def _binding_is_valid(route_id: object, request_id: object) -> bool:
    return (
        isinstance(route_id, bytes)
        and len(route_id) == 16
        and any(route_id)
        and isinstance(request_id, bytes)
        and len(request_id) == 16
        and any(request_id)
    )


@final
class NativeTargetExchangeSignatureVerifier:
    """Verify only canonical target replies bound to one enrolled route and request."""

    def __init__(
        self, *, native_verify: BrokerRecordVerifier = verify_broker_record
    ) -> None:
        self._native_verify = native_verify

    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        """Verify one target challenge under its dedicated broker signature purpose."""
        if value.signer != broker_pin or not _binding_is_valid(route_id, request_id):
            return False
        try:
            verified = self._native_verify(
                value.frame,
                value.signature,
                broker_pin,
                BrokerPurpose.CHALLENGE_V2,
            )
            challenge = decode_challenge_v2(verified.record)
            if (
                verified.record != value.frame
                or verified.key != broker_pin
                or verified.purpose is not BrokerPurpose.CHALLENGE_V2
                or challenge != value.challenge
                or encode_challenge_v2(challenge) != value.frame
            ):
                return False
        except CryptoError, ProtocolV2Error, TypeError, ValueError:
            return False
        return (
            challenge.target == broker_pin.value
            and challenge.route_id == route_id
            and challenge.request_id == request_id
        )

    def verify_result(
        self,
        value: SignedTargetExecutionResult,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        """Verify one target execution result under its separate signature purpose."""
        if value.signer != broker_pin or not _binding_is_valid(route_id, request_id):
            return False
        try:
            verified = self._native_verify(
                value.record,
                value.signature,
                broker_pin,
                BrokerPurpose.TARGET_EXCHANGE_RESULT_V1,
            )
            result = decode_target_execution_result_record(verified.record)
            if (
                verified.record != value.record
                or verified.key != broker_pin
                or verified.purpose is not BrokerPurpose.TARGET_EXCHANGE_RESULT_V1
                or result != value.state
                or encode_target_execution_result_record(result) != value.record
            ):
                return False
        except CryptoError, TargetExchangeProtocolError, TypeError, ValueError:
            return False
        return (
            result.outcome.route_id == route_id
            and result.outcome.request_id == request_id
        )

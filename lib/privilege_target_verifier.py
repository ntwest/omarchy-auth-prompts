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
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbeError,
    decode_target_admission_probe,
    encode_target_admission_probe,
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
            framed_challenge = decode_challenge_v2(value.frame)
            if framed_challenge.protocol_version == 2:
                purpose = BrokerPurpose.CHALLENGE_V2
            elif framed_challenge.protocol_version == 4:
                purpose = BrokerPurpose.CHALLENGE_V4
            else:
                return False
            verified = self._native_verify(
                value.frame,
                value.signature,
                broker_pin,
                purpose,
            )
            challenge = decode_challenge_v2(verified.record)
            if (
                verified.record != value.frame
                or verified.key != broker_pin
                or verified.purpose is not purpose
                or challenge != framed_challenge
                or challenge != value.challenge
                or encode_challenge_v2(challenge) != value.frame
            ):
                return False
        except CryptoError, ProtocolV2Error, TypeError, ValueError:
            return False
        return (
            challenge.route_id == route_id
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

    def verify_admission_probe(
        self,
        value: SignedTargetAdmissionProbe,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
        seat_nonce: bytes,
        challenge_digest: bytes,
        target_boot_identity: bytes,
    ) -> bool:
        """Verify one pending-target proof under its separate broker purpose."""
        if (
            value.signer != broker_pin
            or not _binding_is_valid(route_id, request_id)
            or len(seat_nonce) != 32
            or not any(seat_nonce)
            or len(challenge_digest) != 32
            or len(target_boot_identity) != 32
        ):
            return False
        try:
            verified = self._native_verify(
                value.record,
                value.signature,
                broker_pin,
                BrokerPurpose.TARGET_ADMISSION_PROBE_V1,
            )
            probe = decode_target_admission_probe(verified.record)
            if (
                verified.record != value.record
                or verified.key != broker_pin
                or verified.purpose is not BrokerPurpose.TARGET_ADMISSION_PROBE_V1
                or probe != value.probe
                or encode_target_admission_probe(probe) != value.record
            ):
                return False
        except CryptoError, TargetAdmissionProbeError, TypeError, ValueError:
            return False
        return (
            probe.request_id == request_id
            and probe.route_id == route_id
            and probe.seat_nonce == seat_nonce
            and probe.challenge_digest == challenge_digest
            and probe.target_boot_identity == target_boot_identity
            and probe.remaining_lifetime_ns > 0
        )

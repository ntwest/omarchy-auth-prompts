"""The fixed fd-3 helper entry and its sealed target-exchange adapter."""

from __future__ import annotations

import socket
import struct
import time
from threading import Lock
from typing import TYPE_CHECKING, Final, final, override

from privilege_inbox_freshness import InboxFreshnessTarget
from privilege_inbox_helper import SealedInboxApprovalHelper
from privilege_inbox_helper_wire import (
    InboxHelperCall,
    InboxHelperContext,
    InboxHelperOperation,
    InboxHelperProtocolError,
    InboxHelperRefusal,
    decode_inbox_helper_context,
    decode_inbox_helper_reply,
    encode_inbox_helper_call,
)
from privilege_origin_v2 import OriginProofSidecar
from privilege_protocol import PublicKey
from privilege_protocol_v2 import (
    approval_record_v2_for_challenge,
    decode_challenge_v2,
    encode_approval_record_v2,
)
from privilege_seat_wire import (
    encode_seat_boot_proof_record,
    encode_seat_observation_record,
)
from privilege_target_client import (
    TargetExchangeChannel,
    TargetExchangeClient,
    TargetExchangeRoute,
    TargetExchangeSignatureVerifier,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    TargetAdmissionProbeRequest,
    TargetApproveRequest,
    TargetCancelRequest,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    TargetSeatBootProofRequest,
    TargetSeatObservationRequest,
    decode_target_exchange_request,
)

if TYPE_CHECKING:
    from privilege_root_seat_session import RootSeatApprovalSession
    from privilege_target_exchange import SignedTargetExecutionResult

_MAX_PACKET_BYTES: Final = 65_536
_DESCRIPTOR_BYTES: Final = struct.calcsize("i")


class SealedInboxHelperError(ValueError):
    """The native-created helper endpoint cannot prove one bounded target exchange."""


def _field(value: bytes) -> bytes:
    if not value or len(value) > _MAX_PACKET_BYTES - 4:
        raise SealedInboxHelperError("sealed helper payload is invalid")
    return struct.pack(">I", len(value)) + value


def _signed_record(record: bytes, signature: bytes) -> bytes:
    return _field(record) + _field(signature)


@final
class SealedInboxTargetExchangeChannel(TargetExchangeChannel):
    """Map only the permitted PTX operations onto one native-created SIHA channel."""

    def __init__(
        self,
        *,
        endpoint: socket.socket,
        context: InboxHelperContext,
        deadline_monotonic: float,
    ) -> None:
        if (
            endpoint.family != socket.AF_UNIX
            or endpoint.type & socket.SOCK_SEQPACKET != socket.SOCK_SEQPACKET
        ):
            raise SealedInboxHelperError(
                "sealed helper endpoint is not a Unix seqpacket socket"
            )
        self._endpoint = endpoint
        self._context = context
        self._deadline_monotonic = deadline_monotonic
        self._lock = Lock()

    @override
    def exchange(self, request: bytes) -> bytes:
        """Make one serialized non-retrying SIHA call and return its matching PTXA bytes."""
        call = self._call_for_request(request)
        with self._lock:
            remaining = self._deadline_monotonic - time.monotonic()
            if remaining <= 0.0:
                raise SealedInboxHelperError("sealed helper session expired")
            original_timeout = self._endpoint.gettimeout()
            try:
                self._endpoint.settimeout(remaining)
                packet = encode_inbox_helper_call(call)
                sent = self._endpoint.send(packet)
                if sent != len(packet):
                    raise SealedInboxHelperError(
                        "sealed helper call was partially sent"
                    )
                reply, ancillary, flags, _address = self._endpoint.recvmsg(
                    _MAX_PACKET_BYTES,
                    socket.CMSG_SPACE(_DESCRIPTOR_BYTES),
                    socket.MSG_CMSG_CLOEXEC,
                )
            except OSError as error:
                raise SealedInboxHelperError(
                    "sealed helper endpoint was lost"
                ) from error
            finally:
                try:
                    self._endpoint.settimeout(original_timeout)
                except OSError as error:
                    raise SealedInboxHelperError(
                        "sealed helper endpoint timeout could not be restored"
                    ) from error
        if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not reply:
            raise SealedInboxHelperError("sealed helper reply has transport metadata")
        decoded = decode_inbox_helper_reply(
            reply,
            expected_nonce=self._context.approval_session_nonce,
            expected_operation=call.operation,
        )
        if isinstance(decoded, InboxHelperRefusal):
            raise SealedInboxHelperError("sealed helper target operation was refused")
        return decoded.payload

    def _call_for_request(self, request: bytes) -> InboxHelperCall:
        try:
            decoded = decode_target_exchange_request(
                request, metadata=TargetExchangePacketMetadata()
            )
        except (TargetExchangeProtocolError, TypeError) as error:
            raise SealedInboxHelperError(
                "sealed helper target request is invalid"
            ) from error
        if isinstance(decoded, TargetSeatBootProofRequest):
            payload = _signed_record(
                encode_seat_boot_proof_record(decoded.proof.proof),
                decoded.proof.signature,
            )
            operation = InboxHelperOperation.BOOT
        elif isinstance(decoded, TargetSeatObservationRequest):
            payload = _signed_record(
                encode_seat_observation_record(decoded.observation.observation),
                decoded.observation.signature,
            )
            operation = InboxHelperOperation.OBSERVATION
        elif isinstance(decoded, TargetAdmissionProbeRequest):
            payload = decoded.seat_nonce
            operation = InboxHelperOperation.ADMISSION_PROBE
        elif isinstance(decoded, TargetApproveRequest):
            payload = _signed_record(
                encode_approval_record_v2(decoded.approval.record),
                decoded.approval.signature,
            )
            operation = InboxHelperOperation.APPROVAL_SUBMIT
        elif isinstance(decoded, TargetCancelRequest):
            payload = decoded.request_id
            operation = InboxHelperOperation.CANCEL
        else:
            raise SealedInboxHelperError(
                "sealed helper target operation is not permitted"
            )
        return InboxHelperCall(self._context.approval_session_nonce, operation, payload)


def read_inbox_helper_context(endpoint: socket.socket) -> InboxHelperContext:
    """Receive exactly one descriptor-free SIHQ INIT packet from the native controller."""
    try:
        frame, ancillary, flags, _address = endpoint.recvmsg(
            _MAX_PACKET_BYTES,
            socket.CMSG_SPACE(_DESCRIPTOR_BYTES),
            socket.MSG_CMSG_CLOEXEC,
        )
    except OSError as error:
        raise SealedInboxHelperError("sealed helper context was unavailable") from error
    if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not frame:
        raise SealedInboxHelperError("sealed helper context has transport metadata")
    try:
        return decode_inbox_helper_context(frame)
    except InboxHelperProtocolError as error:
        raise SealedInboxHelperError("sealed helper context is invalid") from error


def build_inbox_target_client(
    *,
    context: InboxHelperContext,
    endpoint: socket.socket,
    verifier: TargetExchangeSignatureVerifier,
) -> tuple[TargetExchangeClient, SignedTargetChallenge, OriginProofSidecar]:
    """Build the existing verified client only after all INIT bindings and pins agree."""
    try:
        challenge_value = decode_challenge_v2(context.challenge_record)
        challenge = SignedTargetChallenge(
            challenge=challenge_value,
            frame=context.challenge_record,
            signature=context.challenge_signature,
            signer=PublicKey(context.target_broker_pin),
            origin_record=context.origin_record,
            origin_signature=context.origin_signature,
            origin_signer=PublicKey(context.requester_broker_pin),
        )
        expected_digest = approval_record_v2_for_challenge(
            challenge_value
        ).challenge_digest
    except ValueError as error:
        raise SealedInboxHelperError("sealed helper challenge is invalid") from error
    if (
        challenge_value.route_id != context.route_id
        or challenge_value.request_id != context.request_id
        or challenge_value.target_preflight_nonce != context.target_preflight_nonce
        or expected_digest != context.challenge_digest
        or not verifier.verify_challenge(
            challenge,
            broker_pin=PublicKey(context.target_broker_pin),
            route_id=context.route_id,
            request_id=context.request_id,
        )
    ):
        raise SealedInboxHelperError("sealed helper challenge does not verify")
    route = TargetExchangeRoute(
        route_id=context.route_id,
        target_identity=challenge_value.target,
        requester_identity=challenge_value.requester,
        target_broker_pin=PublicKey(context.target_broker_pin),
    )
    return (
        TargetExchangeClient(
            route=route,
            channel=SealedInboxTargetExchangeChannel(
                endpoint=endpoint,
                context=context,
                deadline_monotonic=time.monotonic()
                + challenge_value.approval_deadline_ns / 1_000_000_000,
            ),
            verifier=verifier,
        ),
        challenge,
        OriginProofSidecar(context.origin_record, context.origin_signature),
    )


def run_sealed_inbox_helper(
    *,
    endpoint: socket.socket,
    verifier: TargetExchangeSignatureVerifier,
    approval_session: RootSeatApprovalSession,
) -> SignedTargetExecutionResult:
    """Run one fixed helper process from its root-created fd-3 connected socket."""
    context = read_inbox_helper_context(endpoint)
    return run_sealed_inbox_helper_with_context(
        context=context,
        endpoint=endpoint,
        verifier=verifier,
        approval_session=approval_session,
    )


def run_sealed_inbox_helper_with_context(
    *,
    context: InboxHelperContext,
    endpoint: socket.socket,
    verifier: TargetExchangeSignatureVerifier,
    approval_session: RootSeatApprovalSession,
) -> SignedTargetExecutionResult:
    """Run after one caller-owned SIHQ INIT receive without reading a second context."""
    target_client, challenge, origin = build_inbox_target_client(
        context=context, endpoint=endpoint, verifier=verifier
    )
    target = InboxFreshnessTarget(target_client=target_client, challenge=challenge)
    return SealedInboxApprovalHelper(
        approval_session=approval_session,
        challenge=challenge,
        origin=origin,
        target=target,
    ).run()

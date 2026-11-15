"""Root-owned composition of one target-bound hardware approval.

The caller owns the authentication queue before calling :meth:`run`; this
controller neither acquires nor releases queue turns.  Python never receives a
PIN: the root admission service and its installed reply helper handle that
boundary while the shell renders the signed admission card.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_challenge_v2 import SignedChallengeV2Envelope
from privilege_origin_v2 import OriginProofSidecar
from privilege_popup_admission_wire import (
    PopupAdmissionWireError,
    decode_popup_admission,
)
from privilege_protocol_v2 import (
    ProtocolV2Error,
    approval_record_matches_challenge,
    decode_approval_record_v2,
)
from privilege_safe_logging import (
    DiagnosticEvent,
    DiagnosticOutcome,
    elapsed_milliseconds,
    log_event,
)
from privilege_seat_admission_wire import (
    SeatAdmissionAdmitRequest,
    SeatAdmissionAdmitSuccess,
    SeatAdmissionApprovalSuccess,
    SeatAdmissionBeginRequest,
    SeatAdmissionBeginSuccess,
)
from privilege_seat_v2 import ApprovalV2
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    encode_target_admission_probe,
)

if TYPE_CHECKING:
    from privilege_popup_adapter import PrivilegePopupShell
    from privilege_seat_admission_wire import SeatAdmissionCancelSuccess
    from privilege_target_exchange import SignedTargetChallenge


class RootSeatControllerError(ValueError):
    """One root-owned seat approval cannot safely proceed."""


class RootSeatControllerCleanupError(RuntimeError):
    """A completed controller flow could not close its exact popup card."""


def _failure_outcome(error: BaseException) -> DiagnosticOutcome:
    """Map exceptions to a fixed diagnostic field without exposing their text."""
    if isinstance(error, KeyboardInterrupt):
        return "interrupted"
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, OSError):
        return "os-error"
    if isinstance(error, RootSeatControllerError):
        return "rejected"
    if isinstance(error, ValueError):
        return "value-error"
    return "other-error"


@dataclass(frozen=True, slots=True)
class _Capability:
    values: tuple[tuple[str, object], ...]


_REQUIRED_CAPABILITY = (
    ("version", 3),
    ("completeContext", True),
    ("requestCleanup", True),
    ("combinedApproval", True),
    ("boundInvocation", True),
    ("boundReplySocket", True),
    ("signedEnvelope", True),
    ("ready", True),
)


class _TargetAdmissionProbeClient(Protocol):
    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        """Return the one target-signed proof for the retained challenge."""
        ...


class _SeatAdmissionClient(Protocol):
    def begin(self, request: SeatAdmissionBeginRequest) -> SeatAdmissionBeginSuccess:
        """Reserve one root-issued nonce for the exact signed challenge."""
        ...

    def admit(self, request: SeatAdmissionAdmitRequest) -> SeatAdmissionAdmitSuccess:
        """Issue the exact signed popup-admission records."""
        ...

    def approval(self, request_id: bytes) -> SeatAdmissionApprovalSuccess:
        """Ask the root service to perform its one hardware approval."""
        ...

    def cancel(self, request_id: bytes) -> SeatAdmissionCancelSuccess:
        """Cancel exactly one pending root admission."""
        ...


def _complete_popup_capability(value: object) -> bool:
    def unique(pairs: list[tuple[str, object]]) -> _Capability:
        names = tuple(name for name, _item in pairs)
        if len(names) != len(set(names)):
            raise ValueError("duplicate popup capability field")
        return _Capability(tuple(pairs))

    if not isinstance(value, str) or len(value) > 1_024:
        return False
    try:
        decoded: object = json.loads(value, object_pairs_hook=unique)
    except (TypeError, ValueError):
        return False
    if not isinstance(decoded, _Capability) or len(decoded.values) != len(
        _REQUIRED_CAPABILITY
    ):
        return False
    for name, expected in _REQUIRED_CAPABILITY:
        matches = tuple(item for key, item in decoded.values if key == name)
        if (
            len(matches) != 1
            or type(matches[0]) is not type(expected)
            or matches[0] != expected
        ):
            return False
    return True


def _popup_close_identity(
    admitted: SeatAdmissionAdmitSuccess, challenge: SignedTargetChallenge
) -> tuple[str, str]:
    try:
        admission = decode_popup_admission(admitted.admission_record)
    except PopupAdmissionWireError as error:
        raise RootSeatControllerError("root popup admission record is invalid") from error
    if (
        admission.request_id != challenge.challenge.request_id
        or admission.target_challenge_digest != hashlib.sha256(challenge.frame).digest()
    ):
        raise RootSeatControllerError("root popup admission does not bind the challenge")
    try:
        request_key = admission.request_key.decode("ascii")
    except UnicodeDecodeError as error:
        raise RootSeatControllerError("root popup request key is invalid") from error
    if len(request_key) != 32 or any(
        character not in "0123456789abcdef" for character in request_key
    ):
        raise RootSeatControllerError("root popup request key is invalid")
    return admission.request_id.hex(), request_key


def _popup_envelope(admitted: SeatAdmissionAdmitSuccess) -> str:
    return json.dumps(
        {
            "admissionRecord": base64.b64encode(admitted.admission_record).decode("ascii"),
            "signature": base64.b64encode(admitted.admission_signature).decode("ascii"),
            "cardRecord": base64.b64encode(admitted.card_record).decode("ascii"),
        },
        ensure_ascii=True,
        separators=(",", ":"),
    )


@final
class RootSeatController:
    """Run one root-held popup approval; queue ownership remains with the caller."""

    def __init__(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: _TargetAdmissionProbeClient,
        admission: _SeatAdmissionClient,
        shell: PrivilegePopupShell,
    ) -> None:
        self._challenge = challenge
        self._origin = origin
        self._target: _TargetAdmissionProbeClient = target
        self._admission: _SeatAdmissionClient = admission
        self._shell = shell

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        """Show one signed card and return its root-produced PAP2 signature."""
        self._require_retained_inputs(envelope, origin_sidecar)
        flow_started = time.monotonic_ns()
        log_event("root-seat-controller", "status", "start", operation="status")
        try:
            capable = _complete_popup_capability(self._shell.status())
        except BaseException as error:
            log_event(
                "root-seat-controller",
                "status",
                _failure_outcome(error),
                elapsed_ms=elapsed_milliseconds(flow_started),
                operation="status",
            )
            raise
        if not capable:
            log_event(
                "root-seat-controller",
                "status",
                "unexpected-output",
                elapsed_ms=elapsed_milliseconds(flow_started),
                operation="status",
            )
            raise RootSeatControllerError(
                "privilege popup lacks the complete ready capability"
            )
        log_event(
            "root-seat-controller",
            "status",
            "ok",
            elapsed_ms=elapsed_milliseconds(flow_started),
            operation="status",
        )

        request_id = self._challenge.challenge.request_id
        cancellation_needed = True
        signing_completed = False
        summon_attempted = False
        close_identity: tuple[str, str] | None = None
        primary_error: BaseException | None = None
        event: DiagnosticEvent = "begin"
        event_started = flow_started
        try:
            event_started = time.monotonic_ns()
            log_event("root-seat-controller", "begin", "start", operation="begin")
            begin_request = SeatAdmissionBeginRequest(
                route_id=self._challenge.challenge.route_id,
                target_challenge_record=self._challenge.frame,
                target_challenge_signature=self._challenge.signature,
                requester_origin_record=self._origin.record,
                requester_origin_signature=self._origin.signature,
            )
            begin = self._admission.begin(begin_request)
            log_event(
                "root-seat-controller",
                "begin",
                "ok",
                elapsed_ms=elapsed_milliseconds(event_started),
                operation="begin",
            )
            event = "target-probe"
            event_started = time.monotonic_ns()
            log_event("root-seat-controller", event, "start")
            probe = self._target.admission_probe(
                challenge=self._challenge, seat_nonce=begin.nonce
            )
            log_event(
                "root-seat-controller",
                event,
                "ok",
                elapsed_ms=elapsed_milliseconds(event_started),
            )
            event = "admit"
            event_started = time.monotonic_ns()
            log_event("root-seat-controller", event, "start", operation="admit")
            admitted = self._admission.admit(
                SeatAdmissionAdmitRequest(
                    begin=begin_request,
                    target_live_proof_record=encode_target_admission_probe(probe.probe),
                    target_live_proof_signature=probe.signature,
                )
            )
            log_event(
                "root-seat-controller",
                event,
                "ok",
                elapsed_ms=elapsed_milliseconds(event_started),
                operation="admit",
            )
            close_identity = _popup_close_identity(admitted, self._challenge)
            event = "summon"
            event_started = time.monotonic_ns()
            log_event("root-seat-controller", event, "start", operation="summon")
            summon_attempted = True
            if not self._shell.summon(_popup_envelope(admitted)):
                raise RootSeatControllerError("privilege popup card could not be opened")
            log_event(
                "root-seat-controller",
                event,
                "ok",
                elapsed_ms=elapsed_milliseconds(event_started),
                operation="summon",
            )
            event = "approval"
            event_started = time.monotonic_ns()
            log_event("root-seat-controller", event, "start", operation="approval")
            signed = self._admission.approval(request_id)
            signing_completed = True
            log_event(
                "root-seat-controller",
                event,
                "ok",
                elapsed_ms=elapsed_milliseconds(event_started),
                operation="approval",
            )
            try:
                returned = decode_approval_record_v2(signed.approval_record)
            except ProtocolV2Error as error:
                raise RootSeatControllerError("root returned invalid PAP2") from error
            if not approval_record_matches_challenge(
                self._challenge.challenge, returned
            ):
                raise RootSeatControllerError("root returned PAP2 for another challenge")
            return ApprovalV2(
                approval_record=signed.approval_record,
                signature=signed.signature,
            )
        except BaseException as error:
            primary_error = error
            log_event(
                "root-seat-controller",
                event,
                _failure_outcome(error),
                elapsed_ms=elapsed_milliseconds(event_started),
            )
            raise
        finally:
            cleanup_error = self._cleanup(
                request_id=request_id,
                cancellation_needed=cancellation_needed and not signing_completed,
                summon_attempted=summon_attempted,
                close_identity=close_identity,
            )
            if cleanup_error is not None:
                if primary_error is not None:
                    primary_error.add_note("root seat cleanup also failed")
                else:
                    raise cleanup_error

    def _require_retained_inputs(
        self, envelope: object, origin_sidecar: object
    ) -> None:
        if (
            not isinstance(envelope, SignedChallengeV2Envelope)
            or not isinstance(origin_sidecar, OriginProofSidecar)
            or envelope.frame != self._challenge.frame
            or envelope.signature != self._challenge.signature
            or origin_sidecar != self._origin
        ):
            raise RootSeatControllerError(
                "approval inputs differ from the retained challenge or origin proof"
            )

    def _cleanup(
        self,
        *,
        request_id: bytes,
        cancellation_needed: bool,
        summon_attempted: bool,
        close_identity: tuple[str, str] | None,
    ) -> RootSeatControllerCleanupError | None:
        cleanup_failed = False
        if summon_attempted and close_identity is not None:
            close_started = time.monotonic_ns()
            log_event(
                "root-seat-controller",
                "cleanup-close",
                "start",
                operation="close",
            )
            try:
                closed = self._shell.close(*close_identity)
            except Exception:
                cleanup_failed = True
                log_event(
                    "root-seat-controller",
                    "cleanup-close",
                    "other-error",
                    elapsed_ms=elapsed_milliseconds(close_started),
                    operation="close",
                )
            else:
                cleanup_failed = not closed
                log_event(
                    "root-seat-controller",
                    "cleanup-close",
                "ok" if closed else "unexpected-output",
                    elapsed_ms=elapsed_milliseconds(close_started),
                    operation="close",
                )
        if cancellation_needed:
            cancel_started = time.monotonic_ns()
            log_event(
                "root-seat-controller",
                "cleanup-cancel",
                "start",
                operation="cancel",
            )
            try:
                self._admission.cancel(request_id)
            except Exception:
                cleanup_failed = True
                log_event(
                    "root-seat-controller",
                    "cleanup-cancel",
                    "other-error",
                    elapsed_ms=elapsed_milliseconds(cancel_started),
                    operation="cancel",
                )
            else:
                log_event(
                    "root-seat-controller",
                    "cleanup-cancel",
                    "ok",
                    elapsed_ms=elapsed_milliseconds(cancel_started),
                    operation="cancel",
                )
        return (
            RootSeatControllerCleanupError(
                "root seat cleanup did not complete"
            )
            if cleanup_failed
            else None
        )

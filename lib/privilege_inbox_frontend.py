"""Interactive frontend entry that requires inbox preparation before terminal release."""

from __future__ import annotations

import socket
import time
from typing import TYPE_CHECKING, Final, Protocol, final

from privilege_inbox_freshness_wire import (
    InboxApprovalEnvelope,
    InboxApprovalReply,
    InboxBinding,
    InboxFreshnessProtocolError,
    InboxTargetResponse,
    decode_inbox_approval_reply_delivery,
    encode_inbox_approval_envelope,
    encode_inbox_target_response,
)
from privilege_terminal_proxy import InteractiveProxyResult, InteractiveTerminalProxy

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_enrollment import PrivilegeEnrollment, SelectedRoute
    from privilege_route_client import RouteLease
    from privilege_scope_client import InteractiveScopeClient, InteractiveScopeSession
    from privilege_scope_launch import InteractiveLaunchRequest
    from privilege_target_exchange import SignedTargetExecutionResult

_MAX_PACKET_BYTES: Final = 65_536


class InboxNotificationError(ValueError):
    """The same-F PIF notification socket cannot establish a bounded mailbox exchange."""


@final
class InboxNotificationClient:
    """One native-bound same-F push socket; it never shares PILS/PILK/PILQ traffic."""

    def __init__(
        self,
        *,
        endpoint: socket.socket,
        binding: InboxBinding,
        deadline_monotonic: float,
    ) -> None:
        if (
            endpoint.family != socket.AF_UNIX
            or endpoint.type & socket.SOCK_SEQPACKET != socket.SOCK_SEQPACKET
        ):
            raise InboxNotificationError(
                "inbox notification endpoint is not a Unix seqpacket socket"
            )
        self._endpoint = endpoint
        self._binding = binding
        self._deadline_monotonic = deadline_monotonic
        self._started = False
        self._approval_result_sent = False

    def begin(self, envelope: InboxApprovalEnvelope) -> None:
        """Send exactly one PIFM and retain this socket for later F-originated replies."""
        if self._started or envelope.binding != self._binding:
            raise InboxNotificationError("inbox notification binding is unavailable")
        self._send(encode_inbox_approval_envelope(envelope))
        self._started = True

    def receive(self) -> bytes:
        """Receive one pushed PIF frame without accepting descriptors or a stale deadline."""
        if not self._started:
            raise InboxNotificationError("inbox notification has not started")
        remaining = self._remaining()
        original_timeout = self._endpoint.gettimeout()
        try:
            self._endpoint.settimeout(remaining)
            frame, ancillary, flags, _address = self._endpoint.recvmsg(
                _MAX_PACKET_BYTES, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC
            )
        except OSError as error:
            raise InboxNotificationError(
                "inbox notification endpoint was lost"
            ) from error
        finally:
            self._endpoint.settimeout(original_timeout)
        if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not frame:
            raise InboxNotificationError(
                "inbox notification frame has transport metadata"
            )
        return frame

    def send_target_response(self, response: InboxTargetResponse) -> None:
        """Send F's canonical PIFC response only for the retained binding."""
        if response.binding != self._binding:
            raise InboxNotificationError("inbox target response changed binding")
        self._send(encode_inbox_target_response(response))

    def receive_approval(self) -> InboxApprovalReply:
        """Receive only a relay-transformed PIFR approval for this F binding."""
        try:
            approval = decode_inbox_approval_reply_delivery(self.receive())
        except InboxFreshnessProtocolError as error:
            raise InboxNotificationError(
                "inbox approval delivery is invalid"
            ) from error
        if approval.binding != self._binding:
            raise InboxNotificationError("inbox approval delivery changed binding")
        return approval

    def send_approval_result(self, result: SignedTargetExecutionResult) -> None:
        """Send one PIFT whose PTXA result was already target-signature verified."""
        from privilege_target_exchange import (
            TargetApproveSuccess,
            TargetExchangeOperation,
            encode_target_exchange_response,
        )

        outcome = result.state.outcome
        if (
            self._approval_result_sent
            or result.state.operation is not TargetExchangeOperation.APPROVE
            or outcome.request_id != self._binding.request_id
            or outcome.route_id != self._binding.route_id
            or outcome.target_preflight_nonce != self._binding.target_preflight_nonce
            or outcome.challenge_digest != self._binding.challenge_digest
        ):
            raise InboxNotificationError("inbox target result changed binding")
        packet = (
            b"PIFT\x01"
            + self._binding_bytes()
            + self._blob(encode_target_exchange_response(TargetApproveSuccess(result)))
        )
        self._send(packet)
        self._approval_result_sent = True

    def _send(self, packet: bytes) -> None:
        original_timeout = self._endpoint.gettimeout()
        try:
            self._endpoint.settimeout(self._remaining())
            if self._endpoint.send(packet) != len(packet):
                raise InboxNotificationError(
                    "inbox notification packet was partially sent"
                )
        except OSError as error:
            raise InboxNotificationError(
                "inbox notification endpoint was lost"
            ) from error
        finally:
            self._endpoint.settimeout(original_timeout)

    def _remaining(self) -> float:
        remaining = self._deadline_monotonic - time.monotonic()
        if remaining <= 0.0:
            raise InboxNotificationError("inbox notification session expired")
        return remaining

    def _binding_bytes(self) -> bytes:
        value = self._binding
        return b"".join(
            (
                value.route_id,
                value.scope_id,
                value.inbox_nonce,
                value.approval_session_nonce,
                value.request_id,
                value.target_preflight_nonce,
                value.challenge_digest,
            )
        )

    @staticmethod
    def _blob(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value


class InboxInteractiveEntryError(ValueError):
    """The selected enrolled route cannot safely enter an interactive inbox scope."""


class InteractiveRouteValidator(Protocol):
    """Verify an existing native route lease without opening or renewing one."""

    def validate(
        self,
        *,
        selected_route: SelectedRoute,
        lease: RouteLease,
        policy_generation: int,
    ) -> None:
        """Raise unless this exact enrolled route and lease remain current."""
        ...


@final
class InboxInteractiveTerminalProxy:
    """The production terminal relay whose delegated implementation calls prepare_inbox."""

    def __init__(
        self,
        client: InteractiveScopeClient,
        *,
        after_inbox_release: Callable[[InteractiveScopeSession], None] | None = None,
    ) -> None:
        self._proxy = InteractiveTerminalProxy(
            client, after_inbox_release=after_inbox_release
        )

    def run(
        self,
        request: InteractiveLaunchRequest,
        *,
        stdin_fd: int,
        stdout_fd: int,
        stderr_fd: int,
    ) -> InteractiveProxyResult:
        """Relay caller-owned descriptors only after PICV established registration."""
        return self._proxy.run(
            request, stdin_fd=stdin_fd, stdout_fd=stdout_fd, stderr_fd=stderr_fd
        )


@final
class InteractivePrivilegeEntry:
    """Enter only an existing enrolled route; command/turn readiness remains native-owned."""

    def __init__(
        self,
        *,
        route_validator: InteractiveRouteValidator,
        terminal_proxy: InboxInteractiveTerminalProxy,
    ) -> None:
        self._route_validator = route_validator
        self._terminal_proxy = terminal_proxy

    def enter(
        self,
        *,
        enrollment: PrivilegeEnrollment,
        selected_route: SelectedRoute,
        route_lease: RouteLease,
        request: InteractiveLaunchRequest,
        stdin_fd: int,
        stdout_fd: int,
        stderr_fd: int,
    ) -> InteractiveProxyResult:
        """Check the lease before forwarding to the inbox-only terminal path."""
        try:
            policy_generation = enrollment.policy_generation
        except Exception as error:
            raise InboxInteractiveEntryError(
                "interactive enrollment lacks authoritative policy generation"
            ) from error
        if (
            policy_generation <= 0
            or request.route_id != selected_route.route_id
            or route_lease.route_id != selected_route.route_id
            or route_lease.selected_key
            != selected_route.key.fingerprint.encode("ascii")
            or route_lease.remaining_lifetime_ns <= 0
        ):
            raise InboxInteractiveEntryError("interactive route lease is not current")
        try:
            self._route_validator.validate(
                selected_route=selected_route,
                lease=route_lease,
                policy_generation=policy_generation,
            )
        except Exception as error:
            raise InboxInteractiveEntryError(
                "interactive route lease is unavailable"
            ) from error
        return self._terminal_proxy.run(
            request, stdin_fd=stdin_fd, stdout_fd=stdout_fd, stderr_fd=stderr_fd
        )

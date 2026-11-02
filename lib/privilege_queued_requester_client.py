"""One-shot original-requester PIRQ submission and receipt-bound PIRW query."""

from __future__ import annotations

import fcntl
import hashlib
import os
import socket
import struct
from typing import TYPE_CHECKING, final

import privilege_scoped_relay
from privilege_direct_queued_wire import (
    DirectQueuedProtocolError,
    DirectQueuedRefusal,
    QueuedCommandMode,
)
from privilege_local_channel import (
    MAX_PACKET_BYTES,
    BrokerSocketEndpoint,
    LocalBrokerChannel,
    LocalBrokerChannelError,
    open_verified_broker_socket,
)
from privilege_queued_requester_wire import (
    QueryQueuedCommandRequest,
    QueueCommandReceipt,
    QueueCommandRequest,
    QueuedCommandReadiness,
    QueuedCommandTerminal,
    decode_query_queued_command_reply,
    decode_queue_command_reply,
    decode_queued_readiness_reply,
    decode_queued_turn_confirmation_reply,
    encode_query_queued_command_request,
    encode_queue_command_request,
    encode_queued_readiness_request,
    encode_queued_turn_confirmation,
)
from privilege_requester_proof_wire import (
    RequesterProofProtocolError,
    encode_invocation_record,
)

if TYPE_CHECKING:
    from privilege_protocol import Invocation
    from privilege_scoped_relay import AuthenticationTurnLock

_CREDENTIAL_BYTES = 12


class QueuedRequesterClientError(ValueError):
    """A local requester cannot safely create or query a queue receipt."""


class QueuedRequesterUnknownOutcome(QueuedRequesterClientError):
    """An exchange may have reached the broker, so submission is permanently consumed."""


def _close_received_file_descriptors(ancillary: list[tuple[int, int, bytes]]) -> None:
    close_error: OSError | None = None
    for level, control_type, control_data in ancillary:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            continue
        descriptor_bytes = len(control_data) - (
            len(control_data) % struct.calcsize("i")
        )
        for (descriptor,) in struct.iter_unpack("i", control_data[:descriptor_bytes]):
            try:
                os.close(descriptor)
            except OSError as error:
                if close_error is None:
                    close_error = error
    if close_error is not None:
        raise LocalBrokerChannelError(
            "broker control descriptor could not be closed"
        ) from close_error


def _writer_descriptor(value: object, *, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise QueuedRequesterClientError(
            f"{label} is not a nonnegative descriptor number"
        )
    try:
        flags = fcntl.fcntl(value, fcntl.F_GETFL)
        os.fstat(value)
    except OSError as error:
        raise QueuedRequesterClientError(
            f"{label} is not an open descriptor"
        ) from error
    if flags & os.O_ACCMODE == os.O_RDONLY:
        raise QueuedRequesterClientError(f"{label} is not writable")
    return value


@final
class QueuedRequesterClient:
    """Submit direct work once and query only the broker-issued receipt."""

    def __init__(self, route_id: bytes) -> None:
        self._initialize(route_id=route_id, endpoint=BrokerSocketEndpoint.production())

    def _initialize(self, *, route_id: bytes, endpoint: BrokerSocketEndpoint) -> None:
        if len(route_id) != 16 or not any(route_id):
            raise QueuedRequesterClientError("queued requester route is not enrolled")
        self._route_id = route_id
        self._endpoint = endpoint
        self._original_pid = os.getpid()
        self._submit_consumed = False
        self._receipt: QueueCommandReceipt | None = None
        self._turn_attachment_consumed = False

    @classmethod
    def for_test(
        cls, route_id: bytes, endpoint: BrokerSocketEndpoint
    ) -> QueuedRequesterClient:
        """Inject one unprivileged endpoint only for socket fixtures."""
        client = cls.__new__(cls)
        client._initialize(route_id=route_id, endpoint=endpoint)
        return client

    def submit(
        self, invocation: Invocation, *, stdout_fd: int, stderr_fd: int
    ) -> QueueCommandReceipt:
        """Send one direct PIRQ with exactly two borrowed writable output descriptors."""
        self._require_original_process()
        if self._submit_consumed:
            raise QueuedRequesterUnknownOutcome(
                "queued requester submission was already consumed"
            )
        first = _writer_descriptor(stdout_fd, label="stdout descriptor")
        second = _writer_descriptor(stderr_fd, label="stderr descriptor")
        if first == second:
            raise QueuedRequesterClientError(
                "stdout and stderr descriptor numbers must differ"
            )
        request = QueueCommandRequest(
            route_id=self._route_id,
            invocation=invocation,
            mode=QueuedCommandMode.direct,
        )
        try:
            packet = encode_queue_command_request(request)
            digest = hashlib.sha256(encode_invocation_record(invocation)).digest()
        except (DirectQueuedProtocolError, RequesterProofProtocolError) as error:
            raise QueuedRequesterClientError(
                "queued requester invocation is invalid"
            ) from error
        self._submit_consumed = True
        try:
            reply = self._exchange_with_descriptors(packet, first, second)
            receipt = decode_queue_command_reply(reply)
        except DirectQueuedRefusal:
            raise
        except (
            LocalBrokerChannelError,
            OSError,
            TypeError,
            ValueError,
            DirectQueuedProtocolError,
        ) as error:
            raise QueuedRequesterUnknownOutcome(
                "queued requester submission ended without a bound receipt"
            ) from error
        if (
            receipt.route_id != self._route_id
            or receipt.invocation_digest != digest
            or receipt.mode is not QueuedCommandMode.direct
        ):
            raise QueuedRequesterUnknownOutcome(
                "queued requester receipt changed submission bindings"
            )
        self._receipt = receipt
        return receipt

    def query(self) -> QueuedCommandTerminal:
        """Query the saved receipt once; losses preserve the receipt for explicit later queries."""
        self._require_original_process()
        if self._receipt is None:
            raise QueuedRequesterClientError("queued requester has no accepted receipt")
        request = QueryQueuedCommandRequest(
            request_id=self._receipt.request_id,
            ticket=self._receipt.ticket,
            route_id=self._receipt.route_id,
        )
        try:
            reply = LocalBrokerChannel(endpoint=self._endpoint).exchange(
                encode_query_queued_command_request(request)
            )
            terminal = decode_query_queued_command_reply(reply)
        except DirectQueuedRefusal:
            raise
        except (
            LocalBrokerChannelError,
            OSError,
            TypeError,
            ValueError,
            DirectQueuedProtocolError,
        ) as error:
            raise QueuedRequesterUnknownOutcome(
                "queued requester query ended without a bound status"
            ) from error
        if (
            terminal.request_id != self._receipt.request_id
            or terminal.route_id != self._route_id
        ):
            raise QueuedRequesterUnknownOutcome(
                "queued requester status changed receipt bindings"
            )
        return terminal

    def _receipt_request(self) -> QueryQueuedCommandRequest:
        self._require_original_process()
        if self._receipt is None:
            raise QueuedRequesterClientError("queued requester has no accepted receipt")
        return QueryQueuedCommandRequest(
            request_id=self._receipt.request_id,
            ticket=self._receipt.ticket,
            route_id=self._receipt.route_id,
        )

    def readiness(self) -> QueuedCommandReadiness:
        """Read native readiness without attaching a turn or repeating submission."""
        request = self._receipt_request()
        try:
            packet = LocalBrokerChannel(endpoint=self._endpoint).exchange(
                encode_queued_readiness_request(request)
            )
            readiness = decode_queued_readiness_reply(packet)
        except DirectQueuedRefusal:
            raise
        except (OSError, TypeError, ValueError) as error:
            raise QueuedRequesterUnknownOutcome(
                "queued readiness exchange is unknown"
            ) from error
        if (
            readiness.request_id != request.request_id
            or readiness.route_id != request.route_id
        ):
            raise QueuedRequesterUnknownOutcome(
                "queued readiness changed receipt bindings"
            )
        return readiness

    def attach_turn(self, lock: AuthenticationTurnLock) -> None:
        """Attach once, then confirm only after receiving the actual TATA success."""
        request = self._receipt_request()
        if self._turn_attachment_consumed:
            raise QueuedRequesterUnknownOutcome(
                "queued authentication turn was already consumed"
            )
        self._turn_attachment_consumed = True
        try:
            privilege_scoped_relay.attach_authentication_turn(
                request.request_id,
                request.route_id,
                lock,
                connect=lambda: open_verified_broker_socket(self._endpoint),
            )
            packet = LocalBrokerChannel(endpoint=self._endpoint).exchange(
                encode_queued_turn_confirmation(request)
            )
            confirmed = decode_queued_turn_confirmation_reply(packet)
        except (OSError, TypeError, ValueError) as error:
            raise QueuedRequesterUnknownOutcome(
                "queued authentication turn confirmation is unknown"
            ) from error
        if confirmed != (request.request_id, request.route_id):
            raise QueuedRequesterUnknownOutcome(
                "queued turn confirmation changed receipt bindings"
            )

    def _require_original_process(self) -> None:
        if os.getpid() != self._original_pid:
            raise QueuedRequesterClientError(
                "queued requester client cannot run after fork"
            )

    def _exchange_with_descriptors(
        self, packet: bytes, first: int, second: int
    ) -> bytes:
        try:
            with open_verified_broker_socket(self._endpoint) as client:
                sent = client.sendmsg(
                    [packet],
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            struct.pack("2i", first, second),
                        )
                    ],
                )
                if sent != len(packet):
                    raise LocalBrokerChannelError(
                        "broker accepted only part of the request packet"
                    )
                reply, ancillary, flags, _address = client.recvmsg(
                    MAX_PACKET_BYTES,
                    socket.CMSG_SPACE(_CREDENTIAL_BYTES),
                )
        except LocalBrokerChannelError:
            raise
        except OSError as error:
            raise LocalBrokerChannelError("broker socket exchange failed") from error
        _close_received_file_descriptors(ancillary)
        if flags & socket.MSG_TRUNC:
            raise LocalBrokerChannelError("broker reply packet was truncated")
        if flags & socket.MSG_CTRUNC:
            raise LocalBrokerChannelError("broker reply control data was truncated")
        if ancillary:
            raise LocalBrokerChannelError(
                "broker reply carried unexpected control data"
            )
        if not reply:
            raise LocalBrokerChannelError(
                "broker closed the connection without a reply"
            )
        return reply

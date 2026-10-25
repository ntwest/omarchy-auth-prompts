"""One-shot client for the already authenticated root seat-admission channel."""

from __future__ import annotations

from typing import Protocol, final

from privilege_seat_admission_wire import (
    SeatAdmissionAdmitRequest,
    SeatAdmissionAdmitSuccess,
    SeatAdmissionBeginRequest,
    SeatAdmissionBeginSuccess,
    SeatAdmissionCancelRequest,
    SeatAdmissionCancelSuccess,
    SeatAdmissionError,
    SeatAdmissionOperation,
    SeatAdmissionProtocolError,
    SeatAdmissionRefusal,
    decode_seat_admission_response,
    encode_seat_admission_request,
)


class SeatAdmissionClientError(ValueError):
    """The root seat-admission channel did not provide a usable result."""


class SeatAdmissionClientUnknown(SeatAdmissionClientError):
    """The one-shot exchange did not produce a bound response and must not retry."""


class SeatAdmissionClientRefused(SeatAdmissionClientError):
    """The root seat service explicitly refused one named operation."""

    operation: SeatAdmissionOperation
    error: SeatAdmissionError

    def __init__(self, refusal: SeatAdmissionRefusal) -> None:
        self.operation = refusal.operation
        self.error = refusal.error
        super().__init__(
            f"root seat admission refused {refusal.operation.name.lower()}: "
            f"{refusal.error.name.lower()}"
        )


class SeatAdmissionPacketChannel(Protocol):
    """One root-authenticated packet exchange with no reconnect or retry policy."""

    def exchange(self, message: bytes) -> bytes:
        """Return one complete SAA response for one complete SAQ request."""
        raise NotImplementedError


@final
class SeatAdmissionClient:
    """Submit one request at a time without carrying PIN data or opening a socket."""

    def __init__(self, *, channel: SeatAdmissionPacketChannel) -> None:
        self._channel = channel

    def begin(self, request: SeatAdmissionBeginRequest) -> SeatAdmissionBeginSuccess:
        """Reserve one target-bound seat nonce through a single exchange."""
        response = self._exchange(request, operation=SeatAdmissionOperation.BEGIN)
        if isinstance(response, SeatAdmissionBeginSuccess):
            return response
        raise SeatAdmissionClientUnknown(
            "seat begin response had the wrong success type"
        )

    def admit(self, request: SeatAdmissionAdmitRequest) -> SeatAdmissionAdmitSuccess:
        """Obtain one PUA/PUC triple after a verified target-live proof."""
        response = self._exchange(request, operation=SeatAdmissionOperation.ADMIT)
        if isinstance(response, SeatAdmissionAdmitSuccess):
            return response
        raise SeatAdmissionClientUnknown(
            "seat admit response had the wrong success type"
        )

    def cancel(self, request_id: bytes) -> SeatAdmissionCancelSuccess:
        """Cancel one exact root admission and require its bound acknowledgement."""
        response = self._exchange(
            SeatAdmissionCancelRequest(request_id=request_id),
            operation=SeatAdmissionOperation.CANCEL,
        )
        if not isinstance(response, SeatAdmissionCancelSuccess):
            raise SeatAdmissionClientUnknown(
                "seat cancel response had the wrong success type"
            )
        if response.request_id != request_id:
            raise SeatAdmissionClientUnknown(
                "seat cancel response changed its request ID"
            )
        return response

    def _exchange(
        self,
        request: SeatAdmissionBeginRequest
        | SeatAdmissionAdmitRequest
        | SeatAdmissionCancelRequest,
        *,
        operation: SeatAdmissionOperation,
    ) -> (
        SeatAdmissionBeginSuccess
        | SeatAdmissionAdmitSuccess
        | SeatAdmissionCancelSuccess
    ):
        try:
            response = decode_seat_admission_response(
                self._channel.exchange(encode_seat_admission_request(request)),
                expected=operation,
            )
        except (OSError, TypeError, ValueError, SeatAdmissionProtocolError) as error:
            raise SeatAdmissionClientUnknown(
                "seat admission exchange ended without a bound response"
            ) from error
        if isinstance(response, SeatAdmissionRefusal):
            raise SeatAdmissionClientRefused(response)
        return response

"""Launch one fixed scoped SSH relay through the local root broker."""

from __future__ import annotations

import os
import select
import socket
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, final

from privilege_local_channel import (
    MAX_PACKET_BYTES,
    BrokerSocketEndpoint,
    LocalBrokerChannelError,
    open_verified_broker_socket,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

_REQUEST_MAGIC: Final = b"PRLR\x01"
_RESPONSE_MAGIC: Final = b"PRLA\x01"
_ROUTE_ID_BYTES: Final = 16
_SCOPE_ID_BYTES: Final = 16
_SUCCESS_TAG: Final = 0
_REFUSAL_TAG: Final = 0xFF
_ERROR_VALUES: Final = frozenset(range(7))
_REQUEST_TIMEOUT_SECONDS: Final = 5.0
_DEFAULT_RELAY_LIFETIME_SECONDS: Final = 120.0
_MAX_RELAY_LIFETIME_SECONDS: Final = 600.0


class ScopedRelayLaunchError(ValueError):
    """The local broker did not establish one checked scoped relay."""


class ScopedRelayUnknownOutcome(ScopedRelayLaunchError):
    """The relay exchange ended without an authenticated final outcome."""


class ScopedRelayRefused(ScopedRelayLaunchError):
    """The local broker returned one typed refusal without starting the relay."""

    error_code: int

    def __init__(self, error_code: int) -> None:
        super().__init__(f"scoped relay launch refused ({error_code})")
        self.error_code = error_code


@dataclass(frozen=True, slots=True)
class ScopedRelayLaunch:
    """The authenticated identities returned before the SSH helper waits."""

    route_id: bytes
    scope_id: bytes


def _valid_identifier(value: object, *, size: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise ScopedRelayLaunchError(f"{label} is not a nonzero {size}-byte identifier")
    return value


def _request(route_id: bytes) -> bytes:
    return _REQUEST_MAGIC + route_id


def _descriptor_values(
    ancillary: list[tuple[int, int, bytes]],
) -> tuple[list[int], bool, int]:
    descriptors: list[int] = []
    rights_records = 0
    size = struct.calcsize("i")
    for level, control_type, contents in ancillary:
        if (
            level != socket.SOL_SOCKET
            or control_type != socket.SCM_RIGHTS
            or len(contents) % size
        ):
            return descriptors, False, rights_records
        rights_records += 1
        complete = len(contents) - (len(contents) % size)
        descriptors.extend(
            value[0] for value in struct.iter_unpack("i", contents[:complete])
        )
    return descriptors, True, rights_records


def _close_all(descriptors: list[int]) -> None:
    for descriptor in descriptors:
        try:
            os.close(descriptor)
        except OSError:
            continue


def decode_scoped_relay_launch_response(
    packet: bytes,
    ancillary: list[tuple[int, int, bytes],],
    flags: int,
    expected_route: bytes,
) -> tuple[ScopedRelayLaunch, int]:
    descriptors, ancillary_valid, rights_records = _descriptor_values(ancillary)
    if not ancillary_valid or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        _close_all(descriptors)
        raise ScopedRelayUnknownOutcome("scoped relay acknowledgement was truncated")
    if not packet or len(packet) > MAX_PACKET_BYTES:
        _close_all(descriptors)
        raise ScopedRelayUnknownOutcome("scoped relay acknowledgement was malformed")
    if not packet.startswith(_RESPONSE_MAGIC) or len(packet) < len(_RESPONSE_MAGIC) + 1:
        _close_all(descriptors)
        raise ScopedRelayUnknownOutcome(
            "scoped relay acknowledgement had an invalid magic"
        )
    tag = packet[len(_RESPONSE_MAGIC)]
    if tag == _SUCCESS_TAG:
        expected_size = len(_RESPONSE_MAGIC) + 1 + _ROUTE_ID_BYTES + _SCOPE_ID_BYTES
        if len(packet) != expected_size or rights_records != 1 or len(descriptors) != 1:
            _close_all(descriptors)
            raise ScopedRelayUnknownOutcome(
                "scoped relay success acknowledgement was malformed"
            )
        route_start = len(_RESPONSE_MAGIC) + 1
        route_id = packet[route_start : route_start + _ROUTE_ID_BYTES]
        scope_id = packet[route_start + _ROUTE_ID_BYTES :]
        try:
            checked_route = _valid_identifier(
                route_id, size=_ROUTE_ID_BYTES, label="route"
            )
            checked_scope = _valid_identifier(
                scope_id, size=_SCOPE_ID_BYTES, label="scope"
            )
        except ScopedRelayLaunchError:
            _close_all(descriptors)
            raise
        if checked_route != expected_route:
            _close_all(descriptors)
            raise ScopedRelayUnknownOutcome(
                "scoped relay acknowledgement changed its route"
            )
        return ScopedRelayLaunch(
            route_id=checked_route, scope_id=checked_scope
        ), descriptors[0]
    if tag == _REFUSAL_TAG:
        if (
            len(packet) != len(_RESPONSE_MAGIC) + 2
            or rights_records != 0
            or descriptors
        ):
            _close_all(descriptors)
            raise ScopedRelayUnknownOutcome(
                "scoped relay refusal acknowledgement was malformed"
            )
        error_code = packet[-1]
        if error_code not in _ERROR_VALUES:
            raise ScopedRelayUnknownOutcome("scoped relay refusal had an invalid error")
        raise ScopedRelayRefused(error_code)
    _close_all(descriptors)
    raise ScopedRelayUnknownOutcome("scoped relay acknowledgement had an invalid tag")


def _wait_for_exit(pidfd: int, *, timeout_seconds: float) -> None:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    try:
        events = poller.poll(round(timeout_seconds * 1_000))
    except OSError as error:
        raise ScopedRelayUnknownOutcome("scoped relay exit handle failed") from error
    if not events:
        raise ScopedRelayUnknownOutcome("scoped relay exit handle timed out")
    if events[0][1] & (select.POLLIN | select.POLLHUP | select.POLLERR) == 0:
        raise ScopedRelayUnknownOutcome(
            "scoped relay exit handle returned an invalid event"
        )


@final
class ScopedRelayClient:
    """Pass one SSH helper's stdio to one fixed scoped relay without retries."""

    def __init__(
        self,
        *,
        endpoint: BrokerSocketEndpoint | None = None,
        timeout_seconds: float = _REQUEST_TIMEOUT_SECONDS,
        relay_lifetime_seconds: float = _DEFAULT_RELAY_LIFETIME_SECONDS,
    ) -> None:
        if not 0.0 < timeout_seconds <= _REQUEST_TIMEOUT_SECONDS:
            raise ValueError("scoped relay timeout must be positive and bounded")
        if not 0.0 < relay_lifetime_seconds <= _MAX_RELAY_LIFETIME_SECONDS:
            raise ValueError("scoped relay lifetime must be positive and bounded")
        self._endpoint = (
            BrokerSocketEndpoint.production() if endpoint is None else endpoint
        )
        self._timeout_seconds = timeout_seconds
        self._relay_lifetime_seconds = relay_lifetime_seconds

    def launch_and_wait(
        self, route_id: bytes, *, input_fd: int, output_fd: int
    ) -> ScopedRelayLaunch:
        """Send exactly two SSH stream descriptors, then wait after closing the broker socket."""
        checked_route = _valid_identifier(route_id, size=_ROUTE_ID_BYTES, label="route")
        if input_fd < 0 or output_fd < 0 or input_fd == output_fd:
            raise ScopedRelayLaunchError(
                "scoped relay requires distinct input and output descriptors"
            )
        try:
            client = open_verified_broker_socket(
                self._endpoint, timeout_seconds=self._timeout_seconds
            )
        except LocalBrokerChannelError as error:
            raise ScopedRelayUnknownOutcome(
                "local broker connection was unavailable"
            ) from error
        pidfd = -1
        try:
            request = _request(checked_route)
            sent = client.sendmsg(
                [request],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        struct.pack("2i", input_fd, output_fd),
                    )
                ],
            )
            if sent != len(request):
                raise ScopedRelayUnknownOutcome(
                    "broker accepted only part of the relay launch"
                )
            packet, ancillary, flags, _address = client.recvmsg(
                MAX_PACKET_BYTES,
                socket.CMSG_SPACE(2 * struct.calcsize("i")),
            )
            launch, pidfd = decode_scoped_relay_launch_response(
                packet, ancillary, flags, checked_route
            )
        except OSError as error:
            raise ScopedRelayUnknownOutcome(
                "local broker relay exchange failed"
            ) from error
        finally:
            client.close()
        try:
            _wait_for_exit(pidfd, timeout_seconds=self._relay_lifetime_seconds)
        finally:
            if pidfd >= 0:
                os.close(pidfd)
        return launch


def main(argv: Sequence[str] | None = None) -> int:
    """Run the fixed SSH helper without writing protocol data to standard output."""
    arguments: Sequence[str] = () if argv is None else argv
    if len(arguments) != 2:
        return 64
    try:
        route_id = bytes.fromhex(arguments[0])
        lifetime_seconds = float(arguments[1])
        ScopedRelayClient(relay_lifetime_seconds=lifetime_seconds).launch_and_wait(
            route_id, input_fd=0, output_fd=1
        )
    except ScopedRelayLaunchError, ValueError, OSError:
        return 1
    return 0

"""Fail-closed local transport for one PRPC packet to the root broker.

The production endpoint is fixed.  ``for_test`` exists only for unprivileged
socket fixtures, so tests can exercise the ownership and packet checks without
creating a root-owned path under ``/run``.
"""

from __future__ import annotations

import grp
import os
import socket
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, final

if TYPE_CHECKING:
    from collections.abc import Callable

MAX_PACKET_BYTES: Final = 65_536
_PRODUCTION_ANCHOR: Final = Path("/")
_PRODUCTION_PATH: Final = Path("/run/omarchy-privilege-broker/broker.sock")
_REQUEST_TIMEOUT_SECONDS: Final = 5.0
_CREDENTIAL_BYTES: Final = 12


class LocalBrokerChannelError(ValueError):
    """The local broker endpoint or its one-packet exchange is unsafe."""


@dataclass(frozen=True, slots=True)
class BrokerSocketEndpoint:
    """A root-owned local broker endpoint and its verified directory anchor."""

    anchor: Path
    path: Path
    owner_uid: int
    group_gid: int
    parent_mode: int
    socket_mode: int

    @classmethod
    def production(cls) -> BrokerSocketEndpoint:
        """Return the only endpoint a production caller may select."""
        try:
            wheel_gid = grp.getgrnam("wheel").gr_gid
        except KeyError as error:
            raise LocalBrokerChannelError(
                "the required wheel group is unavailable"
            ) from error
        return cls(
            anchor=_PRODUCTION_ANCHOR,
            path=_PRODUCTION_PATH,
            owner_uid=0,
            group_gid=wheel_gid,
            parent_mode=0o750,
            socket_mode=0o660,
        )

    @classmethod
    def for_test(
        cls,
        *,
        anchor: Path,
        path: Path,
        owner_uid: int,
        group_gid: int,
    ) -> BrokerSocketEndpoint:
        """Build an explicit unprivileged fixture endpoint; never use this in production."""
        return cls(
            anchor=anchor,
            path=path,
            owner_uid=owner_uid,
            group_gid=group_gid,
            parent_mode=0o750,
            socket_mode=0o660,
        )


def _normalized_absolute(path: Path) -> bool:
    return path.is_absolute() and os.path.normpath(os.fspath(path)) == os.fspath(path)


def _check_directory(
    descriptor: int, *, endpoint: BrokerSocketEndpoint, exact: bool
) -> None:
    details = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(details.st_mode)
        or details.st_uid != endpoint.owner_uid
        or stat.S_IMODE(details.st_mode) & 0o022
    ):
        raise LocalBrokerChannelError("broker directory has unsafe ownership or mode")
    if exact and (
        details.st_gid != endpoint.group_gid
        or stat.S_IMODE(details.st_mode) != endpoint.parent_mode
    ):
        raise LocalBrokerChannelError("broker directory differs from its enrolled mode")


def _open_parent(endpoint: BrokerSocketEndpoint) -> int:
    if not _normalized_absolute(endpoint.anchor) or not _normalized_absolute(
        endpoint.path
    ):
        raise LocalBrokerChannelError(
            "broker endpoint paths must be normalized absolute paths"
        )
    try:
        relative = endpoint.path.relative_to(endpoint.anchor)
    except ValueError as error:
        raise LocalBrokerChannelError(
            "broker socket is outside its trusted anchor"
        ) from error
    if len(relative.parts) < 2 or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise LocalBrokerChannelError("broker socket path is malformed")

    flags = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(endpoint.anchor, flags)
    except OSError as error:
        raise LocalBrokerChannelError(
            "broker anchor cannot be opened safely"
        ) from error
    try:
        _check_directory(descriptor, endpoint=endpoint, exact=False)
        for index, component in enumerate(relative.parts[:-1]):
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError as error:
                raise LocalBrokerChannelError(
                    "broker directory cannot be opened safely"
                ) from error
            os.close(descriptor)
            descriptor = child
            _check_directory(
                descriptor,
                endpoint=endpoint,
                exact=index == len(relative.parts) - 2,
            )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _check_socket(parent: int, endpoint: BrokerSocketEndpoint) -> None:
    try:
        details = os.stat(endpoint.path.name, dir_fd=parent, follow_symlinks=False)
    except OSError as error:
        raise LocalBrokerChannelError("broker socket cannot be inspected") from error
    if (
        not stat.S_ISSOCK(details.st_mode)
        or details.st_uid != endpoint.owner_uid
        or details.st_gid != endpoint.group_gid
        or stat.S_IMODE(details.st_mode) != endpoint.socket_mode
    ):
        raise LocalBrokerChannelError("broker socket has unsafe ownership or mode")


def _validate_packet(packet: bytes, *, label: str) -> None:
    if not packet or len(packet) > MAX_PACKET_BYTES:
        raise LocalBrokerChannelError(f"{label} packet has an invalid length")


def _close_received_file_descriptors(ancillary: list[tuple[int, int, bytes]]) -> None:
    """Close every descriptor delivered in SCM_RIGHTS before rejecting control data."""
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


def verify_peer_uid(peer_uid: int, endpoint: BrokerSocketEndpoint) -> None:
    """Reject a connected peer whose kernel-reported UID differs from the endpoint owner."""
    if peer_uid != endpoint.owner_uid:
        raise LocalBrokerChannelError("broker peer does not have the enrolled UID")


def open_verified_broker_socket(
    endpoint: BrokerSocketEndpoint, *, timeout_seconds: float = _REQUEST_TIMEOUT_SECONDS
) -> socket.socket:
    """Open one verified connection to the fixed local root-broker endpoint.

    The caller owns the returned socket and must close it.  This function does
    not send packets, retry a connection, or accept broker control data.
    """
    parent = _open_parent(endpoint)
    try:
        _check_socket(parent, endpoint)
    finally:
        os.close(parent)

    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    except OSError as error:
        raise LocalBrokerChannelError("broker socket exchange failed") from error
    try:
        client.settimeout(timeout_seconds)
        client.connect(os.fspath(endpoint.path))
        _peer_pid, peer_uid, _peer_gid = struct.unpack(
            "3i",
            client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIAL_BYTES),
        )
        verify_peer_uid(peer_uid, endpoint)
    except LocalBrokerChannelError:
        client.close()
        raise
    except OSError as error:
        client.close()
        raise LocalBrokerChannelError("broker socket exchange failed") from error
    return client


@final
class LocalBrokerChannel:
    """Open one checked seqpacket connection for one route broker exchange."""

    def __init__(self, *, endpoint: BrokerSocketEndpoint | None = None) -> None:
        self._endpoint = (
            BrokerSocketEndpoint.production() if endpoint is None else endpoint
        )

    def exchange(
        self, message: bytes, *, before_receive: Callable[[], None] | None = None
    ) -> bytes:
        """Send one packet, optionally establish a local barrier, then read one reply."""
        _validate_packet(message, label="outbound")
        try:
            with open_verified_broker_socket(self._endpoint) as client:
                sent = client.send(message)
                if sent != len(message):
                    raise LocalBrokerChannelError(
                        "broker accepted only part of the request packet"
                    )
                if before_receive is not None:
                    before_receive()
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
        _validate_packet(reply, label="broker reply")
        return reply

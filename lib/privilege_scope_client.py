"""Fail-closed client for the held phase-one interactive-scope exchange.

The root broker remains the authority boundary.  This client only keeps one
verified local socket, transports bounded packets, and owns its received pidfd.
"""

from __future__ import annotations

import math
import os
import socket
import struct
import time
from enum import Enum, auto
from pathlib import Path
from typing import TYPE_CHECKING, Final, Never, Self, final

from privilege_inbox_wire import (
    InboxProtocolError,
    InboxRefusal,
    InboxRegistrationChallenge,
    InboxRegistrationRequest,
    InboxRegistrationVerification,
    decode_inbox_registration_reply,
    decode_inbox_registration_verification_reply,
    encode_inbox_registration_request,
    encode_inbox_registration_verification,
)
from privilege_local_channel import (
    MAX_PACKET_BYTES,
    BrokerSocketEndpoint,
    LocalBrokerChannelError,
    open_verified_broker_socket,
)
from privilege_route_client import BrokerErrorCode
from privilege_scope_launch import (
    InteractiveScopeProtocolError,
    InteractiveScopeRefusal,
    decode_interactive_exit,
    decode_interactive_launch_prepared,
    decode_interactive_release,
    encode_interactive_acknowledgement,
    encode_interactive_exit_query,
    encode_interactive_launch,
)
from privilege_ssh import LocalRuntimeInspector

if TYPE_CHECKING:
    from privilege_scope_launch import (
        InteractiveExitRecord,
        InteractiveLaunchPrepared,
        InteractiveLaunchRequest,
    )

_REQUEST_TIMEOUT_SECONDS: Final = 5.0
_RECEIVED_DESCRIPTOR_LIMIT: Final = 8
_DESCRIPTOR_BYTES: Final = struct.calcsize("i")


class InteractiveScopeUnknownOutcome(InteractiveScopeProtocolError):
    """The client cannot prove the held scope's release or exit state."""


class _SessionState(Enum):
    HELD = auto()
    RELEASED = auto()
    CLOSED = auto()


class InboxVerificationStatus(Enum):
    """The only nonterminal outcomes of one native ``PICV`` request."""

    PENDING = auto()
    VERIFIED = auto()


def _received_descriptors(
    ancillary: list[tuple[int, int, bytes]],
) -> tuple[list[int], bool]:
    descriptors: list[int] = []
    valid = True
    for level, control_type, payload in ancillary:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            valid = False
            continue
        if len(payload) % _DESCRIPTOR_BYTES:
            valid = False
        usable = len(payload) - (len(payload) % _DESCRIPTOR_BYTES)
        descriptors.extend(
            value[0] for value in struct.iter_unpack("i", payload[:usable])
        )
    return descriptors, valid


def _close_descriptors(descriptors: list[int]) -> None:
    close_error: OSError | None = None
    for descriptor in descriptors:
        try:
            os.close(descriptor)
        except OSError as error:
            close_error = error
    if close_error is not None:
        raise InteractiveScopeUnknownOutcome(
            "interactive scope received descriptor could not be closed"
        ) from close_error


def _unknown(label: str, error: BaseException) -> InteractiveScopeUnknownOutcome:
    return InteractiveScopeUnknownOutcome(f"interactive scope {label} is unknown")


def _receive_packet(
    client: socket.socket, *, label: str
) -> tuple[bytes, list[int], bool, int]:
    try:
        packet, ancillary, flags, _address = client.recvmsg(
            MAX_PACKET_BYTES,
            socket.CMSG_SPACE(_RECEIVED_DESCRIPTOR_LIMIT * _DESCRIPTOR_BYTES),
            socket.MSG_CMSG_CLOEXEC,
        )
    except BlockingIOError:
        raise
    except OSError as error:
        raise _unknown(label, error) from error
    descriptors, ancillary_valid = _received_descriptors(ancillary)
    return packet, descriptors, ancillary_valid, flags


def _reject_packet(
    descriptors: list[int], *, label: str, error: BaseException | None = None
) -> Never:
    try:
        _close_descriptors(descriptors)
    except InteractiveScopeUnknownOutcome as close_error:
        if error is None:
            raise close_error
        raise _unknown(label, close_error) from error
    if error is None:
        raise InteractiveScopeUnknownOutcome(f"interactive scope {label} is unknown")
    raise _unknown(label, error) from error


def _validate_pidfd(prepared: InteractiveLaunchPrepared, descriptor: int) -> None:
    try:
        descriptor_path = Path(f"/proc/self/fd/{descriptor}")
        if not str(descriptor_path.readlink()).startswith("anon_inode:[pidfd]"):
            raise ValueError("received descriptor is not a pidfd")
        with Path(f"/proc/self/fdinfo/{descriptor}").open(encoding="ascii") as stream:
            contents = stream.read().splitlines()
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise _unknown("preparation", error) from error
    pid_values = [line[4:] for line in contents if line.startswith("Pid:")]
    if len(pid_values) != 1 or not pid_values[0].strip().isdigit():
        raise InteractiveScopeUnknownOutcome("interactive scope preparation is unknown")
    if int(pid_values[0]) != prepared.launcher_pid:
        raise InteractiveScopeUnknownOutcome("interactive scope preparation is unknown")
    try:
        observed = LocalRuntimeInspector().inspect_process(prepared.launcher_pid)
    except LookupError as error:
        raise _unknown("preparation", error) from error
    if (
        observed is None
        or observed.uid != 1000
        or observed.pid != prepared.launcher_pid
        or observed.start_time != prepared.launcher_start_identity
    ):
        raise InteractiveScopeUnknownOutcome("interactive scope preparation is unknown")


def _receive_prepared(
    client: socket.socket, *, expected_route_id: bytes
) -> tuple[InteractiveLaunchPrepared, int]:
    packet, descriptors, ancillary_valid, flags = _receive_packet(
        client, label="preparation"
    )
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not ancillary_valid:
        _reject_packet(descriptors, label="preparation")
    try:
        prepared = decode_interactive_launch_prepared(
            packet, expected_route_id=expected_route_id
        )
    except InteractiveScopeRefusal:
        if descriptors:
            _reject_packet(descriptors, label="preparation")
        raise
    except InteractiveScopeProtocolError as error:
        _reject_packet(descriptors, label="preparation", error=error)
    if len(descriptors) != 1:
        _reject_packet(descriptors, label="preparation")
    descriptor = descriptors[0]
    try:
        _validate_pidfd(prepared, descriptor)
    except InteractiveScopeUnknownOutcome as error:
        _reject_packet(descriptors, label="preparation", error=error)
    return prepared, descriptor


def _receive_control_reply(client: socket.socket, *, label: str) -> bytes:
    packet, descriptors, ancillary_valid, flags = _receive_packet(client, label=label)
    if (
        flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        or not ancillary_valid
        or len(descriptors) != 0
    ):
        _reject_packet(descriptors, label=label)
    if not packet:
        _reject_packet(descriptors, label=label)
    return packet


def _send_packet(client: socket.socket, packet: bytes, *, label: str) -> None:
    try:
        sent = client.send(packet)
    except OSError as error:
        raise _unknown(label, error) from error
    if sent != len(packet):
        raise InteractiveScopeUnknownOutcome(f"interactive scope {label} is unknown")


@final
class InteractiveScopeSession:
    """One held scope that becomes usable only after its matching ``PILR``."""

    def __init__(
        self,
        *,
        client: socket.socket,
        pidfd: int,
        prepared: InteractiveLaunchPrepared,
    ) -> None:
        self._client: socket.socket | None = client
        self._pidfd: int | None = pidfd
        self._prepared = prepared
        self._state = _SessionState.HELD
        self._exit_query_pending = False
        self._exit_query_timeout: float | None = None
        self._terminal_record: InteractiveExitRecord | None = None
        self._inbox_challenge: InboxRegistrationChallenge | None = None
        self._inbox_verified = False

    @property
    def prepared(self) -> InteractiveLaunchPrepared:
        """Return immutable packet data; it is not evidence that release occurred."""
        return self._prepared

    @property
    def terminal_record(self) -> InteractiveExitRecord | None:
        """Return a completed native terminal record without issuing another query."""
        return self._terminal_record

    @property
    def inbox_challenge(self) -> InboxRegistrationChallenge | None:
        """Return held inbox data only after the native PICA response is bound."""
        return self._inbox_challenge

    @property
    def inbox_registration(self) -> InboxRegistrationChallenge:
        """Return only verified PICA correlation after PICV, without creating authority."""
        if not self._inbox_verified or self._inbox_challenge is None:
            raise InteractiveScopeProtocolError(
                "interactive scope inbox registration is not verified"
            )
        return self._inbox_challenge

    def _checked_client(
        self, *, action: str, required_state: _SessionState
    ) -> socket.socket:
        if self._state is not required_state or self._client is None:
            raise InteractiveScopeProtocolError(
                f"interactive scope {action} is not available"
            )
        return self._client

    def release(self) -> None:
        """Acknowledge once and accept only the matching successful release confirmation."""
        client = self._checked_client(
            action="release", required_state=_SessionState.HELD
        )
        if self._inbox_challenge is not None and not self._inbox_verified:
            self.close()
            raise InteractiveScopeProtocolError(
                "interactive scope inbox verification is required before release"
            )
        try:
            _send_packet(
                client,
                encode_interactive_acknowledgement(self._prepared),
                label="release",
            )
            packet = _receive_control_reply(client, label="release")
            decode_interactive_release(packet, expected=self._prepared)
        except InteractiveScopeRefusal:
            self.close()
            raise
        except InteractiveScopeProtocolError as error:
            self.close()
            raise _unknown("release", error) from error
        self._state = _SessionState.RELEASED

    def begin_inbox_registration(self) -> InboxRegistrationChallenge:
        """Send PICH on the retained held socket and bind its PICA challenge."""
        if self._inbox_challenge is not None:
            raise InteractiveScopeProtocolError(
                "interactive scope inbox registration already exists"
            )
        client = self._checked_client(
            action="inbox registration", required_state=_SessionState.HELD
        )
        try:
            _send_packet(
                client,
                encode_inbox_registration_request(
                    InboxRegistrationRequest(
                        route_id=self._prepared.route_id,
                        scope_id=self._prepared.scope_id,
                    )
                ),
                label="inbox registration",
            )
            packet = _receive_control_reply(client, label="inbox registration")
            challenge = decode_inbox_registration_reply(packet)
            if (
                challenge.route_id != self._prepared.route_id
                or challenge.scope_id != self._prepared.scope_id
            ):
                raise InboxProtocolError(
                    "command inbox challenge does not match held scope"
                )
        except InboxRefusal as error:
            self.close()
            raise InteractiveScopeRefusal(error.code) from error
        except (InboxProtocolError, InteractiveScopeProtocolError) as error:
            self.close()
            raise _unknown("inbox registration", error) from error
        self._inbox_challenge = challenge
        return challenge

    def verify_inbox_registration(
        self, *, timeout_seconds: float | None = None
    ) -> InboxVerificationStatus:
        """Return pending only for native unavailable on this still-held socket."""
        challenge = self._inbox_challenge
        if challenge is None:
            self.close()
            raise InteractiveScopeProtocolError(
                "interactive scope inbox registration is missing"
            )
        if self._inbox_verified:
            raise InteractiveScopeProtocolError(
                "interactive scope inbox registration is verified"
            )
        client = self._checked_client(
            action="inbox verification", required_state=_SessionState.HELD
        )
        expected = InboxRegistrationVerification(
            route_id=challenge.route_id,
            scope_id=challenge.scope_id,
            inbox_nonce=challenge.inbox_nonce,
        )
        if timeout_seconds is not None and (
            not isinstance(timeout_seconds, float) or timeout_seconds <= 0.0
        ):
            self.close()
            raise InteractiveScopeProtocolError(
                "interactive scope inbox verification timeout is invalid"
            )
        original_timeout: float | None = None
        try:
            if timeout_seconds is not None:
                original_timeout = client.gettimeout()
                client.settimeout(timeout_seconds)
            _send_packet(
                client,
                encode_inbox_registration_verification(expected),
                label="inbox verification",
            )
            packet = _receive_control_reply(client, label="inbox verification")
            if decode_inbox_registration_verification_reply(packet) != expected:
                raise InboxProtocolError(
                    "command inbox verification does not match held challenge"
                )
        except InboxRefusal as error:
            if error.code is BrokerErrorCode.unavailable:
                return InboxVerificationStatus.PENDING
            self.close()
            raise InteractiveScopeRefusal(error.code) from error
        except (InboxProtocolError, InteractiveScopeProtocolError) as error:
            self.close()
            raise _unknown("inbox verification", error) from error
        finally:
            if original_timeout is not None:
                try:
                    client.settimeout(original_timeout)
                except OSError as error:
                    self.close()
                    raise _unknown("inbox verification", error) from error
        self._inbox_verified = True
        return InboxVerificationStatus.VERIFIED

    def query_exit(self) -> InteractiveExitRecord:
        """Return only a native ``PILX`` record bound to this released scope."""
        if self._exit_query_pending:
            raise InteractiveScopeProtocolError(
                "interactive scope exit query is already pending"
            )
        client = self._checked_client(
            action="exit query", required_state=_SessionState.RELEASED
        )
        try:
            _send_packet(
                client,
                encode_interactive_exit_query(self._prepared),
                label="exit query",
            )
            packet = _receive_control_reply(client, label="exit")
            result = decode_interactive_exit(packet, expected=self._prepared)
        except InteractiveScopeRefusal:
            self.close()
            raise
        except InteractiveScopeProtocolError as error:
            self.close()
            raise _unknown("exit", error) from error
        self._terminal_record = result
        return result

    @property
    def exit_query_fileno(self) -> int:
        """Return the owned socket descriptor only while an exit reply is pending."""
        if not self._exit_query_pending:
            raise InteractiveScopeProtocolError(
                "interactive scope exit query is not pending"
            )
        client = self._checked_client(
            action="exit query", required_state=_SessionState.RELEASED
        )
        return client.fileno()

    def begin_exit_query(self) -> None:
        """Send one ``PILQ`` and make the owned socket nonblocking for polling."""
        if self._exit_query_pending:
            raise InteractiveScopeProtocolError(
                "interactive scope exit query is already pending"
            )
        client = self._checked_client(
            action="exit query", required_state=_SessionState.RELEASED
        )
        try:
            timeout = client.gettimeout()
            client.setblocking(False)
            _send_packet(
                client,
                encode_interactive_exit_query(self._prepared),
                label="exit query",
            )
        except InteractiveScopeProtocolError:
            self.close()
            raise
        except OSError as error:
            self.close()
            raise _unknown("exit", error) from error
        self._exit_query_timeout = timeout
        self._exit_query_pending = True

    def _restore_exit_query_timeout(self) -> None:
        timeout = self._exit_query_timeout
        self._exit_query_pending = False
        self._exit_query_timeout = None
        client = self._checked_client(
            action="exit query", required_state=_SessionState.RELEASED
        )
        try:
            client.settimeout(timeout)
        except OSError as error:
            self.close()
            raise _unknown("exit", error) from error

    def poll_exit_query(self) -> InteractiveExitRecord | None:
        """Consume at most one pending native reply without blocking the relay."""
        if not self._exit_query_pending:
            raise InteractiveScopeProtocolError(
                "interactive scope exit query is not pending"
            )
        client = self._checked_client(
            action="exit query", required_state=_SessionState.RELEASED
        )
        try:
            packet = _receive_control_reply(client, label="exit")
        except BlockingIOError:
            return None
        except InteractiveScopeRefusal:
            self._restore_exit_query_timeout()
            self.close()
            raise
        except InteractiveScopeProtocolError as error:
            self._restore_exit_query_timeout()
            self.close()
            raise _unknown("exit", error) from error
        try:
            result = decode_interactive_exit(packet, expected=self._prepared)
        except InteractiveScopeRefusal:
            self._restore_exit_query_timeout()
            self.close()
            raise
        except InteractiveScopeProtocolError as error:
            self._restore_exit_query_timeout()
            self.close()
            raise _unknown("exit", error) from error
        self._restore_exit_query_timeout()
        self._terminal_record = result
        return result

    def close(self) -> None:
        """Close only the locally owned socket and pidfd; borrowed stdio stays open."""
        if self._state is _SessionState.CLOSED:
            return
        self._state = _SessionState.CLOSED
        client, pidfd = self._client, self._pidfd
        self._client = None
        self._pidfd = None
        descriptors: list[int] = [] if pidfd is None else [pidfd]
        try:
            _close_descriptors(descriptors)
        finally:
            if client is not None:
                try:
                    client.close()
                except OSError as error:
                    raise _unknown("local close", error) from error


@final
class InteractiveScopeClient:
    """Production client for the one fixed root-broker endpoint."""

    def __init__(self) -> None:
        self._endpoint = BrokerSocketEndpoint.production()

    @classmethod
    def for_test(cls, endpoint: BrokerSocketEndpoint) -> Self:
        """Build a client for an explicit unprivileged socket fixture only."""
        client: Self = object.__new__(cls)
        client._endpoint = endpoint
        return client

    def prepare(
        self, request: InteractiveLaunchRequest, *, stdio_fds: tuple[int, ...]
    ) -> InteractiveScopeSession:
        """Send one held launch request and retain the verified socket plus pidfd."""
        expected_count = request.descriptor_count
        if (
            len(stdio_fds) != expected_count
            or len(set(stdio_fds)) != len(stdio_fds)
            or any(
                type(descriptor) is not int or descriptor < 0
                for descriptor in stdio_fds
            )
        ):
            raise InteractiveScopeProtocolError(
                "interactive scope stdio descriptors are invalid"
            )
        packet = encode_interactive_launch(request)
        try:
            client = open_verified_broker_socket(
                self._endpoint, timeout_seconds=_REQUEST_TIMEOUT_SECONDS
            )
        except LocalBrokerChannelError as error:
            raise _unknown("connection", error) from error
        try:
            try:
                sent = client.sendmsg(
                    [packet],
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            struct.pack(f"{len(stdio_fds)}i", *stdio_fds),
                        )
                    ],
                )
            except OSError as error:
                raise _unknown("preparation", error) from error
            if sent != len(packet):
                raise InteractiveScopeUnknownOutcome(
                    "interactive scope preparation is unknown"
                )
            prepared, pidfd = _receive_prepared(
                client, expected_route_id=request.route_id
            )
        except InteractiveScopeRefusal:
            client.close()
            raise
        except InteractiveScopeProtocolError:
            client.close()
            raise
        return InteractiveScopeSession(client=client, pidfd=pidfd, prepared=prepared)

    def prepare_inbox(
        self, request: InteractiveLaunchRequest, *, stdio_fds: tuple[int, ...]
    ) -> InteractiveScopeSession:
        """Prepare, register, and verify an inbox before the caller can release scope."""
        session = self.prepare(request, stdio_fds=stdio_fds)
        try:
            session.begin_inbox_registration()
            deadline = time.monotonic() + (
                session.prepared.remaining_lifetime_ns / 1_000_000_000
            )
            remaining = deadline - time.monotonic()
            attempts = math.ceil(remaining / 0.025) + 1
            for attempt in range(attempts):
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise InteractiveScopeUnknownOutcome(
                        "interactive scope inbox registration expired"
                    )
                status = session.verify_inbox_registration(timeout_seconds=remaining)
                if status is InboxVerificationStatus.VERIFIED:
                    return session
                if attempt + 1 == attempts:
                    break
                delay = min(0.025, deadline - time.monotonic())
                if delay > 0.0:
                    time.sleep(delay)
            raise InteractiveScopeUnknownOutcome(
                "interactive scope inbox registration expired"
            )
        except InteractiveScopeProtocolError:
            session.close()
            raise

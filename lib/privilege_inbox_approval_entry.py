"""Installed, fixed-fd seat helper for one controller-owned inbox approval."""

from __future__ import annotations

import os
import socket
import struct
import sys
from typing import TYPE_CHECKING, final

from privilege_approval_turns import PrivilegeApprovalTurns
from privilege_enrollment import load_production_enrollment
from privilege_inbox_helper_entry import (
    SealedInboxHelperError,
    read_inbox_helper_context,
    run_sealed_inbox_helper_with_context,
)
from privilege_protocol_v2 import decode_challenge_v2, is_challenge_v4
from privilege_root_seat_session import RootSeatApprovalSession
from privilege_target_verifier import NativeTargetExchangeSignatureVerifier

if TYPE_CHECKING:
    from collections.abc import Sequence

    from privilege_enrollment import PrivilegeEnrollment, SelectedRoute
    from privilege_inbox_helper_wire import InboxHelperContext


@final
class InboxAuthenticationTurns:
    """Adapt the root-session kind boundary to the shared queue's closed kind."""

    def __init__(self, selected: SelectedRoute) -> None:
        self._turns = PrivilegeApprovalTurns(
            label="Privilege",
            requester=selected.requester.label,
            target=selected.target.label,
            seat=selected.seat.label,
            key_summary=selected.key.label,
        )

    def acquire(self, *, kind: str) -> None:
        """Acquire only the permitted privilege authentication turn."""
        if kind != "pkexec":
            raise SealedInboxHelperError("unsupported authentication turn")
        self._turns.acquire(kind="pkexec")

    def release(self) -> None:
        """Release this process's exact queue entry."""
        self._turns.release()


def enrolled_inbox_route(
    context: InboxHelperContext, enrollment: PrivilegeEnrollment
) -> SelectedRoute:
    """Require all controller bindings to agree with the root-owned v3 enrollment."""
    challenge = decode_challenge_v2(context.challenge_record)
    selecting_key = challenge.hint_key if is_challenge_v4(challenge) else challenge.selected_key
    try:
        selected = enrollment.select(
            requester=challenge.requester.decode("ascii"),
            target=challenge.target.decode("ascii"),
            seat=challenge.seat.decode("ascii"),
            key_fingerprint=selecting_key.decode("ascii"),
        )
    except UnicodeDecodeError as error:
        raise SealedInboxHelperError("inbox route identity is invalid") from error
    if (
        selected.seat.machine_id != enrollment.local_machine
        or selected.route_id != context.route_id
        or selected.route_id != challenge.route_id
        or selected.target.broker_public_key.value != context.target_broker_pin
        or selected.requester.broker_public_key.value != context.requester_broker_pin
        or selected.seat.broker_public_key.value != context.seat_broker_pin
    ):
        raise SealedInboxHelperError("inbox context differs from root enrollment")
    return selected


def run_installed_inbox_helper(endpoint: socket.socket) -> None:
    """Validate the native seat peer before accepting one bounded INIT packet."""
    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or endpoint.family != socket.AF_UNIX
        or endpoint.type & socket.SOCK_SEQPACKET != socket.SOCK_SEQPACKET
    ):
        raise SealedInboxHelperError("inbox helper requires the enrolled seat endpoint")
    _pid, peer_uid, _gid = struct.unpack(
        "3i", endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    if peer_uid != 1000:
        raise SealedInboxHelperError("inbox controller peer is not the enrolled seat")
    endpoint.settimeout(5.0)
    context = read_inbox_helper_context(endpoint)
    selected = enrolled_inbox_route(context, load_production_enrollment())
    run_sealed_inbox_helper_with_context(
        context=context,
        endpoint=endpoint,
        verifier=NativeTargetExchangeSignatureVerifier(),
        approval_session=RootSeatApprovalSession(
            turns=InboxAuthenticationTurns(selected)
        ),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Consume only fd 3; callers cannot select files, sockets, or trusted labels."""
    arguments = sys.argv[1:] if argv is None else argv
    if arguments:
        return 2
    try:
        with socket.socket(fileno=3) as endpoint:
            run_installed_inbox_helper(endpoint)
    except OSError, ValueError, RuntimeError:
        print("privilege inbox approval refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

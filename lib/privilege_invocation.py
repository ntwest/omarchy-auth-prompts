"""Inspect a target executable before binding its immutable invocation.

Inspection is unprivileged and grants no authority. The target launcher must
independently measure and hold the same executable before asking for approval.
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import TYPE_CHECKING, Protocol, final

from privilege_protocol import (
    MAX_RENDERED_COMMAND_BYTES,
    Invocation,
    validate_pkexec_strings,
)
from privilege_ssh import prepare_passenger_after_check
from privilege_target_ssh import SubprocessRelayStarter

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_ssh import (
        PreparedPassenger,
        PrivilegeSshLease,
        RuntimeInspector,
        SshRunner,
    )
    from privilege_target_ssh import PassengerPreparer, RelayStarter
    from privilege_transport import PrivateRoutePlan

_MAX_INSPECTION_BYTES = 8_192
_HEX = frozenset(b"0123456789abcdef")
_INSPECTOR = "/usr/libexec/omarchy-privilege/privilege-invocation-inspect"
_ENVIRONMENT_POLICY = hashlib.sha256(b"omarchy-stock-pkexec-environment-v1").digest()


class InvocationInspectionError(ValueError):
    """The target executable cannot be represented by one exact inspection."""


def decode_executable_inspection(packet: bytes, *, expected_path: bytes) -> bytes:
    """Read the bounded PEXI1 result without treating it as authorization."""
    if not 13 <= len(packet) <= _MAX_INSPECTION_BYTES or packet[:5] != b"PEXI\x01":
        raise InvocationInspectionError("target inspection has an invalid header")
    path_size = int.from_bytes(packet[5:9], "big")
    if not 0 < path_size <= 4_096 or path_size > len(packet) - 13:
        raise InvocationInspectionError("target inspection path is invalid")
    offset = 9 + path_size
    if packet[9:offset] != expected_path:
        raise InvocationInspectionError("target inspection changed its executable path")
    identity_size = int.from_bytes(packet[offset : offset + 4], "big")
    identity = packet[offset + 4 :]
    if (
        identity_size != 128
        or len(identity) != identity_size
        or any(value not in _HEX for value in identity)
    ):
        raise InvocationInspectionError("target executable identity is invalid")
    return identity


class InspectionCapture(Protocol):
    def capture(
        self,
        argv: tuple[str, ...],
        *,
        environment: Mapping[str, str],
        maximum_bytes: int,
        timeout_seconds: float,
    ) -> bytes:
        """Read one bounded unprivileged command output with no reconnect."""
        ...


@final
class BoundedInspectionCapture:
    """Use the existing no-auth SSH subprocess boundary for read-only metadata."""

    def __init__(self, *, starter: RelayStarter | None = None) -> None:
        self._starter = SubprocessRelayStarter() if starter is None else starter

    def capture(
        self,
        argv: tuple[str, ...],
        *,
        environment: Mapping[str, str],
        maximum_bytes: int,
        timeout_seconds: float,
    ) -> bytes:
        process = self._starter.start(argv, environment=environment)
        deadline = time.monotonic() + timeout_seconds
        output = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise InvocationInspectionError("target inspection timed out")
                chunk = process.read(
                    maximum_bytes + 1 - len(output), timeout_seconds=remaining
                )
                if not chunk:
                    break
                if len(chunk) > maximum_bytes - len(output):
                    raise InvocationInspectionError(
                        "target inspection exceeded its output limit"
                    )
                output.extend(chunk)
        except BaseException as error:
            try:
                process.close()
            except Exception as cleanup_error:
                error.add_note(f"inspection cleanup failed: {cleanup_error}")
            raise
        else:
            process.close()
            return bytes(output)


@final
class _LivePassengerPreparer:
    def prepare(
        self,
        *,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        runner: SshRunner,
        ssh: str,
        command_factory: Callable[[float], Sequence[str]],
        environment: Mapping[str, str],
    ) -> PreparedPassenger:
        return prepare_passenger_after_check(
            lease=lease,
            clock=clock,
            inspector=inspector,
            uid=uid,
            runner=runner,
            ssh=ssh,
            command_factory=command_factory,
            environment=environment,
        )


@final
class TargetInvocationInspector:
    """Measure a command through the same private master used for its later approval."""

    def __init__(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        output_machine: bytes,
        uid: int,
        runner: SshRunner,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        environment: Mapping[str, str],
        preparer: PassengerPreparer | None = None,
        capture: InspectionCapture | None = None,
    ) -> None:
        if (
            uid != 1000
            or re.fullmatch(rb"[a-z][a-z0-9-]{0,62}", output_machine) is None
        ):
            raise InvocationInspectionError(
                "inspection requires the enrolled account and output machine"
            )
        self._plan = plan
        self._lease = lease
        self._output_machine = output_machine
        self._uid = uid
        self._runner = runner
        self._clock = clock
        self._inspector = inspector
        self._environment = dict(environment)
        self._preparer = _LivePassengerPreparer() if preparer is None else preparer
        self._capture = BoundedInspectionCapture() if capture is None else capture

    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        """Return data only; PREPARE must still validate and hold the target executable."""
        validate_pkexec_strings(argv, display_limit=MAX_RENDERED_COMMAND_BYTES)
        if not argv or not argv[0].startswith(b"/") or b".." in argv[0].split(b"/"):
            raise InvocationInspectionError(
                "inspection needs a canonical absolute executable path"
            )
        if (
            self._plan.host != self._lease.host
            or self._plan.target_machine != self._lease.host.host_id
            or self._plan.selected_key_fingerprint
            != self._lease.host.identity_fingerprint
            or self._lease.owner is None
            or self._lease.control_device is None
            or self._lease.control_inode is None
        ):
            raise InvocationInspectionError(
                "inspection route and SSH master are not bound"
            )
        path = argv[0].decode("utf-8")
        prepared = self._preparer.prepare(
            lease=self._lease,
            clock=self._clock,
            inspector=self._inspector,
            uid=self._uid,
            runner=self._runner,
            ssh="/usr/bin/ssh",
            command_factory=lambda _now: (_INSPECTOR, path),
            environment=self._environment,
        )
        packet = self._capture.capture(
            prepared.argv,
            environment=prepared.environment,
            maximum_bytes=_MAX_INSPECTION_BYTES,
            timeout_seconds=5.0,
        )
        identity = decode_executable_inspection(packet, expected_path=argv[0])
        return Invocation(
            argv=argv,
            executable_path=argv[0],
            executable_identity=identity,
            working_directory=b"/",
            environment_policy=_ENVIRONMENT_POLICY,
            output_machine=self._output_machine,
            output_uid=self._uid,
        )

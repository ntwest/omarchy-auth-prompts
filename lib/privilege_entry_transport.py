"""One remote privilege entry through an already checked, retained SSH master."""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol, final

from privilege_cli import ParsedRequest, PrivilegeCLIResponse
from privilege_master_provider import SubprocessPrivilegeSshRunner
from privilege_ssh import LocalRuntimeInspector, PreparedPassenger, prepare_passenger

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_connection import ConnectionStatus, ManagedMasterProvider
    from privilege_enrollment import PrivilegeEnrollment, SelectedRoute
    from privilege_ssh import PrivilegeSshLease, RuntimeInspector, SshRunner


_REMOTE_ENTRY = "/home/ntw/.local/bin/privilege-seat"
_REMOTE_ENTRY_ARGUMENT = "--remote-entry-v1"
_SSH = "/usr/bin/ssh"
_MAGIC = b"PERE\x01"
_MACHINE_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_KEY_LABEL = re.compile(r"[0-9A-Za-z_-]{1,16}\Z")
_MAX_APPROVAL_TTL_SECONDS = 600
_MAX_ARGUMENTS = 128
_MAX_ARGUMENT_BYTES = 4_096
_MAX_REQUEST_BYTES = 16 * 1024

type EntryOperation = Literal["run", "launch"]


class EntryTransportError(ValueError):
    """A remote entry could not use the existing checked SSH master."""


@dataclass(frozen=True, slots=True)
class RemoteEntryRequest:
    """The bounded public metadata consumed by the fixed remote entrypoint."""

    operation: EntryOperation
    requester_machine: str
    target_machine: str
    seat_machine: str
    selected_key_fingerprint: str
    selected_key_label: str
    route_id: bytes
    approval_ttl_seconds: int
    argv: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DecodedRemoteEntry:
    """The hidden remote entry's exact parsed request and route selectors."""

    request: ParsedRequest
    seat_machine: str
    key_label: str
    route_id: bytes
    selected_key_fingerprint: str


class _MasterStatusProvider(Protocol):
    def status(self) -> ConnectionStatus:
        """Return only the current checked-master status without opening or renewing it."""
        ...


class _PassengerPreparer(Protocol):
    def prepare(
        self,
        *,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        runner: SshRunner,
        ssh: str,
        command: Sequence[str],
        environment: Mapping[str, str],
    ) -> PreparedPassenger:
        """Recheck the retained master and construct its one no-auth passenger."""
        ...


@final
class _CheckedPassengerPreparer:
    def prepare(
        self,
        *,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        runner: SshRunner,
        ssh: str,
        command: Sequence[str],
        environment: Mapping[str, str],
    ) -> PreparedPassenger:
        return prepare_passenger(
            lease=lease,
            clock=clock,
            inspector=inspector,
            uid=uid,
            runner=runner,
            ssh=ssh,
            command=command,
            environment=environment,
        )


class _PassengerExecutor(Protocol):
    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        """Run one prepared SSH passenger with its caller-visible streams inherited."""
        ...


@final
class SubprocessEntryPassengerExecutor:
    """Execute one already checked passenger without changing its standard streams."""

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        try:
            completed = subprocess.run(
                argv,
                stdin=None,
                stdout=None,
                stderr=None,
                env=dict(environment),
                close_fds=True,
                check=False,
            )
        except OSError:
            return 255
        return completed.returncode


def _operation_byte(operation: EntryOperation) -> int:
    if operation == "run":
        return 1
    if operation == "launch":
        return 2
    raise EntryTransportError("remote entry operation is invalid")


def _decode_operation(value: int) -> EntryOperation:
    if value == 1:
        return "run"
    if value == 2:
        return "launch"
    raise EntryTransportError("remote entry operation is invalid")


def _valid_machine(value: str) -> bool:
    return _MACHINE_ID.fullmatch(value) is not None


def _validate_request(request: RemoteEntryRequest) -> None:
    _operation_byte(request.operation)
    if (
        not _valid_machine(request.requester_machine)
        or not _valid_machine(request.target_machine)
        or not _valid_machine(request.seat_machine)
        or _FINGERPRINT.fullmatch(request.selected_key_fingerprint) is None
        or _KEY_LABEL.fullmatch(request.selected_key_label) is None
        or len(request.route_id) != 16
        or not any(request.route_id)
        or not 0 < request.approval_ttl_seconds <= _MAX_APPROVAL_TTL_SECONDS
        or not 0 < len(request.argv) <= _MAX_ARGUMENTS
    ):
        raise EntryTransportError("remote entry metadata is invalid")


def _append_short_string(encoded: bytearray, value: str) -> None:
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as error:
        raise EntryTransportError("remote entry metadata is not ASCII") from error
    if not 0 < len(raw) <= 255:
        raise EntryTransportError("remote entry metadata field is too large")
    encoded.append(len(raw))
    encoded.extend(raw)


def encode_remote_entry_request(request: RemoteEntryRequest) -> bytes:
    """Encode exact route metadata and arbitrary UTF-8 argv without a remote shell."""
    _validate_request(request)
    encoded = bytearray(_MAGIC)
    encoded.append(_operation_byte(request.operation))
    encoded.extend(request.approval_ttl_seconds.to_bytes(2, "big"))
    encoded.extend(request.route_id)
    _append_short_string(encoded, request.requester_machine)
    _append_short_string(encoded, request.target_machine)
    _append_short_string(encoded, request.seat_machine)
    _append_short_string(encoded, request.selected_key_fingerprint)
    _append_short_string(encoded, request.selected_key_label)
    encoded.extend(len(request.argv).to_bytes(2, "big"))
    for argument in request.argv:
        try:
            raw = argument.encode("utf-8")
        except UnicodeEncodeError as error:
            raise EntryTransportError("remote entry argument is not UTF-8") from error
        if len(raw) > _MAX_ARGUMENT_BYTES:
            raise EntryTransportError("remote entry argument is too large")
        encoded.extend(len(raw).to_bytes(2, "big"))
        encoded.extend(raw)
    if len(encoded) > _MAX_REQUEST_BYTES:
        raise EntryTransportError("remote entry metadata is too large")
    return bytes(encoded)


def _take_short_string(packet: bytes, offset: int) -> tuple[str, int]:
    if offset >= len(packet):
        raise EntryTransportError("remote entry metadata is truncated")
    size = packet[offset]
    offset += 1
    end = offset + size
    if size == 0 or end > len(packet):
        raise EntryTransportError("remote entry metadata is truncated")
    try:
        return packet[offset:end].decode("ascii"), end
    except UnicodeDecodeError as error:
        raise EntryTransportError("remote entry metadata is not ASCII") from error


def decode_remote_entry_request(packet: bytes) -> DecodedRemoteEntry:
    """Decode exactly one bounded remote-entry metadata frame."""
    if not len(_MAGIC) + 1 + 2 + 16 + 4 + 2 <= len(packet) <= _MAX_REQUEST_BYTES:
        raise EntryTransportError("remote entry metadata has invalid length")
    if packet[: len(_MAGIC)] != _MAGIC:
        raise EntryTransportError("remote entry metadata has invalid magic")
    offset = len(_MAGIC)
    operation = _decode_operation(packet[offset])
    offset += 1
    approval_ttl_seconds = int.from_bytes(packet[offset : offset + 2], "big")
    offset += 2
    route_id = packet[offset : offset + 16]
    offset += 16
    requester_machine, offset = _take_short_string(packet, offset)
    target_machine, offset = _take_short_string(packet, offset)
    seat_machine, offset = _take_short_string(packet, offset)
    selected_key_fingerprint, offset = _take_short_string(packet, offset)
    selected_key_label, offset = _take_short_string(packet, offset)
    if offset + 2 > len(packet):
        raise EntryTransportError("remote entry metadata is truncated")
    count = int.from_bytes(packet[offset : offset + 2], "big")
    offset += 2
    if not 0 < count <= _MAX_ARGUMENTS:
        raise EntryTransportError("remote entry argument count is invalid")
    argv: list[str] = []
    for _ in range(count):
        if offset + 2 > len(packet):
            raise EntryTransportError("remote entry metadata is truncated")
        size = int.from_bytes(packet[offset : offset + 2], "big")
        offset += 2
        end = offset + size
        if size > _MAX_ARGUMENT_BYTES or end > len(packet):
            raise EntryTransportError("remote entry argument is invalid")
        try:
            argv.append(packet[offset:end].decode("utf-8"))
        except UnicodeDecodeError as error:
            raise EntryTransportError("remote entry argument is not UTF-8") from error
        offset = end
    if offset != len(packet):
        raise EntryTransportError("remote entry metadata has trailing bytes")
    request = RemoteEntryRequest(
        operation=operation,
        requester_machine=requester_machine,
        target_machine=target_machine,
        seat_machine=seat_machine,
        selected_key_fingerprint=selected_key_fingerprint,
        selected_key_label=selected_key_label,
        route_id=route_id,
        approval_ttl_seconds=approval_ttl_seconds,
        argv=tuple(argv),
    )
    _validate_request(request)
    return DecodedRemoteEntry(
        request=ParsedRequest(
            operation=request.operation,
            on=request.requester_machine,
            target=request.target_machine,
            allowed_targets=(),
            selected_key=request.selected_key_label,
            route_ttl_seconds=None,
            approval_ttl_seconds=(
                request.approval_ttl_seconds if request.operation == "run" else None
            ),
            argv=request.argv,
            request_id=None,
            attach_existing=False,
            replace_route=False,
        ),
        seat_machine=request.seat_machine,
        key_label=request.selected_key_label,
        route_id=request.route_id,
        selected_key_fingerprint=request.selected_key_fingerprint,
    )


def _remote_request_from_cli(
    request: ParsedRequest, selected: SelectedRoute
) -> RemoteEntryRequest:
    if request.operation == "run":
        operation: EntryOperation = "run"
    elif request.operation == "launch":
        operation = "launch"
    else:
        raise EntryTransportError(
            "remote entry request differs from the selected route"
        )
    if (
        request.on != selected.requester.machine_id
        or request.target != selected.requester.machine_id
        or request.selected_key not in {None, selected.key.label}
    ):
        raise EntryTransportError(
            "remote entry request differs from the selected route"
        )
    approval_ttl_seconds = (
        120 if request.approval_ttl_seconds is None else request.approval_ttl_seconds
    )
    remote = RemoteEntryRequest(
        operation=operation,
        requester_machine=selected.requester.machine_id,
        target_machine=selected.requester.machine_id,
        seat_machine=selected.seat.machine_id,
        selected_key_fingerprint=selected.key.fingerprint,
        selected_key_label=selected.key.label,
        route_id=selected.route_id,
        approval_ttl_seconds=approval_ttl_seconds,
        argv=request.argv,
    )
    _validate_request(remote)
    return remote


def run_remote_entry(
    request: ParsedRequest,
    selected: SelectedRoute,
    lease: PrivilegeSshLease,
    *,
    clock: Callable[[], float] = time.monotonic,
    uid: int | None = None,
    inspector: RuntimeInspector | None = None,
    runner: SshRunner | None = None,
    preparer: _PassengerPreparer | None = None,
    executor: _PassengerExecutor | None = None,
) -> PrivilegeCLIResponse:
    """Run one hidden remote entry after the caller independently checked the master."""
    remote = _remote_request_from_cli(request, selected)
    try:
        prepared = (
            _CheckedPassengerPreparer() if preparer is None else preparer
        ).prepare(
            lease=lease,
            clock=clock,
            inspector=LocalRuntimeInspector() if inspector is None else inspector,
            uid=os.getuid() if uid is None else uid,
            runner=SubprocessPrivilegeSshRunner() if runner is None else runner,
            ssh=_SSH,
            command=(
                _REMOTE_ENTRY,
                _REMOTE_ENTRY_ARGUMENT,
                encode_remote_entry_request(remote).hex(),
            ),
            environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
        )
    except ValueError:
        return PrivilegeCLIResponse(
            exit_status=69,
            diagnostic="checked SSH master refused remote entry",
        )
    result = (SubprocessEntryPassengerExecutor() if executor is None else executor).run(
        prepared.argv, environment=prepared.environment
    )
    exit_status = _normalized_exit_status(result)
    return PrivilegeCLIResponse(
        exit_status=exit_status,
        diagnostic=(
            "remote entry outcome is unknown; command was not resubmitted"
            if exit_status == 74
            else None
        ),
    )


@final
class ExistingEntryTransport:
    """Use exactly one existing master for a one-shot remote run or launch request."""

    def __init__(
        self,
        *,
        enrollment: PrivilegeEnrollment,
        selected_route: SelectedRoute,
        master_provider: ManagedMasterProvider | _MasterStatusProvider,
        clock: Callable[[], float] = time.monotonic,
        uid: int | None = None,
        inspector: RuntimeInspector | None = None,
        runner: SshRunner | None = None,
        preparer: _PassengerPreparer | None = None,
        executor: _PassengerExecutor | None = None,
    ) -> None:
        self._enrollment = enrollment
        self._selected_route = selected_route
        self._master_provider = master_provider
        self._clock = clock
        self._uid = os.getuid() if uid is None else uid
        self._inspector = LocalRuntimeInspector() if inspector is None else inspector
        self._runner = SubprocessPrivilegeSshRunner() if runner is None else runner
        self._preparer = _CheckedPassengerPreparer() if preparer is None else preparer
        self._executor = (
            SubprocessEntryPassengerExecutor() if executor is None else executor
        )

    def run(
        self,
        *,
        operation: EntryOperation,
        argv: Sequence[str],
        approval_ttl_seconds: int,
    ) -> int:
        """Check the retained master once, run one passenger, and never resubmit it."""
        request = RemoteEntryRequest(
            operation=operation,
            requester_machine=self._selected_route.requester.machine_id,
            target_machine=self._selected_route.target.machine_id,
            seat_machine=self._enrollment.local_machine,
            selected_key_fingerprint=self._selected_route.key.fingerprint,
            selected_key_label=self._selected_route.key.label,
            route_id=self._selected_route.route_id,
            approval_ttl_seconds=approval_ttl_seconds,
            argv=tuple(argv),
        )
        _validate_request(request)
        if (
            request.target_machine != request.requester_machine
            or self._selected_route.seat.machine_id != request.seat_machine
        ):
            raise EntryTransportError(
                "remote entry route does not match the local seat"
            )
        status = self._master_provider.status()
        if (
            status.state != "connected"
            or status.lease is None
            or status.remaining_seconds < approval_ttl_seconds
        ):
            raise EntryTransportError(
                "checked SSH master is unavailable for remote entry"
            )
        command = (
            _REMOTE_ENTRY,
            _REMOTE_ENTRY_ARGUMENT,
            encode_remote_entry_request(request).hex(),
        )
        try:
            prepared = self._preparer.prepare(
                lease=status.lease,
                clock=self._clock,
                inspector=self._inspector,
                uid=self._uid,
                runner=self._runner,
                ssh=_SSH,
                command=command,
                environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
            )
        except ValueError as error:
            raise EntryTransportError(
                "checked SSH master refused remote entry"
            ) from error
        return _normalized_exit_status(
            self._executor.run(prepared.argv, environment=prepared.environment)
        )


def _normalized_exit_status(return_code: int) -> int:
    if return_code < 0:
        return_code = 128 - return_code
    if not 0 <= return_code <= 255 or return_code == 255:
        return 74
    return return_code

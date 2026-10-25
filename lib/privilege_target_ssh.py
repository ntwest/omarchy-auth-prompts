"""Persistent target-exchange frames over one checked, no-agent SSH relay."""

from __future__ import annotations

import math
import os
import select
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_protocol import MAX_FRAME_BYTES
from privilege_ssh import (
    ColdPrivilegeConnection,
    PreparedPassenger,
    PrivilegeSshLease,
    prepare_passenger_after_check,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_ssh import RuntimeInspector, SshRunner
    from privilege_transport import PrivateRoutePlan

_IO_TIMEOUT_SECONDS = 5.0
_MAX_RELAY_LIFETIME_SECONDS = 600


class TargetExchangeSshError(ValueError):
    """The persistent target-exchange SSH relay could not be opened safely."""


class TargetExchangeSshUnknownOutcome(TargetExchangeSshError):
    """One stream exchange ended without a target-signed result and cannot retry."""


class RelayProcess(Protocol):
    """One already-started persistent SSH relay process with binary standard streams."""

    def write(self, data: bytes, *, timeout_seconds: float) -> None:
        """Write all data or raise without retrying the target exchange."""
        ...

    def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
        """Read at most the requested bytes, with EOF represented by an empty value."""
        ...

    def close(self) -> None:
        """Close the relay's input and release its process resources."""
        ...


class RelayStarter(Protocol):
    """The production boundary that starts one no-auth SSH passenger process."""

    def start(
        self, argv: tuple[str, ...], *, environment: Mapping[str, str]
    ) -> RelayProcess:
        """Start exactly one relay and return its bounded binary streams."""
        ...


class PassengerPreparer(Protocol):
    """Validate the already-open private master before starting its one passenger."""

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
        """Return only a checked no-auth passenger command and sterile environment."""
        ...


@final
class _DefaultPassengerPreparer:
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
class _PopenRelayProcess:
    """A bounded process-pipe adapter that never retries a partial exchange."""

    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        if process.stdin is None or process.stdout is None:
            raise TargetExchangeSshError(
                "SSH relay did not provide binary standard streams"
            )
        self._process = process
        self._input_fd = process.stdin.fileno()
        self._output_fd = process.stdout.fileno()
        self._closed = False

    @staticmethod
    def _ready(descriptor: int, *, write: bool, timeout_seconds: float) -> bool:
        readable, writable, _ = select.select(
            [] if write else [descriptor],
            [descriptor] if write else [],
            [],
            timeout_seconds,
        )
        return bool(writable if write else readable)

    def write(self, data: bytes, *, timeout_seconds: float) -> None:
        if self._closed:
            raise OSError("SSH relay is closed")
        offset = 0
        while offset < len(data):
            if not self._ready(
                self._input_fd, write=True, timeout_seconds=timeout_seconds
            ):
                raise OSError("SSH relay write timed out")
            count = os.write(self._input_fd, data[offset:])
            if count <= 0:
                raise OSError("SSH relay write failed")
            offset += count

    def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
        if self._closed:
            raise OSError("SSH relay is closed")
        if not self._ready(
            self._output_fd, write=False, timeout_seconds=timeout_seconds
        ):
            raise OSError("SSH relay read timed out")
        return os.read(self._output_fd, maximum_bytes)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._process.stdin is not None:
            self._process.stdin.close()
        try:
            self._process.wait(timeout=_IO_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            self._process.terminate()
            try:
                self._process.wait(timeout=_IO_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=_IO_TIMEOUT_SECONDS)


@final
class SubprocessRelayStarter:
    """Start one dedicated SSH passenger with no inherited authentication state."""

    def start(
        self, argv: tuple[str, ...], *, environment: Mapping[str, str]
    ) -> RelayProcess:
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=dict(environment),
                start_new_session=True,
                close_fds=True,
            )
        except OSError as error:
            raise TargetExchangeSshError(
                "could not start target-exchange SSH relay"
            ) from error
        return _PopenRelayProcess(process)


def _read_exact(process: RelayProcess, size: int) -> bytes:
    contents = bytearray()
    while len(contents) < size:
        chunk = process.read(size - len(contents), timeout_seconds=_IO_TIMEOUT_SECONDS)
        if not chunk or len(chunk) > size - len(contents):
            raise TargetExchangeSshUnknownOutcome(
                "target-exchange SSH relay frame ended early"
            )
        contents.extend(chunk)
    return bytes(contents)


def _relay_lifetime(lease: PrivilegeSshLease, *, now: float) -> int:
    if not math.isfinite(now) or now >= lease.deadline_monotonic:
        raise ColdPrivilegeConnection("privilege SSH connection is expired")
    remaining = math.floor(lease.deadline_monotonic - now)
    if not remaining > 0:
        raise ColdPrivilegeConnection("privilege SSH connection is expired")
    return min(remaining, _MAX_RELAY_LIFETIME_SECONDS)


@dataclass(slots=True)
class TargetExchangeSshChannel:
    """One persistent, checked SSH stream for a multi-step target-exchange session.

    SSH authenticates the enrolled host through the lease. The caller must still
    verify each target broker signature through ``NativeTargetExchangeSignatureVerifier``.
    This transport carries opaque PTX frames and never creates another SSH session.
    """

    plan: PrivateRoutePlan
    lease: PrivilegeSshLease
    ssh: str
    clock: Callable[[], float]
    uid: int
    inspector: RuntimeInspector
    runner: SshRunner
    environment: Mapping[str, str]
    preparer: PassengerPreparer | None = None
    starter: RelayStarter | None = None
    _process: RelayProcess | None = None
    _closed: bool = False

    def __post_init__(self) -> None:
        active_preparer = (
            _DefaultPassengerPreparer() if self.preparer is None else self.preparer
        )
        prepared = active_preparer.prepare(
            lease=self.lease,
            clock=self.clock,
            inspector=self.inspector,
            uid=self.uid,
            runner=self.runner,
            ssh=self.ssh,
            command_factory=lambda now: self.plan.scoped_relay_command(
                self.lease,
                ssh=self.ssh,
                lifetime_seconds=_relay_lifetime(self.lease, now=now),
            )[-3:],
            environment=self.environment,
        )
        active_starter = (
            SubprocessRelayStarter() if self.starter is None else self.starter
        )
        self._process = active_starter.start(
            prepared.argv, environment=prepared.environment
        )
        try:
            self._require_current_lease()
        except ColdPrivilegeConnection:
            self.close()
            raise

    def exchange(self, request: bytes) -> bytes:
        """Exchange one bounded opaque PTX frame without reconnecting or retrying."""
        if self._closed or self._process is None:
            raise TargetExchangeSshUnknownOutcome("target-exchange SSH relay is closed")
        self._require_current_lease()
        if not request or len(request) > MAX_FRAME_BYTES:
            raise TargetExchangeSshUnknownOutcome(
                "target-exchange request has invalid length"
            )
        try:
            self._process.write(
                len(request).to_bytes(4, "big") + request,
                timeout_seconds=_IO_TIMEOUT_SECONDS,
            )
            response_size = int.from_bytes(_read_exact(self._process, 4), "big")
            if not 0 < response_size <= MAX_FRAME_BYTES:
                raise TargetExchangeSshUnknownOutcome(
                    "target-exchange SSH relay response length is invalid"
                )
            return _read_exact(self._process, response_size)
        except (OSError, ValueError, TargetExchangeSshUnknownOutcome) as error:
            self.close()
            raise TargetExchangeSshUnknownOutcome(
                "target-exchange SSH relay ended without a verified response"
            ) from error

    def _require_current_lease(self) -> None:
        now = self.clock()
        if not math.isfinite(now) or now >= self.lease.deadline_monotonic:
            self.close()
            raise ColdPrivilegeConnection("privilege SSH connection is expired")

    def close(self) -> None:
        """Close this one SSH stream; a later request must open a separately checked session."""
        if self._closed:
            return
        self._closed = True
        if self._process is not None:
            self._process.close()

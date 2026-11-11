"""One-shot remote root-broker route lifecycle over a checked private master.

Each exchange uses the fixed remote ``privilege-broker-relay`` command.  The
caller supplies the root-enrolled route plan and an already verified private
master lease; this module neither establishes SSH nor selects credentials.
"""

from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING, Protocol, final

from privilege_local_channel import MAX_PACKET_BYTES
from privilege_master_provider import SubprocessPrivilegeSshRunner
from privilege_route_client import (
    BrokerRouteRefusal,
    OpenRoute,
    RouteClient,
    RouteLease,
)
from privilege_ssh import LocalRuntimeInspector
from privilege_target_ssh import SubprocessRelayStarter
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_enrollment import SelectedRoute
    from privilege_ssh import (
        PreparedPassenger,
        PrivilegeSshLease,
        RuntimeInspector,
        SshRunner,
    )
    from privilege_target_ssh import PassengerPreparer, RelayProcess, RelayStarter


_IO_TIMEOUT_SECONDS = 5.0
_SSH = "/usr/bin/ssh"


class RemoteBrokerExchangeError(ValueError):
    """A one-shot remote root-broker exchange could not complete safely."""


class RemoteBrokerUnknownOutcome(RemoteBrokerExchangeError):
    """A remote route operation ended without an outcome that permits retry."""


class RemoteBrokerRouteError(ValueError):
    """The remote route lease does not remain bound to the local direct route."""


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
        command_factory: Callable[[float], Sequence[str]],
        environment: Mapping[str, str],
    ) -> PreparedPassenger:
        """Return a checked no-auth SSH passenger for the fixed relay command."""
        ...


class RemoteBrokerExchangeFactory(Protocol):
    def __call__(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _PacketExchange:
        """Build one one-shot, checked exchange for the exact route and master."""
        ...


class _PacketExchange(Protocol):
    def exchange(self, message: bytes) -> bytes:
        """Exchange one packet without reconnecting or retrying the packet."""
        ...


def _read_exact(process: RelayProcess, size: int) -> bytes:
    contents = bytearray()
    while len(contents) < size:
        try:
            chunk = process.read(
                size - len(contents), timeout_seconds=_IO_TIMEOUT_SECONDS
            )
        except OSError as error:
            raise RemoteBrokerUnknownOutcome(
                "remote broker relay read failed before a complete response"
            ) from error
        if not chunk or len(chunk) > size - len(contents):
            raise RemoteBrokerUnknownOutcome(
                "remote broker relay response ended before its frame completed"
            )
        contents.extend(chunk)
    return bytes(contents)


def _require_packet(message: bytes, *, label: str) -> None:
    if not message or len(message) > MAX_PACKET_BYTES:
        raise RemoteBrokerExchangeError(f"remote broker {label} has invalid length")


def existing_broker_exchange(
    selected: SelectedRoute, lease: PrivilegeSshLease
) -> RemoteBrokerSshExchange:
    """Compose only an existing enrolled master; no authentication or renewal."""
    return RemoteBrokerSshExchange(
        plan=PrivateRoutePlan.from_selected_route(selected),
        lease=lease,
        clock=time.monotonic,
        uid=os.getuid(),
        inspector=LocalRuntimeInspector(),
        runner=SubprocessPrivilegeSshRunner(),
        environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
    )


@final
class RemoteBrokerSshExchange:
    """Carry one broker packet through the fixed relay on one checked SSH master."""

    def __init__(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        uid: int,
        inspector: RuntimeInspector,
        runner: SshRunner,
        environment: Mapping[str, str],
        preparer: PassengerPreparer | None = None,
        starter: RelayStarter | None = None,
    ) -> None:
        if lease.host != plan.host:
            raise RemoteBrokerExchangeError(
                "remote broker lease does not match the enrolled route"
            )
        self._plan = plan
        self._lease = lease
        self._clock = clock
        self._uid = uid
        self._inspector = inspector
        self._runner = runner
        self._environment = dict(environment)
        self._preparer = preparer
        self._starter = starter

    def exchange(self, message: bytes) -> bytes:
        """Exchange one bounded packet through one no-auth fixed relay passenger."""
        _require_packet(message, label="request")
        prepared = self._prepare()
        starter = SubprocessRelayStarter() if self._starter is None else self._starter
        try:
            process = starter.start(prepared.argv, environment=prepared.environment)
        except OSError as error:
            raise RemoteBrokerUnknownOutcome(
                "could not start the checked remote broker relay"
            ) from error
        primary_error: BaseException | None = None
        try:
            process.write(
                len(message).to_bytes(4, "big") + message,
                timeout_seconds=_IO_TIMEOUT_SECONDS,
            )
            response_size = int.from_bytes(_read_exact(process, 4), "big")
            if not 0 < response_size <= MAX_PACKET_BYTES:
                raise RemoteBrokerUnknownOutcome(
                    "remote broker relay response length is invalid"
                )
            response = _read_exact(process, response_size)
            _require_packet(response, label="response")
            return response
        except OSError as error:
            unknown = RemoteBrokerUnknownOutcome(
                "remote broker relay ended without a complete response"
            )
            primary_error = unknown
            raise unknown from error
        except BaseException as error:
            primary_error = error
            raise
        finally:
            try:
                process.close()
            except BaseException as error:
                if primary_error is not None:
                    primary_error.add_note(
                        f"remote broker relay cleanup also failed: {error}"
                    )
                else:
                    raise RemoteBrokerUnknownOutcome(
                        "remote broker relay cleanup failed after its response"
                    ) from error

    def _prepare(self) -> PreparedPassenger:
        preparer: _PassengerPreparer
        if self._preparer is None:
            preparer = _ProductionPassengerPreparer()
        else:
            preparer = self._preparer
        return preparer.prepare(
            lease=self._lease,
            clock=self._clock,
            inspector=self._inspector,
            uid=self._uid,
            runner=self._runner,
            ssh=_SSH,
            command_factory=lambda _now: self._plan.relay_command(
                self._lease, ssh=_SSH
            )[-1:],
            environment=self._environment,
        )


@final
class _ProductionPassengerPreparer:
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
        from privilege_ssh import prepare_passenger_after_check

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
class RemoteBrokerRouteLifecycle:
    """Open and close the remote broker's exact counterpart to one local route."""

    def __init__(
        self,
        *,
        route: SelectedRoute,
        local_lease: RouteLease,
        plan: PrivateRoutePlan,
        ssh_lease: PrivilegeSshLease,
        exchange_factory: RemoteBrokerExchangeFactory,
    ) -> None:
        expected_plan = PrivateRoutePlan.from_selected_route(route)
        if (
            plan != expected_plan
            or ssh_lease.host != expected_plan.host
            or local_lease.route_id != route.route_id
            or local_lease.selected_key != route.key.fingerprint.encode("ascii")
            or local_lease.remaining_lifetime_ns <= 0
        ):
            raise RemoteBrokerRouteError(
                "remote broker route does not match the locally opened direct route"
            )
        self._route = route
        self._local_lease = local_lease
        self._plan = plan
        self._ssh_lease = ssh_lease
        self._exchange_factory = exchange_factory
        self._remote_lease: RouteLease | None = None

    def open(self) -> None:
        """Open the remote broker lease before the scoped target relay launches."""
        if self._remote_lease is not None:
            raise RemoteBrokerRouteError("remote broker route is already open")
        request = OpenRoute(
            route_id=self._route.route_id,
            requested_lifetime_ns=self._local_lease.remaining_lifetime_ns,
            selected_key=self._local_lease.selected_key,
        )
        try:
            lease = self._client().open(request)
            self._require_open_lease(lease)
        except BrokerRouteRefusal:
            raise
        except (OSError, ValueError) as error:
            unknown = RemoteBrokerUnknownOutcome(
                "remote broker route open has unknown state; do not retry"
            )
            self._close_after_unknown_open(unknown)
            raise unknown from error
        self._remote_lease = lease

    def close(self) -> None:
        """Close only the remote route lease opened by this lifecycle."""
        remote_lease = self._remote_lease
        if remote_lease is None:
            raise RemoteBrokerRouteError("remote broker route was not opened")
        try:
            self._close_exact(route_id=remote_lease.route_id)
        except BrokerRouteRefusal:
            if any(
                lease.route_id == remote_lease.route_id
                for lease in self._client().list_routes()
            ):
                raise
        self._remote_lease = None

    def _client(self) -> RouteClient:
        return RouteClient(
            transport=self._exchange_factory(plan=self._plan, lease=self._ssh_lease)
        )

    def _require_open_lease(self, lease: RouteLease) -> None:
        if (
            lease.route_id != self._local_lease.route_id
            or lease.selected_key != self._local_lease.selected_key
            or not 0
            < lease.remaining_lifetime_ns
            <= self._local_lease.remaining_lifetime_ns
        ):
            raise RemoteBrokerRouteError(
                "remote broker opened a lease different from the local direct route"
            )

    def _close_exact(self, *, route_id: bytes) -> None:
        closed = self._client().close(route_id)
        if (
            closed.route_id != self._local_lease.route_id
            or closed.selected_key != self._local_lease.selected_key
            or closed.remaining_lifetime_ns != 0
        ):
            raise RemoteBrokerRouteError(
                "remote broker closed a lease different from the direct route"
            )

    def _close_after_unknown_open(self, primary_error: BaseException) -> None:
        try:
            self._close_exact(route_id=self._local_lease.route_id)
        except BaseException as cleanup_error:
            primary_error.add_note(
                f"remote broker unknown-open cleanup also failed: {cleanup_error}"
            )

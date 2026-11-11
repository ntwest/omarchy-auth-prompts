"""Remote root-broker route lifecycle contracts."""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_enrollment import (
    KeyEnrollment,
    MachineEnrollment,
    PrivilegeEnrollment,
    RouteEnrollment,
    SelectedRoute,
)
from privilege_protocol import PublicKey
from privilege_remote_broker import (
    RemoteBrokerRouteLifecycle,
    RemoteBrokerSshExchange,
    RemoteBrokerUnknownOutcome,
)
from privilege_route_client import (
    BrokerRouteRefusal,
    OpenRoute,
    RouteLease,
    encode_open,
)
from privilege_ssh import (
    PreparedPassenger,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_ssh import RuntimeEntry, RuntimeInspector, SshRunner


_RELAY = "/usr/libexec/omarchy-privilege/privilege-broker-relay"


def _security_key_public(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    return (
        f"{kind.decode()} {base64.b64encode(blob).decode()}",
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
    )


def _route() -> SelectedRoute:
    public, fingerprint = _security_key_public(6)
    main = MachineEnrollment("main", "Main", PublicKey(b"m" * 51))
    laptop = MachineEnrollment("laptop", "Laptop", PublicKey(b"l" * 51))
    key = KeyEnrollment(fingerprint, "0406", public)
    route = RouteEnrollment(
        route_id=b"r" * 16,
        requester="main",
        target="main",
        seat="laptop",
        allowed_fingerprints=(fingerprint,),
        address="100.64.0.12",
        port=22,
        host_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 main",
        identity_files={fingerprint: Path("/home/ntw/.ssh/id_ed25519_sk_0406")},
    )
    return PrivilegeEnrollment(
        machines={"main": main, "laptop": laptop},
        keys={fingerprint: key},
        routes={("main", "main", "laptop"): route},
        local_machine="laptop",
    ).select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )


def _lease(route: SelectedRoute, tmp_path: Path) -> PrivilegeSshLease:
    return replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
            host=route.host,
            now=10.0,
            lifetime_seconds=120,
        ),
        owner=ProcessEntry(123, 9, 1000),
        control_device=1,
        control_inode=2,
    )


@dataclass
class _Preparer:
    commands: list[tuple[str, ...]] = field(default_factory=list)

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
        del lease, inspector, uid, runner, ssh, environment
        self.commands.append(tuple(command_factory(clock())))
        return PreparedPassenger(
            argv=("/usr/bin/ssh", "fixture"), environment={"SAFE": "yes"}
        )


@dataclass
class _Process:
    chunks: list[bytes]
    writes: list[bytes] = field(default_factory=list)
    closed: bool = False
    write_failure: OSError | None = None
    close_failure: BaseException | None = None

    def write(self, data: bytes, *, timeout_seconds: float) -> None:
        assert timeout_seconds > 0.0
        if self.write_failure is not None:
            raise self.write_failure
        self.writes.append(data)

    def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
        assert timeout_seconds > 0.0
        if not self.chunks:
            return b""
        chunk = self.chunks[0]
        if len(chunk) <= maximum_bytes:
            return self.chunks.pop(0)
        self.chunks[0] = chunk[maximum_bytes:]
        return chunk[:maximum_bytes]

    def close(self) -> None:
        self.closed = True
        if self.close_failure is not None:
            raise self.close_failure


@dataclass
class _Starter:
    process: _Process
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)

    def start(
        self, argv: tuple[str, ...], *, environment: Mapping[str, str]
    ) -> _Process:
        self.calls.append((argv, dict(environment)))
        return self.process


@dataclass
class _UnusedRuntime:
    def inspect(self, path: Path) -> RuntimeEntry:
        raise AssertionError(path)

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        raise AssertionError(pid)


@dataclass
class _UnusedRunner:
    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        del argv, environment
        raise AssertionError("injected preparer must avoid a second master check")


def _frame(packet: bytes) -> list[bytes]:
    framed = len(packet).to_bytes(4, "big") + packet
    return [framed[:3], framed[3:]]


def test_exchange_uses_one_checked_passenger_for_one_fixed_relay_packet(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    request = b"PRPC\x01\x07"
    response = b"PRPS\x01\x07\x00\x00\x00\x04\x00\x00\x00\x00"
    preparer = _Preparer()
    process = _Process(_frame(response))
    starter = _Starter(process)

    exchange = RemoteBrokerSshExchange(
        plan=plan,
        lease=_lease(route, tmp_path),
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={"SSH_AUTH_SOCK": "must-not-pass"},
        preparer=preparer,
        starter=starter,
    )

    assert exchange.exchange(request) == response
    assert preparer.commands == [(_RELAY,)]
    assert starter.calls == [(("/usr/bin/ssh", "fixture"), {"SAFE": "yes"})]
    assert process.writes == [len(request).to_bytes(4, "big") + request]
    assert process.closed


def test_exchange_refuses_a_partial_response_without_a_second_passenger(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    process = _Process([b"\x00\x00\x00\x05", b"abc"])
    starter = _Starter(process)
    exchange = RemoteBrokerSshExchange(
        plan=plan,
        lease=_lease(route, tmp_path),
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=starter,
    )

    with pytest.raises(RemoteBrokerUnknownOutcome, match="ended before"):
        exchange.exchange(b"PRPC\x01\x07")
    assert len(starter.calls) == 1
    assert process.closed


@pytest.mark.parametrize(
    "cleanup_error", [KeyboardInterrupt(), SystemExit(9)], ids=["interrupt", "exit"]
)
def test_exchange_retains_its_unknown_outcome_when_cleanup_is_process_control(
    tmp_path: Path, cleanup_error: BaseException
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    process = _Process(
        [],
        write_failure=OSError("write failed"),
        close_failure=cleanup_error,
    )
    exchange = RemoteBrokerSshExchange(
        plan=plan,
        lease=_lease(route, tmp_path),
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedRuntime(),
        runner=_UnusedRunner(),
        environment={},
        preparer=_Preparer(),
        starter=_Starter(process),
    )

    with pytest.raises(RemoteBrokerUnknownOutcome) as raised:
        exchange.exchange(b"PRPC\x01\x07")
    assert raised.value.__notes__ == [
        f"remote broker relay cleanup also failed: {cleanup_error}"
    ]
    assert process.closed


def _reply(operation: int, payload: bytes) -> bytes:
    return b"PRPS\x01" + bytes((operation,)) + len(payload).to_bytes(4, "big") + payload


def _lease_payload(route: SelectedRoute, lifetime: int) -> bytes:
    selected_key = route.key.fingerprint.encode("ascii")
    return (
        route.route_id
        + lifetime.to_bytes(8, "big")
        + len(selected_key).to_bytes(4, "big")
        + selected_key
    )


def _list_payload(*leases: RouteLease) -> bytes:
    contents = bytearray(len(leases).to_bytes(4, "big"))
    for lease in leases:
        contents.extend(lease.route_id)
        contents.extend(lease.remaining_lifetime_ns.to_bytes(8, "big"))
        contents.extend(len(lease.selected_key).to_bytes(4, "big"))
        contents.extend(lease.selected_key)
    return bytes(contents)


@dataclass
class _RouteExchange:
    response: bytes
    requests: list[bytes] = field(default_factory=list)
    failure: BaseException | None = None

    def exchange(self, message: bytes) -> bytes:
        self.requests.append(message)
        if self.failure is not None:
            raise self.failure
        return self.response


def test_lifecycle_opens_then_closes_the_remote_lease_with_the_same_plan_and_master(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    open_exchange = _RouteExchange(_reply(1, _lease_payload(route, 119_000_000_000)))
    close_exchange = _RouteExchange(_reply(9, _lease_payload(route, 0)))
    factories: list[tuple[PrivateRoutePlan, PrivilegeSshLease]] = []

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        factories.append((plan, lease))
        return open_exchange if len(factories) == 1 else close_exchange

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    lifecycle.open()
    lifecycle.close()

    assert factories == [(plan, lease), (plan, lease)]
    assert open_exchange.requests == [
        encode_open(
            OpenRoute(
                route.route_id,
                local_lease.remaining_lifetime_ns,
                local_lease.selected_key,
            )
        )
    ]
    assert close_exchange.requests == [b"PRPC\x01\x09" + route.route_id]


def test_lifecycle_close_accepts_a_route_already_removed_by_final_state_cleanup(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    open_exchange = _RouteExchange(_reply(1, _lease_payload(route, 119_000_000_000)))
    refused_close_exchange = _RouteExchange(_reply(9, b"\xff\x02"))
    empty_list_exchange = _RouteExchange(_reply(7, _list_payload()))
    exchanges = [open_exchange, refused_close_exchange, empty_list_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    lifecycle.open()
    lifecycle.close()

    assert refused_close_exchange.requests == [b"PRPC\x01\x09" + route.route_id]
    assert empty_list_exchange.requests == [b"PRPC\x01\x07"]


def test_lifecycle_close_refuses_when_the_same_route_id_remains_active(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    open_exchange = _RouteExchange(_reply(1, _lease_payload(route, 119_000_000_000)))
    refused_close_exchange = _RouteExchange(_reply(9, b"\xff\x02"))
    active_same_id = RouteLease(
        route.route_id,
        remaining_lifetime_ns=100_000_000_000,
        selected_key=b"SHA256:another-enrolled-key",
    )
    active_list_exchange = _RouteExchange(_reply(7, _list_payload(active_same_id)))
    exchanges = [open_exchange, refused_close_exchange, active_list_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    lifecycle.open()

    with pytest.raises(BrokerRouteRefusal):
        lifecycle.close()
    assert active_list_exchange.requests == [b"PRPC\x01\x07"]


def test_lifecycle_close_does_not_query_routes_after_an_unknown_close_failure(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    open_exchange = _RouteExchange(_reply(1, _lease_payload(route, 119_000_000_000)))
    close_exchange = _RouteExchange(b"", failure=OSError("relay disconnected"))
    exchanges = [open_exchange, close_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    lifecycle.open()

    with pytest.raises(OSError, match="relay disconnected"):
        lifecycle.close()
    assert exchanges == []


def test_lifecycle_close_retains_an_unknown_authenticated_list_failure(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    open_exchange = _RouteExchange(_reply(1, _lease_payload(route, 119_000_000_000)))
    refused_close_exchange = _RouteExchange(_reply(9, b"\xff\x02"))
    list_exchange = _RouteExchange(b"", failure=OSError("list disconnected"))
    exchanges = [open_exchange, refused_close_exchange, list_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    lifecycle.open()

    with pytest.raises(OSError, match="list disconnected"):
        lifecycle.close()
    assert list_exchange.requests == [b"PRPC\x01\x07"]


def test_lifecycle_close_ignores_an_unrelated_active_route_after_refusal(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    open_exchange = _RouteExchange(_reply(1, _lease_payload(route, 119_000_000_000)))
    refused_close_exchange = _RouteExchange(_reply(9, b"\xff\x02"))
    unrelated_lease = RouteLease(
        b"u" * 16,
        remaining_lifetime_ns=100_000_000_000,
        selected_key=route.key.fingerprint.encode("ascii"),
    )
    unrelated_list_exchange = _RouteExchange(
        _reply(7, _list_payload(unrelated_lease))
    )
    exchanges = [open_exchange, refused_close_exchange, unrelated_list_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    lifecycle.open()
    lifecycle.close()

    assert unrelated_list_exchange.requests == [b"PRPC\x01\x07"]


def test_lifecycle_compensates_a_remote_open_with_a_mismatched_lease(
    tmp_path: Path,
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    wrong_key = b"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    invalid_open = _RouteExchange(
        _reply(
            1,
            route.route_id
            + (119_000_000_000).to_bytes(8, "big")
            + len(wrong_key).to_bytes(4, "big")
            + wrong_key,
        )
    )
    close_exchange = _RouteExchange(_reply(9, _lease_payload(route, 0)))
    exchanges = [invalid_open, close_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    with pytest.raises(RemoteBrokerUnknownOutcome, match="unknown state"):
        lifecycle.open()
    assert close_exchange.requests == [b"PRPC\x01\x09" + route.route_id]


@pytest.mark.parametrize(
    "cleanup_error", [KeyboardInterrupt(), SystemExit(9)], ids=["interrupt", "exit"]
)
def test_lifecycle_retains_unknown_open_when_cleanup_is_process_control(
    tmp_path: Path, cleanup_error: BaseException
) -> None:
    route = _route()
    plan = PrivateRoutePlan.from_selected_route(route)
    lease = _lease(route, tmp_path)
    local_lease = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    wrong_key = b"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    invalid_open = _RouteExchange(
        _reply(
            1,
            route.route_id
            + (119_000_000_000).to_bytes(8, "big")
            + len(wrong_key).to_bytes(4, "big")
            + wrong_key,
        )
    )
    cleanup_exchange = _RouteExchange(b"", failure=cleanup_error)
    exchanges = [invalid_open, cleanup_exchange]

    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> _RouteExchange:
        assert plan == PrivateRoutePlan.from_selected_route(route)
        assert lease == _lease(route, tmp_path)
        return exchanges.pop(0)

    lifecycle = RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=local_lease,
        plan=plan,
        ssh_lease=lease,
        exchange_factory=exchange_factory,
    )

    with pytest.raises(RemoteBrokerUnknownOutcome) as raised:
        lifecycle.open()
    assert raised.value.__notes__ == [
        f"remote broker unknown-open cleanup also failed: {cleanup_error}"
    ]
    assert cleanup_exchange.requests == [b"PRPC\x01\x09" + route.route_id]

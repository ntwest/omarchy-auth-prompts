"""Contracts for route selection before an inactive privilege broker exists."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, final

import privilege_cli as cli
import privilege_client as client
import privilege_enrollment as enrollment
import privilege_route_client
import privilege_ssh
import privilege_transport
import pytest
from privilege_protocol import PublicKey

if TYPE_CHECKING:
    from pathlib import Path


def _security_key(seed: int) -> tuple[str, str]:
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
    public_key = f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public_key, fingerprint


_PUBLIC_0406, _KEY_0406 = _security_key(6)
_PUBLIC_0407, _KEY_0407 = _security_key(7)


def _host_key(name: str) -> str:
    return f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTURE{name.upper()}KEY1234567890 {name}"


def _broker_blob(letter: bytes) -> str:
    return base64.b64encode(letter * 51).decode("ascii")


def _route(
    *, route_id: str, requester: str, target: str, seat: str
) -> dict[str, object]:
    return {
        "route_id": route_id,
        "requester": requester,
        "target": target,
        "seat": seat,
        "selected_keys": [_KEY_0406, _KEY_0407],
        "host": {
            "address": {
                "main": "100.64.0.10",
                "laptop": "100.64.0.11",
                "basement": "100.64.0.12",
            }[target],
            "port": 22,
            "public_key": _host_key(target),
            "identity_files": {
                _KEY_0406: "/home/ntw/.ssh/id_ed25519_sk_0406",
                _KEY_0407: "/home/ntw/.ssh/id_ed25519_sk_0407",
            },
        },
    }


def _write_enrollment(path: Path) -> enrollment.PrivilegeEnrollment:
    document: dict[str, object] = {
        "version": 2,
        "local_machine": "laptop",
        "machines": [
            {
                "id": "main",
                "label": "omarchy-main",
                "broker_public_key": _broker_blob(b"m"),
            },
            {
                "id": "laptop",
                "label": "omarchy-legion-laptop",
                "broker_public_key": _broker_blob(b"l"),
            },
            {
                "id": "basement",
                "label": "omarchy-basement",
                "broker_public_key": _broker_blob(b"b"),
            },
        ],
        "keys": [
            {"fingerprint": _KEY_0406, "label": "0406", "public_key": _PUBLIC_0406},
            {"fingerprint": _KEY_0407, "label": "0407", "public_key": _PUBLIC_0407},
        ],
        "routes": [
            _route(route_id="10" * 16, requester="main", target="main", seat="laptop"),
            _route(
                route_id="20" * 16, requester="main", target="basement", seat="laptop"
            ),
            _route(
                route_id="30" * 16, requester="laptop", target="laptop", seat="laptop"
            ),
            _route(
                route_id="40" * 16, requester="laptop", target="basement", seat="laptop"
            ),
        ],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o644)
    return enrollment.load_root_owned(path, owner_uid=os.getuid())


def _open(*tokens: str) -> cli.ParsedRequest:
    return cli.parse_request(("open", "--on", "main", "--key", "0407", *tokens))


@final
class _DuplicateRouteEnrollment:
    """A post-parse corruption fixture for the client's duplicate-ID backstop."""

    def __init__(self, delegate: enrollment.PrivilegeEnrollment) -> None:
        self._delegate: enrollment.PrivilegeEnrollment = delegate

    @property
    def local_machine(self) -> str:
        return self._delegate.local_machine

    def select_by_key_label(
        self, *, requester: str, target: str, seat: str, key_label: str
    ) -> enrollment.SelectedRoute:
        return replace(
            self._delegate.select_by_key_label(
                requester=requester,
                target=target,
                seat=seat,
                key_label=key_label,
            ),
            route_id=bytes.fromhex("10" * 16),
        )


@dataclass(frozen=True, slots=True)
class _BrokerPeer:
    public_key: PublicKey


@dataclass(slots=True)
class _PacketChannel:
    peer: _BrokerPeer
    replies: list[bytes]
    forwarded_agent: bool = False
    cold_authentication_required: bool = False
    sent: list[bytes] = field(default_factory=list)

    def send(self, packet: bytes) -> None:
        self.sent.append(packet)

    def receive(self) -> bytes:
        if not self.replies:
            raise AssertionError("transport read more packets than the fake supplied")
        return self.replies.pop(0)


@final
class _LocalBroker:
    def exchange(self, message: bytes) -> bytes:
        del message
        raise AssertionError("route operation fake should not use the local broker")


@dataclass
class _BoundMasterProvider:
    runtime: Path
    events: list[str]
    invalid: bool = False

    def ensure(
        self, *, plan: privilege_transport.PrivateRoutePlan, lifetime_seconds: int
    ) -> privilege_ssh.PrivilegeSshLease:
        self.events.append(f"master:{plan.target_machine}:{lifetime_seconds}")
        return privilege_ssh.PrivilegeSshLease(
            paths=privilege_ssh.PrivilegeSshPaths.for_runtime(
                self.runtime / plan.target_machine
            ),
            host=plan.host,
            deadline_monotonic=60.0,
            owner=None
            if self.invalid
            else privilege_ssh.ProcessEntry(pid=7, start_time=8, uid=os.getuid()),
            control_device=None if self.invalid else 9,
            control_inode=None if self.invalid else 10,
        )

    def verify(
        self,
        *,
        plan: privilege_transport.PrivateRoutePlan,
        lease: privilege_ssh.PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        self.events.append(f"verify:{plan.target_machine}:{minimum_lifetime_seconds}")
        if self.invalid or lease.owner is None or minimum_lifetime_seconds <= 0:
            raise ValueError("master is not live")


@dataclass
class _RouteOperations:
    events: list[str]
    leases: list[privilege_route_client.RouteLease] = field(default_factory=list)
    opened: list[privilege_route_client.OpenRoute] = field(default_factory=list)
    closed: list[bytes] = field(default_factory=list)
    fail_open_at: int | None = None
    refusal_open_at: int | None = None
    mismatched_open_at: int | None = None
    open_error_at: int | None = None
    close_error_ids: set[bytes] = field(default_factory=set)
    list_error: bool = False

    def open(
        self, request: privilege_route_client.OpenRoute
    ) -> privilege_route_client.RouteLease:
        self.events.append(f"broker:open:{request.route_id.hex()}")
        self.opened.append(request)
        if self.open_error_at == len(self.opened):
            raise OSError("route request connection dropped")
        if self.refusal_open_at == len(self.opened):
            raise privilege_route_client.BrokerRouteRefusal(
                privilege_route_client.BrokerErrorCode.denied
            )
        if self.fail_open_at == len(self.opened):
            raise ValueError("broker rejected later route")
        if self.mismatched_open_at == len(self.opened):
            return privilege_route_client.RouteLease(
                route_id=b"x" * 16,
                remaining_lifetime_ns=request.requested_lifetime_ns - 1,
                selected_key=request.selected_key,
            )
        return privilege_route_client.RouteLease(
            route_id=request.route_id,
            remaining_lifetime_ns=request.requested_lifetime_ns - 1,
            selected_key=request.selected_key,
        )

    def list_routes(self) -> tuple[privilege_route_client.RouteLease, ...]:
        self.events.append("broker:list")
        if self.list_error:
            raise OSError("local root broker is unavailable")
        return tuple(self.leases)

    def close(self, route_id: bytes) -> privilege_route_client.RouteLease:
        self.events.append(f"broker:close:{route_id.hex()}")
        self.closed.append(route_id)
        if route_id in self.close_error_ids:
            raise OSError("route close connection dropped")
        for lease in self.leases:
            if lease.route_id == route_id:
                return privilege_route_client.RouteLease(
                    route_id=route_id,
                    remaining_lifetime_ns=0,
                    selected_key=lease.selected_key,
                )
        for request in self.opened:
            if request.route_id == route_id:
                return privilege_route_client.RouteLease(
                    route_id=route_id,
                    remaining_lifetime_ns=0,
                    selected_key=request.selected_key,
                )
        raise AssertionError(
            "client closed a route missing from the authenticated list"
        )


@dataclass
class _RouteClientFactory:
    operations: _RouteOperations
    channels: list[object] = field(default_factory=list)

    def __call__(self, channel: object) -> _RouteOperations:
        self.channels.append(channel)
        return self.operations


# Public names for the route fakes that other test modules reuse.
BoundMasterProvider = _BoundMasterProvider
LocalBroker = _LocalBroker
RouteClientFactory = _RouteClientFactory
RouteOperations = _RouteOperations


def test_open_resolves_only_exact_root_enrolled_routes_and_selected_key(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")

    routes = client.resolve_open_routes(_open("--allow", "basement"), enrollment=loaded)

    assert routes.seat.machine_id == "laptop"
    assert routes.requester.machine_id == "main"
    assert routes.primary.target.machine_id == "main"
    assert routes.primary.key.fingerprint == _KEY_0407
    assert routes.onward == (
        loaded.select_by_key_label(
            requester="main", target="basement", seat="laptop", key_label="0407"
        ),
    )


def test_open_refuses_a_missing_primary_or_onward_route_before_any_transport(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")

    with pytest.raises(client.PrivilegeClientError, match="enrolled"):
        client.resolve_open_routes(_open("--allow", "laptop"), enrollment=loaded)


def test_open_refuses_distinct_requested_routes_with_one_route_identity(
    tmp_path: Path,
) -> None:
    """The resolver retains its collision guard after enrollment validation."""
    loaded = _DuplicateRouteEnrollment(_write_enrollment(tmp_path / "enrollment.json"))

    with pytest.raises(client.PrivilegeClientError, match="duplicate route identity"):
        client.resolve_open_routes(_open("--allow", "basement"), enrollment=loaded)


def test_open_refuses_topology_or_key_substitution_even_when_the_cli_shape_is_valid(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    other_key = cli.parse_request(("open", "--on", "main", "--key", "0406"))

    resolved = client.resolve_open_routes(other_key, enrollment=loaded)

    assert resolved.primary.key.fingerprint == _KEY_0406
    assert resolved.primary.route_id == bytes.fromhex("10" * 16)


@pytest.mark.parametrize(
    ("requester", "target", "key_label"),
    [
        ("main", "main", "0406"),
        ("main", "main", "0407"),
        ("main", "basement", "0406"),
        ("main", "basement", "0407"),
        ("laptop", "laptop", "0406"),
        ("laptop", "laptop", "0407"),
        ("laptop", "basement", "0406"),
        ("laptop", "basement", "0407"),
    ],
)
def test_private_route_plan_binds_every_enrolled_route_and_key_without_ssh(
    tmp_path: Path, requester: str, target: str, key_label: str
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    selected = loaded.select_by_key_label(
        requester=requester,
        target=target,
        seat="laptop",
        key_label=key_label,
    )

    plan = client.PrivateRoutePlan.from_selected_route(selected)

    assert plan.route_id == selected.route_id
    assert plan.target_machine == target
    assert plan.selected_key_fingerprint == selected.key.fingerprint
    assert plan.host == selected.host
    assert plan.matches_target_broker(selected.target.broker_public_key)
    assert not plan.matches_target_broker(PublicKey(b"x" * 51))


def test_private_route_resolver_preserves_exact_primary_onward_and_swapped_key(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    request = cli.parse_request(
        ("open", "--on", "main", "--key", "0406", "--allow", "basement")
    )

    routes = client.resolve_private_routes(request, enrollment=loaded)

    assert routes.primary.target_machine == "main"
    assert routes.primary.selected_key_fingerprint == _KEY_0406
    assert routes.onward[0].target_machine == "basement"
    assert routes.onward[0].selected_key_fingerprint == _KEY_0406
    assert routes.primary.route_id != routes.onward[0].route_id


def test_private_route_plan_rejects_a_substituted_host_or_role_pin(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    selected = loaded.select_by_key_label(
        requester="main", target="basement", seat="laptop", key_label="0407"
    )
    substituted_host = replace(selected.host, host_id="main")

    with pytest.raises(privilege_transport.PrivateRouteMismatch, match="inconsistent"):
        privilege_transport.PrivateRoutePlan.from_selected_route(
            replace(selected, host=substituted_host)
        )


def test_private_route_plan_binds_the_enrolled_role_pin_to_its_transport(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    selected = loaded.select_by_key_label(
        requester="main", target="basement", seat="laptop", key_label="0407"
    )
    plan = client.PrivateRoutePlan.from_selected_route(selected)
    channel = _PacketChannel(
        peer=_BrokerPeer(selected.target.broker_public_key), replies=[b"reply"]
    )

    assert plan.packet_transport(channel=channel).exchange(b"request") == b"reply"
    assert channel.sent == [b"request"]

    corrupted = replace(plan, target_broker_pin=PublicKey(b"x" * 51))
    with pytest.raises(privilege_transport.BrokerPinMismatch):
        corrupted.packet_transport(
            channel=_PacketChannel(
                peer=_BrokerPeer(selected.target.broker_public_key), replies=[]
            )
        )


def test_private_route_plan_uses_only_the_existing_nonforwarding_ssh_builder(
    host_tmp_path: Path,
) -> None:
    loaded = _write_enrollment(host_tmp_path / "enrollment.json")
    selected = loaded.select_by_key_label(
        requester="main", target="basement", seat="laptop", key_label="0406"
    )
    plan = client.PrivateRoutePlan.from_selected_route(selected)
    lease = privilege_ssh.PrivilegeSshLease.open(
        paths=privilege_ssh.PrivilegeSshPaths.for_runtime(
            host_tmp_path / "runtime" / "private"
        ),
        host=selected.host,
        now=10.0,
        lifetime_seconds=60,
    )

    master = plan.master_command(lease, ssh="/usr/bin/ssh")
    passenger = plan.relay_command(lease, ssh="/usr/bin/ssh")

    assert "ForwardAgent=no" in master
    assert "IdentityAgent=none" in master
    assert "ForwardAgent=no" in passenger
    assert "IdentityAgent=none" in passenger
    assert passenger[-2:] == (
        "basement",
        "/usr/libexec/omarchy-privilege/privilege-broker-relay",
    )


def test_private_route_plan_refuses_a_lease_for_another_enrolled_target(
    host_tmp_path: Path,
) -> None:
    loaded = _write_enrollment(host_tmp_path / "enrollment.json")
    selected = loaded.select_by_key_label(
        requester="main", target="basement", seat="laptop", key_label="0406"
    )
    other = loaded.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )
    plan = client.PrivateRoutePlan.from_selected_route(selected)
    lease = privilege_ssh.PrivilegeSshLease.open(
        paths=privilege_ssh.PrivilegeSshPaths.for_runtime(
            host_tmp_path / "runtime" / "other"
        ),
        host=other.host,
        now=10.0,
        lifetime_seconds=60,
    )

    with pytest.raises(
        privilege_transport.PrivateRouteMismatch, match="does not match"
    ):
        plan.master_command(lease, ssh="/usr/bin/ssh")


def test_inactive_client_checks_open_enrollment_then_refuses_before_ssh_or_approval(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    calls: list[object] = []

    def loader() -> enrollment.PrivilegeEnrollment:
        calls.append(object())
        return loaded

    inactive = client.InactivePrivilegeClient(loader)

    with pytest.raises(
        cli.TransportUnavailable, match="root privilege broker is unavailable"
    ):
        inactive.request(_open("--allow", "basement"))

    assert len(calls) == 1


@pytest.mark.parametrize(
    "parsed_request",
    [
        cli.parse_request(("list",)),
        cli.parse_request(("close", "--on", "main")),
        cli.parse_request(("run", "--on", "main", "--", "/usr/bin/id")),
        cli.parse_request(("status", "--on", "main", "--request", "12" * 16)),
    ],
)
def test_inactive_client_never_attempts_fallback_for_nonopen_requests(
    parsed_request: cli.ParsedRequest,
) -> None:
    def unavailable_loader() -> enrollment.PrivilegeEnrollment:
        raise AssertionError(
            "inactive non-open request must not inspect enrollment or connect"
        )

    with pytest.raises(
        cli.TransportUnavailable, match="root privilege broker is unavailable"
    ):
        client.InactivePrivilegeClient(unavailable_loader).request(parsed_request)


def test_production_client_opens_only_after_every_pinned_master_is_bound(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    events: list[str] = []
    operations = _RouteOperations(events)
    broker = _LocalBroker()
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=lambda: broker,
        route_client_factory=_RouteClientFactory(operations),
    )

    result = production.request(_open("--ttl", "120s", "--allow", "basement"))

    assert isinstance(result, client.OpenedPrivilegeRoutes)
    assert result.primary.route_lease.route_id == bytes.fromhex("10" * 16)
    assert result.onward[0].route_lease.route_id == bytes.fromhex("20" * 16)
    assert result.primary.ssh_lease.owner is not None
    assert result.onward[0].plan.target_machine == "basement"
    assert [request.selected_key for request in operations.opened] == [
        _KEY_0407.encode("ascii"),
        _KEY_0407.encode("ascii"),
    ]
    assert events == [
        "broker:list",
        "master:main:120",
        "verify:main:120",
        "master:basement:120",
        "verify:basement:120",
        f"broker:open:{'10' * 16}",
        f"broker:open:{'20' * 16}",
    ]


def test_production_open_refuses_before_the_broker_when_master_is_not_bound(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    events: list[str] = []
    operations = _RouteOperations(events)
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events, invalid=True),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(cli.PreRouteOpenRefusal, match="dedicated SSH master"):
        production.request(_open())

    assert events == ["broker:list", "master:main:600", "verify:main:600"]
    assert operations.opened == []


def test_production_open_checks_the_local_broker_before_master_authorization(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    events: list[str] = []
    operations = _RouteOperations(events, list_error=True)
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(cli.TransportUnavailable, match="root privilege broker"):
        production.request(_open())

    assert events == ["broker:list"]


def test_production_open_compensates_an_earlier_route_when_later_open_fails(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    events: list[str] = []
    operations = _RouteOperations(events, refusal_open_at=2)
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(cli.TransportUnavailable, match="refused to open"):
        production.request(_open("--allow", "basement"))

    assert operations.closed == [bytes.fromhex("10" * 16)]
    assert events[-1] == f"broker:close:{'10' * 16}"


def test_production_open_compensates_the_attempted_route_after_an_invalid_reply(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    events: list[str] = []
    operations = _RouteOperations(events, mismatched_open_at=1)
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(cli.TransportUnavailable, match="unknown route state"):
        production.request(_open())

    assert operations.closed == [bytes.fromhex("10" * 16)]


def test_production_open_reports_unknown_current_route_after_transport_loss(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    events: list[str] = []
    operations = _RouteOperations(events, open_error_at=1)
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(cli.TransportUnavailable, match="unknown route state"):
        production.request(_open())

    assert operations.closed == []


def test_compensating_close_attempts_every_known_route_after_one_close_fails(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    first = bytes.fromhex("10" * 16)
    second = bytes.fromhex("20" * 16)
    events: list[str] = []
    operations = _RouteOperations(
        events,
        mismatched_open_at=2,
        close_error_ids={second},
    )
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(
        cli.TransportUnavailable, match="compensating close is uncertain"
    ):
        production.request(_open("--allow", "basement"))

    assert operations.closed == [second, first]


def test_production_list_and_close_use_an_authenticated_broker_and_exact_enrolled_id(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    route_id = bytes.fromhex("10" * 16)
    events: list[str] = []
    operations = _RouteOperations(
        events,
        leases=[
            privilege_route_client.RouteLease(
                route_id=route_id,
                remaining_lifetime_ns=1,
                selected_key=_KEY_0407.encode("ascii"),
            )
        ],
    )
    broker = _LocalBroker()
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", events),
        local_broker_factory=lambda: broker,
        route_client_factory=_RouteClientFactory(operations),
    )

    assert production.request(cli.parse_request(("list",))) == tuple(operations.leases)
    closed = production.request(cli.parse_request(("close", "--on", "main")))

    assert isinstance(closed, privilege_route_client.RouteLease)
    assert closed.route_id == route_id
    assert closed.remaining_lifetime_ns == 0
    assert operations.closed == [route_id]
    assert events == ["broker:list", "broker:list", f"broker:close:{'10' * 16}"]


def test_production_client_refuses_ambiguous_or_unsupported_operations_without_fallback(
    tmp_path: Path,
) -> None:
    loaded = _write_enrollment(tmp_path / "enrollment.json")
    route_id = bytes.fromhex("10" * 16)
    operations = _RouteOperations(
        [],
        leases=[
            privilege_route_client.RouteLease(route_id, 1, _KEY_0406.encode("ascii")),
            privilege_route_client.RouteLease(route_id, 1, _KEY_0407.encode("ascii")),
        ],
    )
    production = client.ProductionPrivilegeClient(
        enrollment_loader=lambda: loaded,
        master_provider=_BoundMasterProvider(tmp_path / "ssh", []),
        local_broker_factory=_LocalBroker,
        route_client_factory=_RouteClientFactory(operations),
    )

    with pytest.raises(cli.TransportUnavailable, match="one enrolled route"):
        production.request(cli.parse_request(("close", "--on", "main")))
    with pytest.raises(cli.TransportUnavailable, match="not available"):
        production.request(
            cli.parse_request(("run", "--on", "main", "--", "/usr/bin/id"))
        )

"""Pure rendering of the reviewed public and root privilege enrollment documents.

The caller supplies every machine, route, key, and verified local profile fact.
This module never discovers a machine, reads an identity file, or activates a
route.  A route ID is either an exact caller-supplied 16-byte value or the
first 16 bytes of SHA-256 over a domain-separated framing of its approved
topology and the three broker public-key pins.  Owner-key rotation therefore
does not change a derived route ID; a broker-pin rotation does.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final, Literal, NotRequired, TypedDict

from privilege_protocol import PublicKey
from privilege_ssh import HostEnrollment, PrivilegeSshError
from privilege_transport import PrivateRoutePlan, connection_record_key
from seat_policy import public_identity

type KeyLabel = str

_BROKER_WIRE_PREFIX: Final = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_OWNER_KEY_PREFIX: Final = b"\x00\x00\x00\x1ask-ssh-ed25519@openssh.com\x00\x00\x00\x20"
_OWNER_KEY_APPLICATION: Final = b"\x00\x00\x00\x07ssh:ntw"
_ROUTE_ID_DOMAIN: Final = b"omarchy-privilege-route-id-v1\0"
_MACHINE_ID: Final = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_LABEL: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}\Z")
_APPROVED_ROUTE_TOPOLOGY: Final = frozenset(
    {
        ("main", "main", "laptop"),
        ("laptop", "laptop", "main"),
        ("main", "basement", "laptop"),
        ("laptop", "basement", "main"),
        *((requester, requester, seat)
          for requester in ("main", "laptop", "basement", "asus")
          for seat in ("main", "laptop", "asus")),
    }
)
_KEY_LABEL: Final = re.compile(r"[0-9A-Za-z_-]{1,16}\Z")
_MIN_OWNER_KEYS: Final = 2
_MAX_OWNER_KEYS: Final = 8
_OWNER_SSH_DIRECTORY: Final = PurePosixPath("/home/ntw/.ssh")
_LIMITS: Final = {
    "maximum_route_seconds": 600,
    "maximum_approval_seconds": 120,
    "maximum_pending_jobs_per_uid": 16,
    "maximum_active_routes_per_uid": 8,
}


class EnrollmentRenderError(ValueError):
    """Caller-provided enrollment facts cannot form one reviewed public policy."""


@dataclass(frozen=True, slots=True)
class MachinePublicFacts:
    """One explicit machine name, safe display label, and raw broker public key."""

    machine_id: str
    label: str
    broker_public_key: bytes


@dataclass(frozen=True, slots=True)
class OwnerSecurityKey:
    """One externally reviewed owner security-key public record and its label."""

    label: KeyLabel
    public_key: str
    fingerprint: str
    approval: Literal["pin", "touch"] = "pin"


@dataclass(frozen=True, slots=True)
class RouteDefinition:
    """One explicit approved route and its public SSH host/identity pins."""

    requester: str
    target: str
    seat: str
    address: str
    port: int
    server_host_public_key: str
    identity_file_0406: str
    identity_file_0407: str
    route_id: bytes | None = None
    identity_file_0408: str | None = None
    identity_files: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class VerifiedProfile:
    """Already-verified local policy identity facts, never read by this renderer."""

    profile_id: bytes
    boot_sha256: bytes
    generation: int


@dataclass(frozen=True, slots=True)
class EnrollmentRenderRequest:
    """Complete explicit input for one public/root enrollment rendering operation."""

    local_machine: str
    machines: tuple[MachinePublicFacts, ...]
    owner_keys: tuple[OwnerSecurityKey, ...]
    routes: tuple[RouteDefinition, ...]
    profile: VerifiedProfile


@dataclass(frozen=True, slots=True)
class RenderedDocument:
    """Canonical public bytes and their integrity metadata."""

    contents: bytes
    sha256: str


@dataclass(frozen=True, slots=True)
class EnrollmentBundle:
    """Inactive enrollment artifacts rendered from one immutable input."""

    public_enrollment: RenderedDocument
    root_policy: RenderedDocument
    administrator_enrollment: RenderedDocument
    seat_inbox_configuration: RenderedDocument


class _InboxHost(TypedDict):
    id: str
    address: str
    port: int
    public_key: str
    identity_file: str
    security_key_public: str


class _InboxRoute(TypedDict):
    route_id: str
    selected_key: str
    generation: int
    requester_broker: str
    target_broker: str
    seat_broker: str
    host: _InboxHost
    record_key: str


class _InboxConfiguration(TypedDict):
    version: int
    runtime_base: str
    routes: list[_InboxRoute]


class _PublicMachine(TypedDict):
    id: str
    label: str
    broker_public_key: str


class _PublicKey(TypedDict):
    fingerprint: str
    label: KeyLabel
    public_key: str


class _PublicHost(TypedDict):
    address: str
    port: int
    public_key: str
    identity_files: dict[str, str]


class _PublicRoute(TypedDict):
    route_id: str
    requester: str
    target: str
    seat: str
    selected_keys: list[str]
    host: _PublicHost


class _PublicEnrollment(TypedDict):
    version: int
    local_machine: str
    policy_generation: int
    machines: list[_PublicMachine]
    keys: list[_PublicKey]
    routes: list[_PublicRoute]


class _RootRoute(TypedDict):
    id: str
    requester: str
    target: str
    seat: str
    requester_broker: str
    target_broker: str
    seat_broker: str
    selected_key: str
    allowed_keys: list[str]
    caller_uids: list[int]
    administrator_uids: list[int]
    route_seconds: int


class _DisplayedKey(TypedDict):
    label: KeyLabel
    fingerprint: str
    public_key: str
    approval: NotRequired[Literal["pin", "touch"]]


class _RootPolicy(TypedDict):
    version: int
    boot_identity: str
    profile: str
    policy_generation: int
    limits: dict[str, int]
    routes: list[_RootRoute]
    displayed_keys: list[_DisplayedKey]


def _canonical_document(value: object) -> RenderedDocument:
    contents = (
        json.dumps(
            value, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ).encode("ascii")
        + b"\n"
    )
    return RenderedDocument(
        contents=contents, sha256=hashlib.sha256(contents).hexdigest()
    )


def _validate_machine(machine: MachinePublicFacts) -> None:
    if (
        "\0" in machine.machine_id
        or "\0" in machine.label
        or _MACHINE_ID.fullmatch(machine.machine_id) is None
        or _LABEL.fullmatch(machine.label) is None
        or "unknown" in machine.label.casefold()
    ):
        raise EnrollmentRenderError("machine facts are invalid")
    raw = machine.broker_public_key
    if len(raw) != 51 or not raw.startswith(_BROKER_WIRE_PREFIX) or not any(raw[19:]):
        raise EnrollmentRenderError("machine broker public key is not Ed25519")


def _machines_by_id(
    machines: tuple[MachinePublicFacts, ...], local_machine: str
) -> dict[str, MachinePublicFacts]:
    result: dict[str, MachinePublicFacts] = {}
    labels: set[str] = set()
    pins: set[bytes] = set()
    for machine in machines:
        _validate_machine(machine)
        if (
            machine.machine_id
            not in {item for route in _APPROVED_ROUTE_TOPOLOGY for item in route}
            or machine.machine_id in result
            or machine.label in labels
            or machine.broker_public_key in pins
        ):
            raise EnrollmentRenderError("machine facts are ambiguous or unauthorized")
        result[machine.machine_id] = machine
        labels.add(machine.label)
        pins.add(machine.broker_public_key)
    if not result or local_machine not in result:
        raise EnrollmentRenderError("local machine is not explicitly enrolled")
    return result


def _owner_keys_by_label(
    keys: tuple[OwnerSecurityKey, ...],
) -> dict[KeyLabel, OwnerSecurityKey]:
    result: dict[KeyLabel, OwnerSecurityKey] = {}
    public_keys: set[str] = set()
    for key in keys:
        try:
            _text, derived_fingerprint, raw = public_identity(
                key.public_key, security_key=True
            )
        except ValueError as error:
            raise EnrollmentRenderError("owner security key is invalid") from error
        if _KEY_LABEL.fullmatch(key.label) is None or key.approval not in {
            "pin",
            "touch",
        }:
            raise EnrollmentRenderError("owner security key label or approval is invalid")
        if (
            len(raw) != len(_OWNER_KEY_PREFIX) + 32 + len(_OWNER_KEY_APPLICATION)
            or not raw.startswith(_OWNER_KEY_PREFIX)
            or not raw.endswith(_OWNER_KEY_APPLICATION)
            or key.label in result
            or key.public_key in public_keys
            or key.fingerprint != derived_fingerprint
        ):
            raise EnrollmentRenderError(
                "owner security key differs from its reviewed fingerprint"
            )
        result[key.label] = key
        public_keys.add(key.public_key)
    if not _MIN_OWNER_KEYS <= len(result) <= _MAX_OWNER_KEYS:
        raise EnrollmentRenderError(
            "owner security keys must be two to eight distinct labels"
        )
    return result


def _preferred_label(labels: tuple[KeyLabel, ...]) -> KeyLabel:
    """Keep the historical 0407 selection when that key is enrolled."""
    if "0407" in labels:
        return "0407"
    return min(labels)


def _identity_files(
    route: RouteDefinition, labels: tuple[KeyLabel, ...]
) -> dict[KeyLabel, str]:
    named: dict[str, str | None] = {
        "0406": route.identity_file_0406,
        "0407": route.identity_file_0407,
        "0408": route.identity_file_0408,
    }
    extra = dict(route.identity_files)
    result: dict[KeyLabel, str] = {}
    for label in labels:
        named_path = named.get(label)
        extra_path = extra.get(label)
        if (
            named_path is not None
            and extra_path is not None
            and named_path != extra_path
        ):
            raise EnrollmentRenderError(
                "route identity paths must select distinct owner keys"
            )
        path = extra_path if extra_path is not None else named_path
        if path is None:
            if label == "0408":
                raise EnrollmentRenderError(
                    "0408 requires an explicit route identity path"
                )
            raise EnrollmentRenderError(
                f"{label} requires an explicit route identity path"
            )
        result[label] = path
    if set(result) != set(labels) or len(set(result.values())) != len(result):
        raise EnrollmentRenderError(
            "route identity paths must select distinct owner keys"
        )
    for path_text in result.values():
        path = PurePosixPath(path_text)
        if (
            "\0" in path_text
            or "//" in path_text
            or any(
                character.isspace() or ord(character) < 0x20 for character in path_text
            )
            or not path.is_absolute()
            or str(path) != path_text
            or ".." in path.parts
            or path == _OWNER_SSH_DIRECTORY
            or not path.is_relative_to(_OWNER_SSH_DIRECTORY)
        ):
            raise EnrollmentRenderError(
                "route identity path is not a canonical owner SSH path"
            )
    return result


def _route_id(route: RouteDefinition, machines: dict[str, MachinePublicFacts]) -> bytes:
    if route.route_id is not None:
        if len(route.route_id) != 16 or not any(route.route_id):
            raise EnrollmentRenderError("explicit route ID is not 128-bit")
        return route.route_id
    digest = hashlib.sha256()
    digest.update(_ROUTE_ID_DOMAIN)
    for value in (route.requester, route.target, route.seat):
        encoded = value.encode("ascii")
        digest.update(len(encoded).to_bytes(1, "big"))
        digest.update(encoded)
        digest.update(machines[value].broker_public_key)
    return digest.digest()[:16]


def _validate_route(
    route: RouteDefinition,
    machines: dict[str, MachinePublicFacts],
    keys: dict[KeyLabel, OwnerSecurityKey],
) -> tuple[bytes, dict[KeyLabel, str]]:
    topology = (route.requester, route.target, route.seat)
    if topology not in _APPROVED_ROUTE_TOPOLOGY or any(
        name not in machines for name in topology
    ):
        raise EnrollmentRenderError("route topology is not approved")
    if isinstance(route.port, bool):
        raise EnrollmentRenderError("route SSH host pin is invalid")
    identity_files = _identity_files(route, tuple(keys))
    chosen = _preferred_label(tuple(keys))
    try:
        HostEnrollment(
            host_id=route.target,
            address=route.address,
            port=route.port,
            public_key=route.server_host_public_key,
            identity_file=Path(identity_files[chosen]),
            identity_public_key=keys[chosen].public_key,
            identity_fingerprint=keys[chosen].fingerprint,
        )
    except PrivilegeSshError as error:
        raise EnrollmentRenderError("route SSH host pin is invalid") from error
    return _route_id(route, machines), identity_files


def _validate_profile(profile: VerifiedProfile) -> None:
    if (
        isinstance(profile.generation, bool)
        or len(profile.profile_id) != 64
        or len(profile.boot_sha256) != 32
        or not 0 < profile.generation <= 0xFFFFFFFFFFFFFFFF
    ):
        raise EnrollmentRenderError("verified local profile facts are invalid")


def render_enrollment(request: EnrollmentRenderRequest) -> EnrollmentBundle:
    """Render canonical inactive enrollment bytes from explicit reviewed facts only."""
    machines = _machines_by_id(request.machines, request.local_machine)
    keys = _owner_keys_by_label(request.owner_keys)
    _validate_profile(request.profile)
    rendered_routes: list[tuple[RouteDefinition, bytes, dict[KeyLabel, str]]] = []
    route_topologies: set[tuple[str, str, str]] = set()
    route_ids: set[bytes] = set()
    for route in request.routes:
        route_id, identity_files = _validate_route(route, machines, keys)
        topology = (route.requester, route.target, route.seat)
        if topology in route_topologies or route_id in route_ids:
            raise EnrollmentRenderError("route topology or ID is duplicated")
        rendered_routes.append((route, route_id, identity_files))
        route_topologies.add(topology)
        route_ids.add(route_id)
    if not rendered_routes:
        raise EnrollmentRenderError("at least one explicit route is required")
    rendered_routes.sort(key=lambda item: item[1])
    ordered_machines = [machines[machine_id] for machine_id in sorted(machines)]
    key_labels: tuple[KeyLabel, ...] = tuple(sorted(keys))
    chosen = _preferred_label(key_labels)
    selected_keys: list[str] = [keys[label].fingerprint for label in key_labels]
    public_routes: list[_PublicRoute] = []
    root_routes: list[_RootRoute] = []
    inbox_routes: list[_InboxRoute] = []
    for route, route_id, identity_files in rendered_routes:
        if route.seat == request.local_machine:
            for key_label in key_labels:
                key = keys[key_label]
                host = HostEnrollment(
                    host_id=route.target,
                    address=route.address,
                    port=route.port,
                    public_key=route.server_host_public_key,
                    identity_file=Path(identity_files[key_label]),
                    identity_public_key=key.public_key,
                    identity_fingerprint=key.fingerprint,
                )
                plan = PrivateRoutePlan(
                    route_id=route_id,
                    target_machine=route.target,
                    selected_key_fingerprint=key.fingerprint,
                    host=host,
                    target_broker_pin=PublicKey(
                        machines[route.target].broker_public_key
                    ),
                )
                strings = (
                    route.address,
                    route.server_host_public_key,
                    identity_files[key_label],
                    key.public_key,
                )
                if any(
                    not value.isascii()
                    or any(ord(char) < 32 or char in '\\"' for char in value)
                    for value in strings
                ):
                    raise EnrollmentRenderError(
                        "seat inbox mapping needs printable ASCII without JSON escapes"
                    )
                inbox_routes.append(
                    {
                        "route_id": route_id.hex(),
                        "selected_key": key.fingerprint,
                        "generation": request.profile.generation,
                        "requester_broker": base64.b64encode(
                            machines[route.requester].broker_public_key
                        ).decode("ascii"),
                        "target_broker": base64.b64encode(
                            machines[route.target].broker_public_key
                        ).decode("ascii"),
                        "seat_broker": base64.b64encode(
                            machines[route.seat].broker_public_key
                        ).decode("ascii"),
                        "host": {
                            "id": route.target,
                            "address": route.address,
                            "port": route.port,
                            "public_key": route.server_host_public_key,
                            "identity_file": identity_files[key_label],
                            "security_key_public": key.public_key,
                        },
                        "record_key": connection_record_key(plan),
                    }
                )
        public_routes.append(
            {
                "route_id": route_id.hex(),
                "requester": route.requester,
                "target": route.target,
                "seat": route.seat,
                "selected_keys": selected_keys,
                "host": {
                    "address": route.address,
                    "port": route.port,
                    "public_key": route.server_host_public_key,
                    "identity_files": {
                        keys[label].fingerprint: identity_files[label]
                        for label in key_labels
                    },
                },
            }
        )
        root_routes.append(
            {
                "id": route_id.hex(),
                "requester": route.requester,
                "target": route.target,
                "seat": route.seat,
                "requester_broker": _printable_broker(machines[route.requester]),
                "target_broker": _printable_broker(machines[route.target]),
                "seat_broker": _printable_broker(machines[route.seat]),
                "selected_key": keys[chosen].fingerprint,
                "allowed_keys": selected_keys,
                "caller_uids": [1000],
                "administrator_uids": [1000],
                "route_seconds": _LIMITS["maximum_route_seconds"],
            }
        )
    public_keys: list[_PublicKey] = [
        {
            "fingerprint": keys[label].fingerprint,
            "label": label,
            "public_key": keys[label].public_key,
        }
        for label in key_labels
    ]
    displayed_keys: list[_DisplayedKey] = []
    for label in key_labels:
        displayed: _DisplayedKey = {
            "label": label,
            "fingerprint": keys[label].fingerprint,
            "public_key": keys[label].public_key,
        }
        if keys[label].approval == "touch":
            displayed["approval"] = "touch"
        displayed_keys.append(displayed)
    public_enrollment: _PublicEnrollment = {
        "version": 3,
        "local_machine": request.local_machine,
        "policy_generation": request.profile.generation,
        "machines": [
            {
                "id": machine.machine_id,
                "label": machine.label,
                "broker_public_key": base64.b64encode(machine.broker_public_key).decode(
                    "ascii"
                ),
            }
            for machine in ordered_machines
        ],
        "keys": public_keys,
        "routes": public_routes,
    }
    root_policy: _RootPolicy = {
        "version": 1,
        "boot_identity": request.profile.boot_sha256.hex(),
        "profile": request.profile.profile_id.hex(),
        "policy_generation": request.profile.generation,
        "limits": dict(_LIMITS),
        "routes": root_routes,
        "displayed_keys": displayed_keys,
    }
    administrator_enrollment = RenderedDocument(
        contents=b"version=1\nuid=1000\n",
        sha256=hashlib.sha256(b"version=1\nuid=1000\n").hexdigest(),
    )
    inbox_configuration: _InboxConfiguration = {
        "version": 1,
        "runtime_base": "/run/user/1000/omarchy-auth-prompts/privilege-connection",
        "routes": inbox_routes,
    }
    inbox_bytes = json.dumps(
        inbox_configuration, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return EnrollmentBundle(
        public_enrollment=_canonical_document(public_enrollment),
        root_policy=_canonical_document(root_policy),
        administrator_enrollment=administrator_enrollment,
        seat_inbox_configuration=RenderedDocument(
            contents=inbox_bytes, sha256=hashlib.sha256(inbox_bytes).hexdigest()
        ),
    )


def _printable_broker(machine: MachinePublicFacts) -> str:
    return "ssh-ed25519 " + base64.b64encode(machine.broker_public_key).decode("ascii")

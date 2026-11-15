#!/usr/bin/env python3
"""Render one reviewed 0408 enrollment update without changing live state."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from typing import Final, TypeGuard

from privilege_protocol import PublicKey
from privilege_ssh import HostEnrollment
from privilege_transport import PrivateRoutePlan, connection_record_key
from seat_policy import public_identity

_LABEL: Final = "0408"
_FINGERPRINT: Final = "SHA256:CLsTKz+nfV2BmZNa1IYs6yfDTSBio6GIlMkC0H4YpsQ"
_PUBLIC_KEY: Final = (
    "sk-ssh-ed25519@openssh.com "
    "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIRhctYSjIHRb4w+vEpVWhCs+rNyhN7NXSh4aMU/cGWtAAAAB3NzaDpudHc="
)
_IDENTITY: Final = "/home/ntw/.ssh/id_ed25519_sk_ntw_0408"
_KEY_0406: Final = {
    "fingerprint": "SHA256:v+/v9gjS6ojgZdvD/fMO6HsSeo0zeiCJMvLKPseVetA",
    "label": "0406",
    "public_key": (
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLXAAAAB3NzaDpudHc="
    ),
}
_KEY_0407: Final = {
    "fingerprint": "SHA256:Zu4xqFPW8D4nZh+bDX30Jvh7zZHDeGxiX3E9EQwRScw",
    "label": "0407",
    "public_key": (
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICOLfb8sDuYqE/H0ERmDpaRCLkGql1pgt1OEtSS/LEV9AAAAB3NzaDpudHc="
    ),
}
_OLD_KEYS: Final = (_KEY_0406, _KEY_0407)
_OLD_FINGERPRINTS: Final = tuple(key["fingerprint"] for key in _OLD_KEYS)
_OLD_IDENTITIES: Final = {
    _KEY_0406["fingerprint"]: "/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
    _KEY_0407["fingerprint"]: "/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
}
_PUBLIC_FIELDS: Final = frozenset(
    {"version", "local_machine", "policy_generation", "machines", "keys", "routes"}
)
_PUBLIC_MACHINE_FIELDS: Final = frozenset({"id", "label", "broker_public_key"})
_PUBLIC_KEY_FIELDS: Final = frozenset({"fingerprint", "label", "public_key"})
_PUBLIC_ROUTE_FIELDS: Final = frozenset(
    {"route_id", "requester", "target", "seat", "selected_keys", "host"}
)
_PUBLIC_HOST_FIELDS: Final = frozenset(
    {"address", "port", "public_key", "identity_files"}
)
_POLICY_FIELDS: Final = frozenset(
    {
        "version",
        "boot_identity",
        "profile",
        "policy_generation",
        "limits",
        "routes",
        "displayed_keys",
    }
)
_POLICY_ROUTE_FIELDS: Final = frozenset(
    {
        "id",
        "requester",
        "target",
        "seat",
        "requester_broker",
        "target_broker",
        "seat_broker",
        "selected_key",
        "allowed_keys",
        "caller_uids",
        "administrator_uids",
        "route_seconds",
    }
)
_INBOX_FIELDS: Final = frozenset({"version", "runtime_base", "routes"})
_INBOX_ROUTE_FIELDS: Final = frozenset(
    {
        "route_id",
        "selected_key",
        "generation",
        "requester_broker",
        "target_broker",
        "seat_broker",
        "host",
        "record_key",
    }
)
_INBOX_HOST_FIELDS: Final = frozenset(
    {"id", "address", "port", "public_key", "identity_file", "security_key_public"}
)
_BROKER_WIRE_PREFIX: Final = b"\0\0\0\vssh-ed25519\0\0\0 "


class StageError(ValueError):
    """The supplied enrolled documents are not the expected reviewed schema."""


def _document(
    contents: bytes, name: str, *, sort_keys: bool, newline: bool
) -> dict[str, object]:
    try:
        value: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise StageError(f"{name} is not JSON") from error
    if not _is_object(value):
        raise StageError(f"{name} is not an object")
    if _render(value, sort_keys=sort_keys, newline=newline) != contents:
        raise StageError(f"{name} is not canonical compact JSON")
    return value


def _render(value: dict[str, object], *, sort_keys: bool, newline: bool) -> bytes:
    result = json.dumps(
        value, separators=(",", ":"), ensure_ascii=True, sort_keys=sort_keys
    ).encode("ascii")
    return result + b"\n" if newline else result


def _list(value: object, name: str) -> list[object]:
    if not _is_list(value):
        raise StageError(f"{name} is not an array")
    return value


def _object(value: object, name: str) -> dict[str, object]:
    if not _is_object(value):
        raise StageError(f"{name} is not an object")
    return value


def _fields(value: dict[str, object], expected: frozenset[str], name: str) -> None:
    if frozenset(value) != expected:
        raise StageError(f"{name} has missing or extra fields")


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise StageError(f"{name} is not text")
    return value


def _port(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value <= 65_535:
        raise StageError(f"{name} is not a TCP port")
    return value


def _positive_int(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise StageError(f"{name} is not a positive integer")
    return value


def _exact_keys(value: object, name: str) -> None:
    keys = _list(value, name)
    if len(keys) != len(_OLD_KEYS):
        raise StageError(f"{name} does not contain exactly the existing two keys")
    for item, expected in zip(keys, _OLD_KEYS, strict=True):
        record = _object(item, name)
        _fields(record, _PUBLIC_KEY_FIELDS, name)
        if record != expected:
            raise StageError(f"{name} does not match the reviewed owner keys")


def _broker_wire(value: object, name: str) -> bytes:
    try:
        _unused, _fingerprint, wire = public_identity(_text(value, name))
    except ValueError as error:
        raise StageError(f"{name} is not an SSH public key") from error
    return wire


def _base64_broker(value: object, name: str) -> PublicKey:
    text = _text(value, name)
    try:
        wire = base64.b64decode(text, validate=True)
    except ValueError as error:
        raise StageError(f"{name} is not base64") from error
    if len(wire) != 51 or not wire.startswith(_BROKER_WIRE_PREFIX):
        raise StageError(f"{name} is not an Ed25519 SSH wire key")
    return PublicKey(wire)


def _public_routes(
    public: dict[str, object],
) -> tuple[dict[str, dict[str, object]], dict[str, bytes], str]:
    _fields(public, _PUBLIC_FIELDS, "public enrollment")
    if public.get("version") != 3:
        raise StageError("public enrollment is not version 3")
    local_machine = _text(public.get("local_machine"), "public local machine")
    _positive_int(public.get("policy_generation"), "public policy generation")
    machines = _list(public.get("machines"), "public machines")
    machine_ids: set[str] = set()
    machine_pins: dict[str, bytes] = {}
    for item in machines:
        machine = _object(item, "public machine")
        _fields(machine, _PUBLIC_MACHINE_FIELDS, "public machine")
        machine_id = _text(machine.get("id"), "public machine id")
        if machine_id in machine_ids:
            raise StageError("public machines contain a duplicate id")
        machine_ids.add(machine_id)
        _text(machine.get("label"), "public machine label")
        machine_pins[machine_id] = _base64_broker(
            machine.get("broker_public_key"), "public machine broker key"
        ).value
    if local_machine not in machine_ids:
        raise StageError("public local machine is not enrolled")
    _exact_keys(public.get("keys"), "public keys")
    result: dict[str, dict[str, object]] = {}
    for item in _list(public.get("routes"), "public routes"):
        route = _object(item, "public route")
        _fields(route, _PUBLIC_ROUTE_FIELDS, "public route")
        route_id = _text(route.get("route_id"), "public route id")
        if route_id in result:
            raise StageError("public routes contain a duplicate id")
        try:
            if len(bytes.fromhex(route_id)) != 16:
                raise ValueError
        except ValueError as error:
            raise StageError("public route id is invalid") from error
        for name in ("requester", "target", "seat"):
            if _text(route.get(name), f"public route {name}") not in machine_ids:
                raise StageError("public route refers to an unknown machine")
        selected = _list(route.get("selected_keys"), "public selected keys")
        if selected != list(_OLD_FINGERPRINTS):
            raise StageError("public route does not have the reviewed key order")
        host = _object(route.get("host"), "public route host")
        _fields(host, _PUBLIC_HOST_FIELDS, "public route host")
        _text(host.get("address"), "public route address")
        _port(host.get("port"), "public route port")
        _broker_wire(host.get("public_key"), "public route host key")
        identities = _object(host.get("identity_files"), "public identity files")
        if identities != _OLD_IDENTITIES:
            raise StageError(
                "public route identity files do not match the reviewed keys"
            )
        result[route_id] = route
    if not result:
        raise StageError("public enrollment has no routes")
    return result, machine_pins, local_machine


def _policy_routes(
    policy: dict[str, object],
    public: dict[str, object],
    public_routes: dict[str, dict[str, object]],
    machine_pins: dict[str, bytes],
) -> dict[str, dict[str, object]]:
    _fields(policy, _POLICY_FIELDS, "root policy")
    if (
        policy.get("version") != 1
        or policy.get("policy_generation") != public["policy_generation"]
    ):
        raise StageError(
            "root policy version or generation does not match public enrollment"
        )
    _text(policy.get("boot_identity"), "root boot identity")
    _text(policy.get("profile"), "root profile")
    _object(policy.get("limits"), "root limits")
    _exact_keys(policy.get("displayed_keys"), "displayed keys")
    result: dict[str, dict[str, object]] = {}
    for item in _list(policy.get("routes"), "root routes"):
        route = _object(item, "root route")
        _fields(route, _POLICY_ROUTE_FIELDS, "root route")
        route_id = _text(route.get("id"), "root route id")
        public_route = public_routes.get(route_id)
        if route_id in result or public_route is None:
            raise StageError("root policy route does not match public enrollment")
        for name in ("requester", "target", "seat"):
            if route.get(name) != public_route[name]:
                raise StageError(
                    "root policy route topology does not match public enrollment"
                )
        if route.get("selected_key") != _KEY_0407["fingerprint"]:
            raise StageError("root policy selected key is not the reviewed 0407 key")
        if _list(route.get("allowed_keys"), "root allowed keys") != list(
            _OLD_FINGERPRINTS
        ):
            raise StageError("root allowed keys do not have the reviewed order")
        for role in ("requester", "target", "seat"):
            if (
                _broker_wire(route.get(f"{role}_broker"), f"root {role} broker")
                != machine_pins[_text(route.get(role), f"root {role}")]
            ):
                raise StageError(
                    "root route broker pin does not match public enrollment"
                )
        result[route_id] = route
    if set(result) != set(public_routes):
        raise StageError("root policy routes do not exactly match public enrollment")
    return result


def _inbox_0407_routes(
    inbox: dict[str, object],
    public_routes: dict[str, dict[str, object]],
    policy_routes: dict[str, dict[str, object]],
    local_machine: str,
) -> list[dict[str, object]]:
    _fields(inbox, _INBOX_FIELDS, "seat inbox")
    if inbox.get("version") != 1:
        raise StageError("seat inbox is not version 1")
    _text(inbox.get("runtime_base"), "seat inbox runtime base")
    result: list[dict[str, object]] = []
    by_route: dict[str, set[str]] = {}
    for item in _list(inbox.get("routes"), "inbox routes"):
        route = _object(item, "inbox route")
        _fields(route, _INBOX_ROUTE_FIELDS, "inbox route")
        route_id = _text(route.get("route_id"), "inbox route id")
        public_route = public_routes.get(route_id)
        policy_route = policy_routes.get(route_id)
        if public_route is None or policy_route is None:
            raise StageError("inbox route is not enrolled")
        selected = route.get("selected_key")
        if selected not in _OLD_FINGERPRINTS:
            raise StageError("seat inbox contains an unexpected key")
        selected_text = _text(selected, "inbox selected key")
        seen = by_route.setdefault(route_id, set())
        if selected_text in seen:
            raise StageError("seat inbox contains a duplicate selected key")
        seen.add(selected_text)
        _positive_int(route.get("generation"), "inbox generation")
        for name in ("requester_broker", "target_broker", "seat_broker"):
            encoded = _base64_broker(route.get(name), f"inbox {name}")
            if encoded.value != _broker_wire(policy_route.get(name), f"root {name}"):
                raise StageError("inbox broker pin does not match root policy")
        host = _object(route.get("host"), "inbox host")
        _fields(host, _INBOX_HOST_FIELDS, "inbox host")
        public_host = _object(public_route.get("host"), "public route host")
        if (
            host.get("id") != public_route["target"]
            or host.get("address") != public_host["address"]
            or host.get("port") != public_host["port"]
            or host.get("public_key") != public_host["public_key"]
            or host.get("identity_file") != _OLD_IDENTITIES[selected_text]
            or host.get("security_key_public")
            != _OLD_KEYS[_OLD_FINGERPRINTS.index(selected_text)]["public_key"]
        ):
            raise StageError("inbox host does not match public enrollment")
        plan = _inbox_plan(route, selected_text)
        if route.get("record_key") != connection_record_key(plan):
            raise StageError("inbox record key is not the production route key")
        if selected_text == _KEY_0407["fingerprint"]:
            result.append(route)
    expected_routes = {
        route_id
        for route_id, route in public_routes.items()
        if route["seat"] == local_machine
    }
    if set(by_route) != expected_routes:
        raise StageError("seat inbox routes do not match the local-seat enrollment")
    for selected in by_route.values():
        if selected != set(_OLD_FINGERPRINTS):
            raise StageError(
                "seat inbox does not have one record for each reviewed key"
            )
    return result


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def transform(
    public_bytes: bytes, policy_bytes: bytes, inbox_bytes: bytes
) -> tuple[bytes, bytes, bytes]:
    """Append the fixed 0408 records while preserving every existing value and order."""
    public = _document(public_bytes, "public enrollment", sort_keys=True, newline=True)
    policy = _document(policy_bytes, "root policy", sort_keys=True, newline=True)
    inbox = _document(inbox_bytes, "seat inbox", sort_keys=False, newline=False)
    public_routes, machine_pins, local_machine = _public_routes(public)
    policy_routes = _policy_routes(policy, public, public_routes, machine_pins)
    inbox_0407_routes = _inbox_0407_routes(
        inbox, public_routes, policy_routes, local_machine
    )
    keys = _list(public.get("keys"), "public keys")
    routes = _list(public.get("routes"), "public routes")
    keys.append(
        {"fingerprint": _FINGERPRINT, "label": _LABEL, "public_key": _PUBLIC_KEY}
    )
    for value in routes:
        route = _object(value, "public route")
        selected = _list(route.get("selected_keys"), "public selected keys")
        host = _object(route.get("host"), "public route host")
        identities = _object(host.get("identity_files"), "public identity files")
        selected.append(_FINGERPRINT)
        identities[_FINGERPRINT] = _IDENTITY
    displayed = _list(policy.get("displayed_keys"), "displayed keys")
    displayed.append(
        {"label": _LABEL, "fingerprint": _FINGERPRINT, "public_key": _PUBLIC_KEY}
    )
    for value in _list(policy.get("routes"), "root routes"):
        route = _object(value, "root route")
        allowed = _list(route.get("allowed_keys"), "allowed keys")
        allowed.append(_FINGERPRINT)
    inbox_routes = _list(inbox.get("routes"), "inbox routes")
    inbox_routes.extend(_inbox_0408(route) for route in inbox_0407_routes)
    return (
        _render(public, sort_keys=True, newline=True),
        _render(policy, sort_keys=True, newline=True),
        _render(inbox, sort_keys=False, newline=False),
    )


def _inbox_plan(route: dict[str, object], fingerprint: str) -> PrivateRoutePlan:
    host = dict(_object(route.get("host"), "inbox host"))
    route_id = route.get("route_id")
    target_broker = route.get("target_broker")
    if not isinstance(route_id, str) or not isinstance(target_broker, str):
        raise StageError("inbox route is incomplete")
    try:
        broker = PublicKey(base64.b64decode(target_broker, validate=True))
        port = host["port"]
        if not isinstance(port, int) or isinstance(port, bool):
            raise StageError("inbox route host is invalid")
        enrollment = HostEnrollment(
            str(host["id"]),
            str(host["address"]),
            port,
            str(host["public_key"]),
            Path(str(host["identity_file"])),
            str(host["security_key_public"]),
            fingerprint,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise StageError("inbox route host is invalid") from error
    try:
        return PrivateRoutePlan(
            bytes.fromhex(route_id), str(host["id"]), fingerprint, enrollment, broker
        )
    except ValueError as error:
        raise StageError("inbox route plan is invalid") from error


def _inbox_0408(route: dict[str, object]) -> dict[str, object]:
    host = dict(_object(route.get("host"), "inbox host"))
    plan = _inbox_plan(route, _KEY_0407["fingerprint"])
    updated = {
        **route,
        "selected_key": _FINGERPRINT,
        "host": {
            **host,
            "identity_file": _IDENTITY,
            "security_key_public": _PUBLIC_KEY,
        },
    }
    updated["record_key"] = connection_record_key(
        PrivateRoutePlan(
            route_id=plan.route_id,
            target_machine=plan.target_machine,
            selected_key_fingerprint=_FINGERPRINT,
            host=HostEnrollment(
                host_id=plan.host.host_id,
                address=plan.host.address,
                port=plan.host.port,
                public_key=plan.host.public_key,
                identity_file=Path(_IDENTITY),
                identity_public_key=_PUBLIC_KEY,
                identity_fingerprint=_FINGERPRINT,
            ),
            target_broker_pin=plan.target_broker_pin,
        )
    )
    return updated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("inbox", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    public, policy, inbox = transform(
        args.public.read_bytes(), args.policy.read_bytes(), args.inbox.read_bytes()
    )
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    args.output.chmod(0o700)
    (args.output / ".nobackup").touch()
    for name, contents in (
        ("public-enrollment-v2.json", public),
        ("root-policy-v1.json", policy),
        ("seat-inbox-v1.json", inbox),
    ):
        destination = args.output / name
        destination.write_bytes(contents)
        destination.chmod(0o600)


if __name__ == "__main__":
    main()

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

_LABEL: Final = "0408"
_FINGERPRINT: Final = "SHA256:CLsTKz+nfV2BmZNa1IYs6yfDTSBio6GIlMkC0H4YpsQ"
_PUBLIC_KEY: Final = (
    "sk-ssh-ed25519@openssh.com "
    "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIRhctYSjIHRb4w+vEpVWhCs+rNyhN7NXSh4aMU/cGWtAAAAB3NzaDpudHc="
)
_IDENTITY: Final = "/home/ntw/.ssh/id_ed25519_sk_ntw_0408"


class StageError(ValueError):
    """The supplied enrolled documents are not the expected reviewed schema."""


def _document(contents: bytes, name: str) -> tuple[dict[str, object], bool]:
    try:
        value: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise StageError(f"{name} is not JSON") from error
    if not _is_object(value):
        raise StageError(f"{name} is not an object")
    newline = contents.endswith(b"\n")
    if _render(value, newline) != contents:
        raise StageError(f"{name} is not canonical compact JSON")
    return value, newline


def _render(value: dict[str, object], newline: bool) -> bytes:
    result = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return result + b"\n" if newline else result


def _list(value: object, name: str) -> list[object]:
    if not _is_list(value):
        raise StageError(f"{name} is not an array")
    return value


def _object(value: object, name: str) -> dict[str, object]:
    if not _is_object(value):
        raise StageError(f"{name} is not an object")
    return value


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def transform(public_bytes: bytes, policy_bytes: bytes, inbox_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """Append the fixed 0408 records while preserving every existing value and order."""
    public, public_newline = _document(public_bytes, "public enrollment")
    policy, policy_newline = _document(policy_bytes, "root policy")
    inbox, inbox_newline = _document(inbox_bytes, "seat inbox")
    keys = _list(public.get("keys"), "public keys")
    if any(_object(item, "public key").get("label") == _LABEL for item in keys):
        raise StageError("0408 is already enrolled")
    routes = _list(public.get("routes"), "public routes")
    keys.append({"fingerprint": _FINGERPRINT, "label": _LABEL, "public_key": _PUBLIC_KEY})
    route_by_id: dict[str, dict[str, object]] = {}
    for value in routes:
        route = _object(value, "public route")
        route_id = route.get("route_id")
        selected = _list(route.get("selected_keys"), "public selected keys")
        host = _object(route.get("host"), "public route host")
        identities = _object(host.get("identity_files"), "public identity files")
        if not isinstance(route_id, str) or _FINGERPRINT in selected or _FINGERPRINT in identities:
            raise StageError("public route cannot accept 0408")
        selected.append(_FINGERPRINT)
        identities[_FINGERPRINT] = _IDENTITY
        route_by_id[route_id] = route
    displayed = _list(policy.get("displayed_keys"), "displayed keys")
    if any(_object(item, "displayed key").get("label") == _LABEL for item in displayed):
        raise StageError("0408 is already displayed")
    displayed.append({"label": _LABEL, "fingerprint": _FINGERPRINT, "public_key": _PUBLIC_KEY})
    for value in _list(policy.get("routes"), "root routes"):
        route = _object(value, "root route")
        route_id = route.get("id")
        allowed = _list(route.get("allowed_keys"), "allowed keys")
        if not isinstance(route_id, str) or route_id not in route_by_id or _FINGERPRINT in allowed:
            raise StageError("root route cannot accept 0408")
        allowed.append(_FINGERPRINT)
    inbox_routes = _list(inbox.get("routes"), "inbox routes")
    additions: list[dict[str, object]] = []
    for value in inbox_routes:
        route = _object(value, "inbox route")
        if route.get("selected_key") != _FINGERPRINT:
            additions.append(_inbox_0408(route))
    inbox_routes.extend(additions)
    return _render(public, public_newline), _render(policy, policy_newline), _render(inbox, inbox_newline)


def _inbox_0408(route: dict[str, object]) -> dict[str, object]:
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
            str(host["id"]), str(host["address"]), port, str(host["public_key"]),
            Path(_IDENTITY), _PUBLIC_KEY, _FINGERPRINT,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise StageError("inbox route host is invalid") from error
    updated = {**route, "selected_key": _FINGERPRINT, "host": {**host, "identity_file": _IDENTITY, "security_key_public": _PUBLIC_KEY}}
    updated["record_key"] = connection_record_key(PrivateRoutePlan(bytes.fromhex(route_id), str(host["id"]), _FINGERPRINT, enrollment, broker))
    return updated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("inbox", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    public, policy, inbox = transform(args.public.read_bytes(), args.policy.read_bytes(), args.inbox.read_bytes())
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.output / "public-enrollment-v2.json").write_bytes(public)
    (args.output / "root-policy-v1.json").write_bytes(policy)
    (args.output / "seat-inbox-v1.json").write_bytes(inbox)


if __name__ == "__main__":
    main()

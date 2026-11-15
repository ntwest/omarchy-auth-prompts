"""Acceptance tests for the one-off reviewed 0408 staging transformer."""

from __future__ import annotations

import base64
import importlib.util
import json
from copy import deepcopy
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypedDict, TypeGuard

import pytest
from privilege_protocol import PublicKey
from privilege_ssh import HostEnrollment
from privilege_transport import PrivateRoutePlan, connection_record_key

if TYPE_CHECKING:
    from types import ModuleType

_KEY_0406 = {
    "fingerprint": "SHA256:v+/v9gjS6ojgZdvD/fMO6HsSeo0zeiCJMvLKPseVetA",
    "label": "0406",
    "public_key": (
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFeaWb7JplXw887WzS6P6buVRlvnqoYjpmlWe+eb5yLXAAAAB3NzaDpudHc="
    ),
}
_KEY_0407 = {
    "fingerprint": "SHA256:Zu4xqFPW8D4nZh+bDX30Jvh7zZHDeGxiX3E9EQwRScw",
    "label": "0407",
    "public_key": (
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICOLfb8sDuYqE/H0ERmDpaRCLkGql1pgt1OEtSS/LEV9AAAAB3NzaDpudHc="
    ),
}
_KEY_0408_FINGERPRINT = "SHA256:CLsTKz+nfV2BmZNa1IYs6yfDTSBio6GIlMkC0H4YpsQ"
_KEY_0408_PUBLIC = (
    "sk-ssh-ed25519@openssh.com "
    "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIRhctYSjIHRb4w+vEpVWhCs+rNyhN7NXSh4aMU/cGWtAAAAB3NzaDpudHc="
)
_IDENTITY_0408 = "/home/ntw/.ssh/id_ed25519_sk_ntw_0408"


class _Transformer(Protocol):
    class StageError(ValueError): ...

    def transform(
        self, public_bytes: bytes, policy_bytes: bytes, inbox_bytes: bytes
    ) -> tuple[bytes, bytes, bytes]: ...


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


def _is_transformer(value: ModuleType) -> TypeGuard[_Transformer]:
    return hasattr(value, "transform") and hasattr(value, "StageError")


def _tool() -> _Transformer:
    path = Path(__file__).parents[1] / "tools/stage_yubikey_0408.py"
    spec = importlib.util.spec_from_file_location("stage_yubikey_0408", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert _is_transformer(module)
    return module


def _broker_wire(seed: int) -> bytes:
    return b"\0\0\0\vssh-ed25519\0\0\0 " + bytes([seed]) * 32


def _ssh_public(seed: int) -> str:
    return f"ssh-ed25519 {base64.b64encode(_broker_wire(seed)).decode('ascii')}"


def _render(value: dict[str, object], *, sort_keys: bool, newline: bool) -> bytes:
    rendered = json.dumps(
        value, separators=(",", ":"), ensure_ascii=True, sort_keys=sort_keys
    ).encode("ascii")
    return rendered + b"\n" if newline else rendered


def _record_key(route: _InboxRoute) -> str:
    host = route["host"]
    return connection_record_key(
        PrivateRoutePlan(
            route_id=bytes.fromhex(str(route["route_id"])),
            target_machine=str(host["id"]),
            selected_key_fingerprint=str(route["selected_key"]),
            host=HostEnrollment(
                host_id=str(host["id"]),
                address=str(host["address"]),
                port=host["port"],
                public_key=str(host["public_key"]),
                identity_file=Path(str(host["identity_file"])),
                identity_public_key=str(host["security_key_public"]),
                identity_fingerprint=str(route["selected_key"]),
            ),
            target_broker_pin=PublicKey(base64.b64decode(str(route["target_broker"]))),
        )
    )


def _documents(*, with_inbox: bool = True) -> tuple[bytes, bytes, bytes]:
    route_id = "1" * 32
    host_public = _ssh_public(4)
    broker_public = _ssh_public(5)
    broker_wire = base64.b64encode(_broker_wire(5)).decode("ascii")
    seat = "main" if with_inbox else "laptop"
    seat_broker_public = broker_public if with_inbox else _ssh_public(6)
    seat_broker_wire = (
        broker_wire if with_inbox else base64.b64encode(_broker_wire(6)).decode("ascii")
    )
    keys: list[dict[str, str]] = [deepcopy(_KEY_0406), deepcopy(_KEY_0407)]
    identities = {
        _KEY_0406["fingerprint"]: "/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
        _KEY_0407["fingerprint"]: "/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
    }
    public: dict[str, object] = {
        "version": 3,
        "local_machine": "main",
        "policy_generation": 4,
        "machines": [
            {"id": "main", "label": "Main", "broker_public_key": broker_wire},
            *(
                []
                if with_inbox
                else [
                    {
                        "id": "laptop",
                        "label": "Laptop",
                        "broker_public_key": seat_broker_wire,
                    }
                ]
            ),
        ],
        "keys": keys,
        "routes": [
            {
                "route_id": route_id,
                "requester": "main",
                "target": "main",
                "seat": seat,
                "selected_keys": [_KEY_0406["fingerprint"], _KEY_0407["fingerprint"]],
                "host": {
                    "address": "main.example",
                    "port": 22,
                    "public_key": host_public,
                    "identity_files": identities,
                },
            }
        ],
    }
    policy: dict[str, object] = {
        "version": 1,
        "boot_identity": "a" * 64,
        "profile": "b" * 128,
        "policy_generation": 4,
        "limits": {"maximum_route_seconds": 600},
        "routes": [
            {
                "id": route_id,
                "requester": "main",
                "target": "main",
                "seat": seat,
                "requester_broker": broker_public,
                "target_broker": broker_public,
                "seat_broker": seat_broker_public,
                "selected_key": _KEY_0407["fingerprint"],
                "allowed_keys": [_KEY_0406["fingerprint"], _KEY_0407["fingerprint"]],
                "caller_uids": [1000],
                "administrator_uids": [1000],
                "route_seconds": 600,
            }
        ],
        "displayed_keys": keys,
    }
    inbox_routes: list[_InboxRoute] = []
    for key in keys if with_inbox else []:
        route: _InboxRoute = {
            "route_id": route_id,
            "selected_key": key["fingerprint"],
            "generation": 4,
            "requester_broker": broker_wire,
            "target_broker": broker_wire,
            "seat_broker": broker_wire,
            "host": {
                "id": "main",
                "address": "main.example",
                "port": 22,
                "public_key": host_public,
                "identity_file": identities[key["fingerprint"]],
                "security_key_public": key["public_key"],
            },
            "record_key": "",
        }
        route["record_key"] = _record_key(route)
        inbox_routes.append(route)
    inbox: dict[str, object] = {
        "version": 1,
        "runtime_base": "/run/user/1000/omarchy-auth-prompts/privilege-connection",
        "routes": inbox_routes,
    }
    return (
        _render(public, sort_keys=True, newline=True),
        _render(policy, sort_keys=True, newline=True),
        _render(inbox, sort_keys=False, newline=False),
    )


def test_transform_adds_one_0408_record_and_preserves_authority() -> None:
    tool = _tool()
    public, policy, inbox = _documents()
    before_public = json.loads(public)
    before_policy = json.loads(policy)
    before_inbox = json.loads(inbox)

    staged_public, staged_policy, staged_inbox = tool.transform(public, policy, inbox)

    after_public = json.loads(staged_public)
    after_policy = json.loads(staged_policy)
    after_inbox = json.loads(staged_inbox)
    assert after_public["machines"] == before_public["machines"]
    assert after_public["local_machine"] == before_public["local_machine"]
    assert after_public["policy_generation"] == before_public["policy_generation"]
    assert (
        after_public["routes"][0]["route_id"] == before_public["routes"][0]["route_id"]
    )
    assert after_public["routes"][0]["selected_keys"] == [
        *before_public["routes"][0]["selected_keys"],
        _KEY_0408_FINGERPRINT,
    ]
    assert after_public["routes"][0]["host"]["identity_files"] == {
        **before_public["routes"][0]["host"]["identity_files"],
        _KEY_0408_FINGERPRINT: _IDENTITY_0408,
    }
    assert after_policy["boot_identity"] == before_policy["boot_identity"]
    assert after_policy["profile"] == before_policy["profile"]
    assert after_policy["limits"] == before_policy["limits"]
    assert after_policy["policy_generation"] == before_policy["policy_generation"]
    assert (
        after_policy["routes"][0]["selected_key"]
        == before_policy["routes"][0]["selected_key"]
    )
    assert after_policy["routes"][0]["allowed_keys"] == [
        *before_policy["routes"][0]["allowed_keys"],
        _KEY_0408_FINGERPRINT,
    ]
    assert after_inbox["routes"][:2] == before_inbox["routes"]
    assert len(after_inbox["routes"]) == 3
    added = after_inbox["routes"][2]
    assert added["selected_key"] == _KEY_0408_FINGERPRINT
    assert added["host"] == {
        **before_inbox["routes"][1]["host"],
        "identity_file": _IDENTITY_0408,
        "security_key_public": _KEY_0408_PUBLIC,
    }
    assert added["record_key"] == _record_key(added)


def test_transform_preserves_an_empty_local_inbox() -> None:
    tool = _tool()
    public, policy, inbox = _documents(with_inbox=False)

    _staged_public, _staged_policy, staged_inbox = tool.transform(public, policy, inbox)

    assert json.loads(staged_inbox)["routes"] == []


@pytest.mark.parametrize(
    "invalid",
    ["noncanonical", "extra", "misbound", "unexpected0408", "broker_mismatch"],
)
def test_transform_refuses_unreviewed_input(invalid: str) -> None:
    tool = _tool()
    public, policy, inbox = _documents()
    if invalid == "noncanonical":
        source = json.loads(public)
        value = {"version": source["version"]}
        value.update((key, item) for key, item in source.items() if key != "version")
        public = _render(value, sort_keys=False, newline=True)
    elif invalid == "extra":
        value = json.loads(public)
        value["unexpected"] = True
        public = _render(value, sort_keys=True, newline=True)
    elif invalid == "misbound":
        value = json.loads(inbox)
        value["routes"][0]["host"]["identity_file"] = _IDENTITY_0408
        inbox = _render(value, sort_keys=False, newline=False)
    elif invalid == "unexpected0408":
        value = json.loads(inbox)
        value["routes"][1]["selected_key"] = _KEY_0408_FINGERPRINT
        inbox = _render(value, sort_keys=False, newline=False)
    else:
        value = json.loads(policy)
        value["routes"][0]["requester_broker"] = _ssh_public(9)
        policy = _render(value, sort_keys=True, newline=True)

    with pytest.raises(tool.StageError):
        tool.transform(public, policy, inbox)

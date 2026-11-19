"""Explicit user controls for the checked SSH connection used by approval RPC."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Literal, NoReturn, Protocol, override

import settings
from privilege_connection import (
    DEFAULT_CONNECTION_LIFETIME_SECONDS,
    MAX_CONNECTION_LIFETIME_SECONDS,
    ManagedMasterProvider,
)
from privilege_enrollment import load_production_enrollment

if TYPE_CHECKING:
    from collections.abc import Sequence

    from privilege_connection import ConnectionStatus


_KEY_LABEL = re.compile(r"[0-9A-Za-z_-]{1,16}\Z")

type ConnectionState = Literal["connected", "disconnected", "expired", "unavailable"]
type ConnectionOperation = Literal["connect", "status", "disconnect"]


class ConnectionCLIError(ValueError):
    """The requested connection control cannot be interpreted safely."""


class _Parser(argparse.ArgumentParser):
    @override
    def error(self, message: str) -> NoReturn:
        raise ConnectionCLIError(message)


@dataclass(frozen=True, slots=True)
class ConnectionRequest:
    operation: ConnectionOperation
    on: str
    key_label: str
    lifetime_seconds: int | None
    json_output: bool


@dataclass(frozen=True, slots=True)
class ConnectionView:
    state: ConnectionState
    target: str
    user: str
    key: str
    remaining_seconds: int
    master_pid: int | None
    master_start: int | None
    reason: str | None


class ConnectionRuntime(Protocol):
    def perform(self, request: ConnectionRequest) -> ConnectionView: ...


def _connection_key(value: str) -> str:
    if _KEY_LABEL.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "key must be 1 to 16 characters of letters, digits, underscore, or hyphen"
        )
    return value


def _duration(value: str) -> int:
    if not 2 <= len(value) <= 8 or value[-1] not in {"s", "m", "h"}:
        raise ConnectionCLIError(
            "--ttl requires seconds, minutes or hours, such as 3600s or 1h"
        )
    digits = value[:-1]
    if not digits.isascii() or not digits.isdecimal():
        raise ConnectionCLIError("--ttl requires a positive whole number")
    seconds = int(digits) * {"s": 1, "m": 60, "h": 3600}[value[-1]]
    if not 0 < seconds <= MAX_CONNECTION_LIFETIME_SECONDS:
        raise ConnectionCLIError("--ttl must be between 1 second and 24 hours")
    return seconds


def parse_connection_request(argv: Sequence[str]) -> ConnectionRequest:
    parser = _Parser(
        prog="privilege-connection",
        description="Keep one checked SSH login open; approve each privileged command separately.",
    )
    parser.add_argument(
        "--version", action="version", version=settings.release_version()
    )
    operations = parser.add_subparsers(dest="operation", required=True)
    for operation in ("connect", "status", "disconnect"):
        control = operations.add_parser(operation)
        control.add_argument(
            "--on", choices=("main", "laptop", "basement", "asus"), required=True
        )
        control.add_argument("--key", type=_connection_key, required=True)
        if operation == "connect":
            control.add_argument(
                "--ttl",
                default="1h",
                help="finite SSH lifetime, default 1h, maximum 24h",
            )
        if operation == "status":
            control.add_argument("--json", action="store_true")
    parsed = vars(parser.parse_args(tuple(argv)))
    operation = parsed.get("operation")
    machine = parsed.get("on")
    key = parsed.get("key")
    if (
        operation not in {"connect", "status", "disconnect"}
        or not isinstance(machine, str)
        or not isinstance(key, str)
    ):
        raise ConnectionCLIError(
            "a connection operation, enrolled machine and key are required"
        )
    if operation == "connect":
        ttl = parsed.get("ttl")
        if not isinstance(ttl, str):
            raise ConnectionCLIError("--ttl must be text")
        return ConnectionRequest("connect", machine, key, _duration(ttl), False)
    if operation == "status":
        return ConnectionRequest(
            "status", machine, key, None, parsed.get("json") is True
        )
    return ConnectionRequest("disconnect", machine, key, None, False)


class ProductionConnectionRuntime:
    def perform(self, request: ConnectionRequest) -> ConnectionView:
        enrollment = load_production_enrollment()
        if enrollment.local_machine == request.on:
            raise ConnectionCLIError("select a remote machine for this connection")
        route = enrollment.select_by_key_label(
            requester=request.on,
            target=request.on,
            seat=enrollment.local_machine,
            key_label=request.key_label,
        )
        askpass = settings.tool("seat-askpass")
        if askpass is None:
            raise ConnectionCLIError(
                "the installed contextual SSH askpass is unavailable"
            )
        manager = ManagedMasterProvider(selected_route=route, askpass=askpass)
        if request.operation == "connect":
            status = manager.connect(
                lifetime_seconds=request.lifetime_seconds
                or DEFAULT_CONNECTION_LIFETIME_SECONDS
            )
        elif request.operation == "disconnect":
            status = manager.disconnect()
        else:
            status = manager.status()
        return _view(status, target=route.target.label, key=route.key.label)


def _view(status: ConnectionStatus, *, target: str, key: str) -> ConnectionView:
    owner = status.lease.owner if status.lease is not None else None
    return ConnectionView(
        state=status.state,
        target=target,
        user="ntw",
        key=key,
        remaining_seconds=status.remaining_seconds,
        master_pid=owner.pid if owner is not None else None,
        master_start=owner.start_time if owner is not None else None,
        reason=status.reason,
    )


def _human(view: ConnectionView) -> str:
    destination = f"{view.target} as {view.user}"
    if view.state == "connected":
        minutes = max(1, (view.remaining_seconds + 59) // 60)
        return (
            f"Connected to {destination}. Key {view.key}. Expires in {minutes} minutes."
        )
    if view.state == "disconnected":
        return f"Disconnected from {destination}."
    if view.state == "expired":
        return f"Connection to {destination} expired. Connect again before the next command."
    return f"Connection to {destination} is unavailable: {view.reason or 'identity could not be verified'}."


def main(argv: Sequence[str], *, runtime: ConnectionRuntime | None = None) -> int:
    try:
        request = parse_connection_request(argv)
    except ConnectionCLIError as error:
        print(f"privilege-connection: {error}", file=sys.stderr)
        return 2
    try:
        view = (ProductionConnectionRuntime() if runtime is None else runtime).perform(
            request
        )
    except (OSError, ValueError) as error:
        print(f"privilege-connection: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(asdict(view), sort_keys=True)
        if request.json_output
        else _human(view)
    )
    return (
        0
        if (
            view.state == "connected"
            or (request.operation == "disconnect" and view.state == "disconnected")
        )
        else 1
    )

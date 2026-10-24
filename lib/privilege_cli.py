"""Parse and dispatch the fail-closed remote privilege-seat command line."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

from privilege_protocol import (
    MAX_AGGREGATE_ARGUMENT_BYTES,
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENTS,
    MAX_RENDERED_COMMAND_BYTES,
    ProtocolError,
    validate_pkexec_strings,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


Operation = Literal["open", "run", "launch", "list", "status", "close"]

_MACHINES = frozenset(("main", "laptop", "basement"))
_KEYS = frozenset(("0406", "0407"))
_DEFAULT_ROUTE_TTL_SECONDS = 600
_MAX_ROUTE_TTL_SECONDS = 86_400
_DEFAULT_APPROVAL_TTL_SECONDS = 120
_MAX_APPROVAL_TTL_SECONDS = 600


class CLIError(ValueError):
    """The command line cannot safely describe a privilege request."""


class ScopeRefused(CLIError):
    """The remote broker refused the requested route or invocation."""


@dataclass(frozen=True, slots=True)
class ParsedRequest:
    """A complete command request with no implicit process or agent attachment."""

    operation: Operation
    on: str | None
    target: str | None
    allowed_targets: tuple[str, ...]
    selected_key: str | None
    route_ttl_seconds: int | None
    approval_ttl_seconds: int | None
    argv: tuple[str, ...]
    request_id: str | None
    attach_existing: bool
    replace_route: bool


class BrokerClient(Protocol):
    """The deliberately injected boundary to a future authenticated broker transport."""

    def request(self, message: ParsedRequest) -> object:
        """Submit exactly one already-parsed request to the broker."""


def _value(tokens: tuple[str, ...], index: int, option: str) -> tuple[str, int]:
    value_index = index + 1
    if value_index >= len(tokens):
        raise CLIError(f"{option} requires a value")
    return tokens[value_index], value_index + 1


def _machine(value: str, option: str) -> str:
    if value not in _MACHINES:
        raise CLIError(f"{option} must name an enrolled machine")
    return value


def _key(value: str) -> str:
    if value not in _KEYS:
        raise CLIError("--key must name an enrolled security key")
    return value


def _ttl(value: str, option: str, maximum: int) -> int:
    digits = value[:-1]
    if (
        not value.endswith("s")
        or not digits.isascii()
        or not digits.isdecimal()
        or len(digits) > len(str(maximum))
    ):
        raise CLIError(f"{option} must be a positive number of seconds, for example 120s")
    seconds = int(digits)
    if not 0 < seconds <= maximum:
        raise CLIError(f"{option} must be between 1s and {maximum}s")
    return seconds


def _required(value: str | None, option: str) -> str:
    if value is None:
        raise CLIError(f"{option} is required")
    return value


def _command(argv: tuple[str, ...], operation: str) -> tuple[str, ...]:
    if not argv:
        raise CLIError(f"{operation} requires a command after --")
    if not argv[0].startswith("/"):
        raise CLIError(f"{operation} requires an absolute executable path")
    if len(argv) > MAX_ARGUMENTS:
        raise CLIError("command has too many arguments")

    encoded: list[bytes] = []
    aggregate = 0
    for argument in argv:
        if "\0" in argument:
            raise CLIError("command arguments cannot contain NUL")
        try:
            raw_argument = argument.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CLIError("command arguments must be valid UTF-8") from exc
        if len(raw_argument) > MAX_ARGUMENT_BYTES:
            raise CLIError("a command argument is too long")
        aggregate += len(raw_argument)
        encoded.append(raw_argument)
    if aggregate > MAX_AGGREGATE_ARGUMENT_BYTES:
        raise CLIError("command arguments are too large")

    if operation == "run":
        try:
            validate_pkexec_strings(encoded, display_limit=MAX_RENDERED_COMMAND_BYTES)
        except ProtocolError as exc:
            raise CLIError("command cannot be presented safely for pkexec approval") from exc
    return argv


def _options_and_command(tokens: tuple[str, ...], operation: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        delimiter = tokens.index("--")
    except ValueError as exc:
        raise CLIError(f"{operation} requires -- before its command") from exc
    return tokens[1:delimiter], _command(tokens[delimiter + 1 :], operation)


def _parse_open(tokens: tuple[str, ...]) -> ParsedRequest:
    on: str | None = None
    key: str | None = None
    ttl = _DEFAULT_ROUTE_TTL_SECONDS
    allowed_targets: list[str] = []
    replace = False
    seen: set[str] = set()
    index = 1
    while index < len(tokens):
        option = tokens[index]
        if option == "--replace":
            if replace:
                raise CLIError("--replace cannot be repeated")
            replace = True
            index += 1
        elif option == "--on":
            if option in seen:
                raise CLIError("--on cannot be repeated")
            value, index = _value(tokens, index, option)
            on = _machine(value, option)
            seen.add(option)
        elif option == "--key":
            if option in seen:
                raise CLIError("--key cannot be repeated")
            value, index = _value(tokens, index, option)
            key = _key(value)
            seen.add(option)
        elif option == "--ttl":
            if option in seen:
                raise CLIError("--ttl cannot be repeated")
            value, index = _value(tokens, index, option)
            ttl = _ttl(value, option, _MAX_ROUTE_TTL_SECONDS)
            seen.add(option)
        elif option == "--allow":
            value, index = _value(tokens, index, option)
            target = _machine(value, option)
            if target in allowed_targets:
                raise CLIError("--allow cannot name the same target twice")
            allowed_targets.append(target)
        else:
            raise CLIError(f"unsupported open option: {option}")

    requester = _required(on, "--on")
    if requester in allowed_targets:
        raise CLIError("--allow cannot name the requester machine")
    return ParsedRequest(
        operation="open",
        on=requester,
        target=None,
        allowed_targets=tuple(allowed_targets),
        selected_key=_required(key, "--key"),
        route_ttl_seconds=ttl,
        approval_ttl_seconds=None,
        argv=(),
        request_id=None,
        attach_existing=False,
        replace_route=replace,
    )


def _parse_execution(tokens: tuple[str, ...], operation: Literal["run", "launch"]) -> ParsedRequest:
    options, argv = _options_and_command(tokens, operation)
    on: str | None = None
    target: str | None = None
    approval_ttl = _DEFAULT_APPROVAL_TTL_SECONDS
    seen: set[str] = set()
    index = 0
    while index < len(options):
        option = options[index]
        if option == "--on":
            if option in seen:
                raise CLIError("--on cannot be repeated")
            value, index = _value(options, index, option)
            on = _machine(value, option)
            seen.add(option)
        elif option == "--to" and operation == "run":
            if option in seen:
                raise CLIError("--to cannot be repeated")
            value, index = _value(options, index, option)
            target = _machine(value, option)
            seen.add(option)
        elif option == "--approval-ttl" and operation == "run":
            if option in seen:
                raise CLIError("--approval-ttl cannot be repeated")
            value, index = _value(options, index, option)
            approval_ttl = _ttl(value, option, _MAX_APPROVAL_TTL_SECONDS)
            seen.add(option)
        else:
            raise CLIError(f"unsupported {operation} option: {option}")

    requester = _required(on, "--on")
    if target == requester:
        raise CLIError("--to cannot name the requester machine")
    effective_target = requester if target is None else target
    return ParsedRequest(
        operation=operation,
        on=requester,
        target=effective_target,
        allowed_targets=(),
        selected_key=None,
        route_ttl_seconds=None,
        approval_ttl_seconds=approval_ttl if operation == "run" else None,
        argv=argv,
        request_id=None,
        attach_existing=False,
        replace_route=False,
    )


def _parse_status(tokens: tuple[str, ...]) -> ParsedRequest:
    on: str | None = None
    target: str | None = None
    request_id: str | None = None
    seen: set[str] = set()
    index = 1
    while index < len(tokens):
        option = tokens[index]
        if option not in {"--on", "--to", "--request"} or option in seen:
            raise CLIError(f"unsupported status option: {option}")
        value, index = _value(tokens, index, option)
        seen.add(option)
        if option == "--on":
            on = _machine(value, option)
        elif option == "--to":
            target = _machine(value, option)
        else:
            if len(value) != 32 or any(character not in "0123456789abcdefABCDEF" for character in value):
                raise CLIError("--request must be a 128-bit hexadecimal request identifier")
            request_id = value

    requester = _required(on, "--on")
    if target == requester:
        raise CLIError("--to cannot name the requester machine")
    effective_target = requester if target is None else target
    return ParsedRequest(
        operation="status",
        on=requester,
        target=effective_target,
        allowed_targets=(),
        selected_key=None,
        route_ttl_seconds=None,
        approval_ttl_seconds=None,
        argv=(),
        request_id=_required(request_id, "--request"),
        attach_existing=False,
        replace_route=False,
    )


def _parse_close(tokens: tuple[str, ...]) -> ParsedRequest:
    if len(tokens) != 3 or tokens[1] != "--on":
        raise CLIError("close requires exactly --on <machine>")
    return ParsedRequest(
        operation="close",
        on=_machine(tokens[2], "--on"),
        target=None,
        allowed_targets=(),
        selected_key=None,
        route_ttl_seconds=None,
        approval_ttl_seconds=None,
        argv=(),
        request_id=None,
        attach_existing=False,
        replace_route=False,
    )


def parse_request(argv: Sequence[str]) -> ParsedRequest:
    """Return one bounded request; parsing never starts a process or a transport."""
    tokens = tuple(argv)
    if not tokens:
        raise CLIError("a privilege-seat operation is required")
    match tokens[0]:
        case "open":
            return _parse_open(tokens)
        case "run":
            return _parse_execution(tokens, "run")
        case "launch":
            return _parse_execution(tokens, "launch")
        case "list":
            if len(tokens) != 1:
                raise CLIError("list accepts no options")
            return ParsedRequest(
                operation="list",
                on=None,
                target=None,
                allowed_targets=(),
                selected_key=None,
                route_ttl_seconds=None,
                approval_ttl_seconds=None,
                argv=(),
                request_id=None,
                attach_existing=False,
                replace_route=False,
            )
        case "status":
            return _parse_status(tokens)
        case "close":
            return _parse_close(tokens)
        case operation:
            raise CLIError(f"unsupported privilege-seat operation: {operation}")


def dispatch(request: ParsedRequest, client: BrokerClient) -> object:
    """Send one request through the supplied broker client and preserve its refusal."""
    response = client.request(request)
    if isinstance(response, ScopeRefused):
        raise response
    return response


def main(argv: Sequence[str] | None = None) -> int:
    """Fail closed until a separately reviewed production broker client is installed."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    try:
        parse_request(arguments)
    except CLIError as exc:
        print(f"privilege-seat: {exc}", file=sys.stderr)
        return 64
    print("privilege-seat: no production broker client is configured", file=sys.stderr)
    return 64

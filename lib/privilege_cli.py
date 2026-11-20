"""Parse privilege requests and render the installed enrolled runtime's results."""

from __future__ import annotations

import re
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


Operation = Literal["open", "enter", "run", "launch", "list", "status", "close"]

_MACHINE_NAMES = frozenset(("main", "laptop", "basement", "asus"))
_REQUESTER_NAMES = _MACHINE_NAMES
_SEAT_NAMES = frozenset(("main", "laptop", "asus"))
_KEY_LABEL = re.compile(r"[0-9A-Za-z_-]{1,16}\Z")
_DEFAULT_ROUTE_TTL_SECONDS = 600
_MAX_ROUTE_TTL_SECONDS = 86_400
_DEFAULT_APPROVAL_TTL_SECONDS = 120
_MAX_APPROVAL_TTL_SECONDS = 600
_REQUEST_ID_LENGTH = 32


class CLIError(ValueError):
    """The command line cannot safely describe a privilege request."""


class TransportError(CLIError):
    """A future transport refused or could not carry a parsed request."""


class ScopeRefused(TransportError):
    """The enrolled transport refused the requested route or scope."""


class TransportUnavailable(TransportError):
    """The required enrolled transport is absent or deliberately inactive."""


class PreRouteOpenRefusal(TransportUnavailable):
    """A checked private master failed before any root route-open operation ran."""


class RouteOpenRolledBack(TransportUnavailable):
    """Every route-open side effect was proved closed after refusal."""


@dataclass(frozen=True, slots=True)
class ParsedRequest:
    """One bounded request, with no inferred seat, target, or key state.

    ``on`` is the exact enrolled requester-machine name. The future transport
    derives the approval seat from root-owned enrollment, never from an
    environment variable or this CLI, except that ``enter`` explicitly names
    an untrusted ``approval_seat`` for enrollment validation. For ``enter``,
    the requester comes from local root enrollment and ``on`` remains absent.
    A missing ``target`` is normalized to ``on`` for other operations that
    execute or inspect a target.
    """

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
    approval_seat: str | None = None
    only_selected_key: bool = False


class BrokerClient(Protocol):
    """The injected boundary to a future authenticated, enrolled transport."""

    def request(self, message: ParsedRequest, /) -> object:
        """Submit exactly one already-validated request without changing it."""
        ...


class UnsupportedTransport:
    """The default while no enrolled remote transport is installed."""

    def request(self, message: ParsedRequest) -> object:
        """Refuse before any SSH, key, polkit, or root-facing operation."""
        del message
        raise TransportUnavailable(
            "remote privilege transport is not installed; request refused before approval"
        )


def _value(tokens: tuple[str, ...], index: int, option: str) -> tuple[str, int]:
    value_index = index + 1
    if value_index >= len(tokens):
        raise CLIError(f"{option} requires a value")
    return tokens[value_index], value_index + 1


def _machine(value: str, option: str) -> str:
    if value not in _MACHINE_NAMES:
        raise CLIError(
            f"{option} must name exactly one enrolled machine: main, laptop, basement, or asus"
        )
    return value


def _requester(value: str, option: str) -> str:
    if value not in _REQUESTER_NAMES:
        raise CLIError(
            f"{option} must name exactly one requester machine: main, laptop, basement, or asus"
        )
    return value


def _seat(value: str, option: str) -> str:
    if value not in _SEAT_NAMES:
        raise CLIError(
            f"{option} must name exactly one approval seat: main, laptop, or asus"
        )
    return value


def _key(value: str) -> str:
    if _KEY_LABEL.fullmatch(value) is None:
        raise CLIError(
            "--key must be 1 to 16 characters of letters, digits, underscore, or hyphen"
        )
    return value


def _ttl(value: str, option: str, maximum: int) -> int:
    digits = value.removesuffix("s")
    if (
        not value.endswith("s")
        or not digits.isascii()
        or not digits.isdecimal()
        or len(digits) > len(str(maximum))
    ):
        raise CLIError(
            f"{option} must be a positive number of seconds, for example 120s"
        )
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
            raise CLIError(
                "command cannot be presented safely for pkexec approval"
            ) from exc
    return argv


def _options_and_command(
    tokens: tuple[str, ...], operation: str
) -> tuple[tuple[str, ...], tuple[str, ...]]:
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
    only_selected_key = False
    seen: set[str] = set()
    index = 1
    while index < len(tokens):
        option = tokens[index]
        if option == "--replace":
            if replace:
                raise CLIError("--replace cannot be repeated")
            replace = True
            index += 1
        elif option == "--only-key":
            if only_selected_key:
                raise CLIError("--only-key cannot be repeated")
            only_selected_key = True
            index += 1
        elif option == "--on":
            if option in seen:
                raise CLIError("--on cannot be repeated")
            value, index = _value(tokens, index, option)
            on = _requester(value, option)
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
        only_selected_key=only_selected_key,
    )


def _parse_execution(
    tokens: tuple[str, ...], operation: Literal["run", "launch"]
) -> ParsedRequest:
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
            on = _requester(value, option)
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
    return ParsedRequest(
        operation=operation,
        on=requester,
        target=requester if target is None else target,
        allowed_targets=(),
        selected_key=None,
        route_ttl_seconds=None,
        approval_ttl_seconds=approval_ttl if operation == "run" else None,
        argv=argv,
        request_id=None,
        attach_existing=False,
        replace_route=False,
    )


def _parse_enter(tokens: tuple[str, ...]) -> ParsedRequest:
    try:
        delimiter = tokens.index("--")
    except ValueError:
        options, argv = tokens[1:], ()
    else:
        options = tokens[1:delimiter]
        tail = tokens[delimiter + 1 :]
        argv = _command(tail, "enter") if tail else ()
    seat: str | None = None
    key: str | None = None
    seen: set[str] = set()
    index = 0
    while index < len(options):
        option = options[index]
        if option not in {"--seat", "--key"} or option in seen:
            raise CLIError(f"unsupported enter option: {option}")
        value, index = _value(options, index, option)
        seen.add(option)
        if option == "--seat":
            seat = _seat(value, option)
        else:
            key = _key(value)
    return ParsedRequest(
        operation="enter",
        on=None,
        target=None,
        allowed_targets=(),
        selected_key=_required(key, "--key"),
        route_ttl_seconds=None,
        approval_ttl_seconds=None,
        argv=argv,
        request_id=None,
        attach_existing=False,
        replace_route=False,
        approval_seat=_required(seat, "--seat"),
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
            on = _requester(value, option)
        elif option == "--to":
            target = _machine(value, option)
        else:
            if len(value) != _REQUEST_ID_LENGTH or any(
                character not in "0123456789abcdefABCDEF" for character in value
            ):
                raise CLIError(
                    "--request must be a 128-bit hexadecimal request identifier"
                )
            request_id = value.lower()

    requester = _required(on, "--on")
    if target == requester:
        raise CLIError("--to cannot name the requester machine")
    return ParsedRequest(
        operation="status",
        on=requester,
        target=requester if target is None else target,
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
        on=_requester(tokens[2], "--on"),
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
        case "enter":
            return _parse_enter(tokens)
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


@dataclass(frozen=True, slots=True)
class PrivilegeCLIResponse:
    """A composed operation's process status and bounded user-facing report."""

    exit_status: int
    message: str | None = None
    diagnostic: str | None = None

    def __post_init__(self) -> None:
        if type(self.exit_status) is not int or not 0 <= self.exit_status <= 255:
            raise ValueError("privilege CLI exit status is invalid")


def dispatch(request: ParsedRequest, client: BrokerClient) -> object:
    """Submit exactly one parsed request through the explicitly supplied client."""
    return client.request(request)


def _production_client() -> BrokerClient:
    # Import after parsing: malformed requests never construct a transport.
    from privilege_cli_runtime import ProductionPrivilegeRuntime

    return ProductionPrivilegeRuntime()


def _remote_entry(arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
    if (
        len(arguments) != 2
        or not 0 < len(arguments[1]) <= 32768
        or len(arguments[1]) % 2
        or any(character not in "0123456789abcdef" for character in arguments[1])
    ):
        raise CLIError("remote entry requires one bounded canonical hex frame")
    from privilege_cli_runtime import ProductionPrivilegeRuntime

    return ProductionPrivilegeRuntime().remote_entry(bytes.fromhex(arguments[1]))


def main(
    argv: Sequence[str] | None = None, *, client: BrokerClient | None = None
) -> int:
    """Validate before constructing the enrolled runtime; preserve its process status."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    if arguments == ("--version",):
        from settings import release_version

        print(release_version())
        return 0
    try:
        if arguments[:1] == ("--remote-entry-v1",):
            if client is not None:
                raise CLIError("remote entry requires the installed composition")
            reply = _remote_entry(arguments)
        else:
            reply = dispatch(
                parse_request(arguments),
                _production_client() if client is None else client,
            )
    except CLIError as exc:
        print(f"privilege-seat: {exc}", file=sys.stderr)
        return 69 if isinstance(exc, TransportUnavailable) else 64
    if isinstance(reply, PrivilegeCLIResponse):
        if reply.message is not None:
            print(reply.message)
        if reply.diagnostic is not None:
            print(f"privilege-seat: {reply.diagnostic}", file=sys.stderr)
        return reply.exit_status
    return 0

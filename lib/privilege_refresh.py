"""One command that keeps remote privilege approval working after updates and reboots."""

from __future__ import annotations

import argparse
import json
import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, Protocol, TypeIs, override

import settings

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

type Machine = Literal["main", "laptop", "basement", "asus"]

MACHINES: Final[tuple[Machine, ...]] = ("main", "laptop", "basement", "asus")
HOSTNAMES: Final[Mapping[str, Machine]] = {
    "omarchy-main": "main",
    "omarchy-legion-laptop": "laptop",
    "omarchy-basement": "basement",
    "omarchy-asus-l203m": "asus",
}
# The user's SSH Host names; main is reached by its hostname from the other machines.
SSH_ALIASES: Final[Mapping[Machine, str]] = {
    "main": "omarchy-main",
    "laptop": "laptop",
    "basement": "basement",
    "asus": "asus-l203m",
}
SOCKET_PATH: Final = Path("/run/omarchy-privilege-refresh/refresh.sock")
PUBLIC_ENROLLMENT: Final = Path("/etc/omarchy-privilege/public-enrollment-v2.json")
REMOTE_PROGRAM: Final = "~/.local/bin/privilege-refresh"
FALLBACK: Final = (
    "run: pkexec-queued /usr/libexec/omarchy-privilege/install-root.py refresh"
)
_MAX_REPLY_BYTES: Final = 65_536
_REFRESH_LINE: Final = re.compile(
    r"refresh=(\w+) profile_changed=(true|false) generation=([0-9]+)"
)
# Above the service's RuntimeMaxSec plus TimeoutStopSec (3300 s + 600 s), which is above the sum of its step timeouts.
SOCKET_TIMEOUT_SECONDS: Final = 3960.0
SSH_TIMEOUT_SECONDS: Final = 4200.0
PUBLIC_ENROLLMENT_PATH: Final = "/etc/omarchy-privilege/public-enrollment-v2.json"
ROOT_SYNC_COMMAND: Final = "pkexec-queued /usr/libexec/omarchy-privilege/install-root.py sync-target-generations"


class RefreshCliError(ValueError):
    """A refresh request cannot be interpreted or answered safely."""


@dataclass(frozen=True, slots=True)
class Reply:
    """One machine's answer: success, and the text to show."""

    ok: bool
    text: str


@dataclass(frozen=True, slots=True)
class RemoteRun:
    """What an `ssh` invocation returned."""

    returncode: int
    stdout: str
    stderr: str


class Runtime(Protocol):
    """Everything the command does outside this process."""

    def hostname(self) -> str: ...

    def socket_request(self, request: Mapping[str, object]) -> Reply: ...

    def ssh(
        self, alias: str, command: str, stdin: bytes | None = None
    ) -> RemoteRun: ...

    def seat_machines(self) -> frozenset[str]: ...

    def public_enrollment(self, machine: Machine) -> Reply: ...


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


class ProductionRuntime(Runtime):
    """The real socket, SSH and enrollment file."""

    @override
    def hostname(self) -> str:
        return socket.gethostname()

    @override
    def socket_request(self, request: Mapping[str, object]) -> Reply:
        payload = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(SOCKET_TIMEOUT_SECONDS)
                connection.connect(str(SOCKET_PATH))
                connection.sendall(payload)
                connection.shutdown(socket.SHUT_WR)
                data = b""
                while len(data) <= _MAX_REPLY_BYTES:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        except OSError as error:
            return Reply(
                False, f"the refresh socket is unavailable ({error}); {FALLBACK}"
            )
        return parse_socket_reply(data)

    @override
    def ssh(self, alias: str, command: str, stdin: bytes | None = None) -> RemoteRun:
        try:
            completed = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", alias, command],
                input=stdin,
                stdin=None if stdin is not None else subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=SSH_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return RemoteRun(255, "", f"ssh failed: {error}")
        return RemoteRun(
            completed.returncode,
            completed.stdout.decode("utf-8", errors="replace"),
            completed.stderr.decode("utf-8", errors="replace"),
        )

    @override
    def seat_machines(self) -> frozenset[str]:
        return seats_from_enrollment(PUBLIC_ENROLLMENT)

    @override
    def public_enrollment(self, machine: Machine) -> Reply:
        if HOSTNAMES.get(self.hostname()) == machine:
            try:
                return Reply(True, PUBLIC_ENROLLMENT.read_text(encoding="utf-8"))
            except (OSError, ValueError) as error:
                return Reply(False, f"public enrollment is unreadable: {error}")
        run = self.ssh(SSH_ALIASES[machine], f"cat {PUBLIC_ENROLLMENT_PATH}")
        if run.returncode != 0:
            return Reply(False, f"{machine} public enrollment is unreadable")
        return Reply(True, run.stdout)


def parse_socket_reply(data: bytes) -> Reply:
    """Read the service's one-line JSON answer."""
    try:
        value: object = json.loads(data)
    except ValueError:
        return Reply(False, "the refresh service sent an unreadable answer")
    if not _is_object(value):
        return Reply(False, "the refresh service sent an unreadable answer")
    ok = value.get("ok")
    text = value.get("output") if ok is True else value.get("message")
    if not isinstance(ok, bool) or not isinstance(text, str):
        return Reply(False, "the refresh service sent an unreadable answer")
    return Reply(ok, text.strip())


def seats_from_enrollment(path: Path) -> frozenset[str]:
    """Machines that seat at least one route, from the public enrollment."""
    try:
        document: object = json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        raise RefreshCliError(f"public enrollment is unreadable: {error}") from error
    routes = document.get("routes") if _is_object(document) else None
    if not _is_list(routes):
        raise RefreshCliError("public enrollment has no routes")
    seats = {
        route["seat"]
        for route in routes
        if _is_object(route) and isinstance(route.get("seat"), str)
    }
    return frozenset(seat for seat in seats if isinstance(seat, str))


def parse_refresh_line(text: str) -> tuple[str, int] | None:
    """Return the line and generation of the one whole line that is a refresh result."""
    for line in text.splitlines():
        match = _REFRESH_LINE.fullmatch(line)
        if match is not None:
            return line, int(match.group(3))
    return None


def refresh_machine(runtime: Runtime, machine: Machine) -> Reply:
    """Refresh one machine: through the local socket, or over SSH for the others."""
    if HOSTNAMES.get(runtime.hostname()) == machine:
        return runtime.socket_request({"op": "refresh"})
    run = runtime.ssh(SSH_ALIASES[machine], f"{REMOTE_PROGRAM} local")
    if run.returncode != 0:
        detail = (run.stdout or run.stderr).strip().splitlines()
        last = detail[-1] if detail else f"ssh exited {run.returncode}"
        return Reply(False, f"{machine} refused: {last}")
    return Reply(True, run.stdout.strip())


def run_refresh(runtime: Runtime, targets: Sequence[Machine]) -> tuple[int, list[str]]:
    """Refresh every target in turn; one failure does not stop the others."""
    lines: list[str] = []
    failed = False
    for machine in targets:
        reply = refresh_machine(runtime, machine)
        parsed = parse_refresh_line(reply.text) if reply.ok else None
        if parsed is None:
            failed = True
            detail = reply.text if not reply.ok else "unexpected output"
            lines.append(f"{machine}: FAILED {detail}")
        else:
            lines.append(f"{machine}: {parsed[0]}")
    return (1 if failed else 0), lines


def policy_generation(text: str) -> int:
    """The generation a machine's public enrollment names; version 2 is always 1."""
    try:
        document: object = json.loads(text)
    except ValueError as error:
        raise RefreshCliError("public enrollment is not JSON") from error
    if not _is_object(document):
        raise RefreshCliError("public enrollment is not an object")
    version = document.get("version")
    generation = document.get("policy_generation")
    if version == 2 and "policy_generation" not in document:
        return 1
    if version == 3 and type(generation) is int and generation > 0:
        return generation
    raise RefreshCliError("public enrollment names no usable generation")


def sync_plan(runtime: Runtime) -> tuple[int, list[str]]:
    """Name the root command each seat machine needs; nothing is changed or authorized here."""
    generations: dict[str, int] = {}
    lines: list[str] = []
    failed = False
    for machine in MACHINES:
        reply = runtime.public_enrollment(machine)
        try:
            if not reply.ok:
                raise RefreshCliError(reply.text)
            generations[machine] = policy_generation(reply.text)
        except RefreshCliError as error:
            failed = True
            lines.append(f"{machine}: FAILED {error}")
    seats = runtime.seat_machines()
    payload = json.dumps(generations, sort_keys=True, separators=(",", ":"))
    lines.extend(
        f"{machine}: run on {machine} as the administrator:\n"
        f"  printf '%s' '{payload}' | {ROOT_SYNC_COMMAND}"
        for machine in MACHINES
        if machine in seats
    )
    return (1 if failed else 0), lines


def main(argv: Sequence[str], *, runtime: Runtime | None = None) -> int:
    """`privilege-refresh [all|main|laptop|basement|asus|sync-plan]`; `local` serves SSH."""
    parser = argparse.ArgumentParser(prog="privilege-refresh")
    parser.add_argument(
        "target",
        nargs="?",
        default="all",
        choices=("all", *MACHINES, "sync-plan", "local"),
    )
    parser.add_argument(
        "--version", action="version", version=settings.release_version()
    )
    try:
        parsed = parser.parse_args(list(argv))
    except SystemExit as error:
        return 2 if error.code else 0
    active = ProductionRuntime() if runtime is None else runtime
    target = str(parsed.target)
    if target == "local":
        reply = active.socket_request({"op": "refresh"})
        print(reply.text, file=sys.stdout if reply.ok else sys.stderr)
        return 0 if reply.ok else 1
    if target == "sync-plan":
        code, lines = sync_plan(active)
        print("\n".join(lines))
        return code
    try:
        code, lines = run_refresh(
            active, MACHINES if target == "all" else (_machine(target),)
        )
    except RefreshCliError as error:
        print(f"privilege-refresh: {error}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return code


def _machine(name: str) -> Machine:
    for machine in MACHINES:
        if machine == name:
            return machine
    raise RefreshCliError("unknown machine")

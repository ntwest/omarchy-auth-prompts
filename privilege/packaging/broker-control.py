#!/usr/bin/python3 -I
"""Root-only fixed maintenance status request to the local broker."""

from __future__ import annotations

import argparse
import json
import os
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal, override

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


_ENDPOINT: Final = Path("/run/omarchy-privilege-broker/broker.sock")
_STATUS_REQUEST: Final = b"PMNS\x01"
_QUIESCE_REQUEST: Final = b"PMNT\x01"
_SUCCESS: Final = b"PMNA\x01"
_REFUSAL: Final = b"PMNR\x01"
_DEADLINE_SECONDS: Final = 120.0
_ERRORS: Final = (
    "invalid_input",
    "unsupported_operation",
    "denied",
    "expired",
    "cancelled",
    "unavailable",
    "unknown_execution_outcome",
)


class BrokerControlError(ValueError):
    """The broker maintenance status cannot be obtained safely."""


@dataclass(frozen=True)
class BrokerStatus:
    admission_closed: bool
    scopes_closed: bool
    active_committed_jobs: int


@dataclass(frozen=True)
class BrokerSettlement:
    """The terminal record emitted by the fixed broker-independent settler."""

    admission_closed: bool
    scopes_closed: bool
    authentication_settled: bool
    outcomes_settled: bool
    active_committed_jobs: int


@dataclass(frozen=True)
class ReactivationQuiescence:
    """Whether the old authority can safely be replaced without touching a job."""

    replacement_ready: bool
    active_committed_jobs: int


@dataclass(frozen=True)
class BrokerRefusal:
    error: Literal[
        "invalid_input",
        "unsupported_operation",
        "denied",
        "expired",
        "cancelled",
        "unavailable",
        "unknown_execution_outcome",
    ]


@dataclass(frozen=True)
class Packet:
    data: bytes
    file_descriptors: int = 0
    ancillary: bool = False
    truncated: bool = False
    control_truncated: bool = False


class Transport:
    def exchange(self, endpoint: Path, request: bytes, deadline: float) -> Packet:
        """Send exactly one request and return exactly one packet."""
        raise NotImplementedError


def _secure_endpoint(endpoint: Path, required_uid: int) -> None:
    current = endpoint.parent
    while True:
        try:
            details = current.lstat()
        except OSError as error:
            raise BrokerControlError("broker socket ancestor is unavailable") from error
        mode = stat.S_IMODE(details.st_mode)
        temporary_root = (
            required_uid != 0
            and current == Path("/tmp")
            and details.st_uid == 0
            and mode & stat.S_ISVTX != 0
        )
        system_root = details.st_uid == 0 and mode & 0o022 == 0
        if (
            not stat.S_ISDIR(details.st_mode)
            or current.is_symlink()
            or (mode & 0o022 != 0 and not temporary_root)
            or (
                details.st_uid != required_uid
                and not temporary_root
                and not system_root
            )
        ):
            raise BrokerControlError("broker socket ancestor is unsafe")
        if current.parent == current:
            break
        current = current.parent
    try:
        details = endpoint.lstat()
    except OSError as error:
        raise BrokerControlError("broker socket is unavailable") from error
    if (
        endpoint.is_symlink()
        or not stat.S_ISSOCK(details.st_mode)
        or details.st_uid != required_uid
        or stat.S_IMODE(details.st_mode) != 0o660
    ):
        raise BrokerControlError("broker socket is unsafe")


def _process_start(pid: int) -> int:
    try:
        fields = (
            (Path("/proc") / str(pid) / "stat")
            .read_text(encoding="ascii")
            .rsplit(") ", 1)[1]
            .split()
        )
    except (IndexError, OSError, UnicodeDecodeError) as error:
        raise BrokerControlError("broker peer start identity is unavailable") from error
    try:
        return int(fields[19])
    except (IndexError, ValueError) as error:
        raise BrokerControlError("broker peer start identity is invalid") from error


class _SocketTransport(Transport):
    @override
    def exchange(self, endpoint: Path, request: bytes, deadline: float) -> Packet:
        rights: list[int] = []
        primary: BaseException | None = None
        with socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        ) as client:
            try:
                _set_remaining_timeout(client, deadline)
                client.connect(str(endpoint))
                credentials = client.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                )
                pid, uid, _gid = struct.unpack("3i", credentials)
                if uid != 0 or pid <= 0:
                    raise BrokerControlError("broker peer credentials are unsafe")
                before = _process_start(pid)
                _set_remaining_timeout(client, deadline)
                if client.send(request) != len(request):
                    raise BrokerControlError("broker request was not sent exactly once")
                _set_remaining_timeout(client, deadline)
                data, ancillary, flags, _address = client.recvmsg(
                    12,
                    socket.CMSG_SPACE(4),
                    getattr(socket, "MSG_CMSG_CLOEXEC", 0),
                )
                rights = received_fds(ancillary)
                after = _process_start(pid)
                if before != after:
                    raise BrokerControlError("broker peer changed during request")
                return Packet(
                    data=data,
                    file_descriptors=len(rights),
                    ancillary=bool(ancillary),
                    truncated=bool(flags & socket.MSG_TRUNC),
                    control_truncated=bool(flags & socket.MSG_CTRUNC),
                )
            except BaseException as error:
                primary = error
                raise
            finally:
                close_received_fds(rights, primary)


def _set_remaining_timeout(client: socket.socket, deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise BrokerControlError("broker request deadline expired")
    client.settimeout(remaining)


def received_fds(ancillary: list[tuple[int, int, bytes]]) -> list[int]:
    descriptors: list[int] = []
    size = struct.calcsize("i")
    for level, kind, value in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors.extend(
                struct.unpack_from("i", value, offset)[0]
                for offset in range(0, len(value) - len(value) % size, size)
            )
    return descriptors


def close_received_fds(descriptors: list[int], primary: BaseException | None) -> None:
    for descriptor in descriptors:
        try:
            os.close(descriptor)
        except OSError as error:
            if primary is not None:
                primary.add_note(f"received descriptor cleanup failed: {error}")
            else:
                raise BrokerControlError(
                    "received descriptor cleanup failed"
                ) from error


def _decode(packet: Packet) -> BrokerStatus | BrokerRefusal:
    if (
        packet.file_descriptors != 0
        or packet.ancillary
        or packet.truncated
        or packet.control_truncated
        or not packet.data
    ):
        raise BrokerControlError("broker reply packet is unsafe")
    if len(packet.data) == 11 and packet.data.startswith(_SUCCESS):
        admission, scopes = packet.data[5], packet.data[6]
        jobs = int.from_bytes(packet.data[7:], "big")
        if (
            admission not in {0, 1}
            or scopes not in {0, 1}
            or (scopes == 1 and admission == 0)
            or jobs > 16
        ):
            raise BrokerControlError("broker success reply is invalid")
        return BrokerStatus(bool(admission), bool(scopes), jobs)
    if (
        len(packet.data) == 6
        and packet.data.startswith(_REFUSAL)
        and packet.data[5] < len(_ERRORS)
    ):
        return BrokerRefusal(_ERRORS[packet.data[5]])
    raise BrokerControlError("broker reply is invalid")


def _decimal(value: str, *, positive: bool) -> int:
    if not value.isdecimal() or (len(value) > 1 and value.startswith("0")):
        raise BrokerControlError("fixed maintenance record is invalid")
    count = int(value)
    if (positive and count == 0) or count > 2_147_483_647:
        raise BrokerControlError("fixed maintenance record is invalid")
    return count


def parse_settlement_output(output: str) -> BrokerSettlement:
    """Decode F's one-line terminal settlement result without inferring any evidence."""
    prefix = "settlement=complete active_committed_jobs="
    if not output.startswith(prefix) or not output.endswith("\n"):
        raise BrokerControlError("fixed maintenance record is invalid")
    return BrokerSettlement(
        admission_closed=True,
        scopes_closed=True,
        authentication_settled=True,
        outcomes_settled=True,
        active_committed_jobs=_decimal(output.removeprefix(prefix)[:-1], positive=False),
    )


def parse_reactivation_quiesce_output(output: str) -> ReactivationQuiescence:
    """Decode only the two no-argument quiescer records defined by the native boundary."""
    prefix = "reactivation_quiesce="
    suffix = " active_committed_jobs="
    if not output.startswith(prefix) or not output.endswith("\n"):
        raise BrokerControlError("fixed reactivation record is invalid")
    state, separator, count = output[len(prefix) : -1].partition(suffix)
    if not separator or state not in {"ready", "blocked"}:
        raise BrokerControlError("fixed reactivation record is invalid")
    jobs = _decimal(count, positive=state == "blocked")
    if state == "ready" and jobs != 0:
        raise BrokerControlError("fixed reactivation record is invalid")
    return ReactivationQuiescence(replacement_ready=state == "ready", active_committed_jobs=jobs)


def maintenance_status(
    *,
    endpoint: Path = _ENDPOINT,
    required_uid: int = 0,
    transport: Transport | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    quiesce: bool = False,
) -> BrokerStatus | BrokerRefusal:
    """Request broker maintenance progress; it never claims authentication settled."""
    if os.getuid() != required_uid or os.geteuid() != required_uid:
        raise BrokerControlError("broker control requires real and effective UID 0")
    _secure_endpoint(endpoint, required_uid)
    runner = _SocketTransport() if transport is None else transport
    request = _QUIESCE_REQUEST if quiesce else _STATUS_REQUEST
    return _decode(runner.exchange(endpoint, request, monotonic() + _DEADLINE_SECONDS))


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="broker-control")
    parser.add_argument("--quiesce", action="store_true", help="close admission and scopes")
    parsed = parser.parse_args(arguments)
    try:
        reply = maintenance_status(quiesce=parsed.quiesce)
        if isinstance(reply, BrokerStatus):
            print(
                json.dumps(
                    {
                        "admission_closed": reply.admission_closed,
                        "scopes_closed": reply.scopes_closed,
                        "active_committed_jobs": reply.active_committed_jobs,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        else:
            print(
                json.dumps(
                    {"error": reply.error}, sort_keys=True, separators=(",", ":")
                )
            )
    except BrokerControlError as error:
        print(f"broker-control: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Fixed root-only broker maintenance client wire behavior."""

from __future__ import annotations

import importlib.util
import os
import socket
import struct
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, final

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from types import ModuleType


class _Packet(Protocol):
    data: bytes

    def __init__(
        self,
        data: bytes,
        file_descriptors: int = 0,
        ancillary: bool = False,
        truncated: bool = False,
        control_truncated: bool = False,
    ) -> None: ...


class _Status(Protocol):
    admission_closed: bool
    scopes_closed: bool
    active_committed_jobs: int


class _Settlement(Protocol):
    admission_closed: bool
    scopes_closed: bool
    authentication_settled: bool
    outcomes_settled: bool
    active_committed_jobs: int


class _Transport(Protocol):
    calls: int

    def exchange(self, endpoint: Path, request: bytes, deadline: float) -> _Packet: ...


class _Module(Protocol):
    BrokerControlError: type[Exception]
    BrokerStatus: type[_Status]
    Packet: type[_Packet]
    parse_settlement_output: Callable[[str], _Settlement]

    def maintenance_status(
        self,
        *,
        endpoint: Path,
        required_uid: int,
        transport: _Transport,
        monotonic: Callable[[], float],
        quiesce: bool = False,
    ) -> object: ...

    def main(self, arguments: Sequence[str] | None = None) -> int: ...

    def received_fds(self, ancillary: list[tuple[int, int, bytes]]) -> list[int]: ...

    def close_received_fds(
        self, descriptors: list[int], primary: BaseException | None
    ) -> None: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return callable(getattr(value, "maintenance_status", None)) and callable(
        getattr(value, "BrokerControlError", None)
    )


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/broker-control.py"
    )
    loader = SourceFileLoader("privilege_broker_control", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("broker control has an invalid test interface")
    return module


def _endpoint(tmp_path: Path) -> Path:
    directory = tmp_path / "broker"
    directory.mkdir(mode=0o750)
    endpoint = directory / "broker.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(endpoint))
    endpoint.chmod(0o660)
    return endpoint


@final
class _FakeTransport:
    def __init__(self, packet: _Packet, request: bytes = b"PMNS\x01") -> None:
        self._request = request
        self.calls = 0
        self.deadlines: list[float] = []
        self._packet = packet

    def exchange(self, endpoint: Path, request: bytes, deadline: float) -> _Packet:
        self.calls += 1
        self.deadlines.append(deadline)
        del endpoint
        assert request == self._request
        return self._packet


def _status_packet(module: _Module) -> _Packet:
    return module.Packet(b"PMNA\x01\x01\x00\x00\x00\x00\x02")


def test_quiesce_sends_the_legacy_mutating_frame_explicitly(tmp_path: Path) -> None:
    module = _module()
    transport = _FakeTransport(_status_packet(module), request=b"PMNT\x01")

    module.maintenance_status(
        endpoint=_endpoint(tmp_path),
        required_uid=os.getuid(),
        transport=transport,
        monotonic=lambda: 10.0,
        quiesce=True,
    )

    assert transport.calls == 1


def test_decodes_the_native_success_frame_and_sends_once(tmp_path: Path) -> None:
    module = _module()
    transport = _FakeTransport(_status_packet(module))

    reply = module.maintenance_status(
        endpoint=_endpoint(tmp_path),
        required_uid=os.getuid(),
        transport=transport,
        monotonic=lambda: 10.0,
    )

    assert transport.calls == 1
    assert isinstance(reply, module.BrokerStatus)
    assert reply.admission_closed is True
    assert reply.scopes_closed is False
    assert reply.active_committed_jobs == 2


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"PMNA\x01\x02\x00\x00\x00\x00\x00",
        b"PMNR\x01\x07",
        b"PMNA\x01\x01\x01\x00\x00\x00\x11",
        b"PMNA\x01\x00\x01\x00\x00\x00\x00",
    ],
)
def test_rejects_malformed_native_frames(tmp_path: Path, frame: bytes) -> None:
    module = _module()

    with pytest.raises(module.BrokerControlError):
        module.maintenance_status(
            endpoint=_endpoint(tmp_path),
            required_uid=os.getuid(),
            transport=_FakeTransport(module.Packet(frame)),
            monotonic=lambda: 0.0,
        )


def test_rejects_ancillary_or_truncated_packet(tmp_path: Path) -> None:
    module = _module()
    packet = module.Packet(b"PMNA\x01\x01\x00\x00\x00\x00\x00", file_descriptors=1)

    with pytest.raises(module.BrokerControlError, match="unsafe"):
        module.maintenance_status(
            endpoint=_endpoint(tmp_path),
            required_uid=os.getuid(),
            transport=_FakeTransport(packet),
            monotonic=lambda: 0.0,
        )


def test_production_cli_refuses_nonroot_before_socket_contact() -> None:
    module = _module()

    assert module.main([]) == 1


def test_total_deadline_is_fixed_once_despite_clock_advance(tmp_path: Path) -> None:
    module = _module()
    transport = _FakeTransport(_status_packet(module))
    readings = iter((10.0, 70.0))

    reply = module.maintenance_status(
        endpoint=_endpoint(tmp_path),
        required_uid=os.getuid(),
        transport=transport,
        monotonic=lambda: next(readings),
    )

    assert isinstance(reply, module.BrokerStatus)
    assert transport.deadlines == [130.0]


def test_received_rights_from_an_actual_socket_are_closed() -> None:
    module = _module()
    read_end, write_end = os.pipe()
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        sender.sendmsg(
            [b"reply"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", read_end))],
        )
        _data, ancillary, _flags, _address = receiver.recvmsg(
            16, socket.CMSG_SPACE(struct.calcsize("i"))
        )
        received = module.received_fds(ancillary)
        assert len(received) == 1
        module.close_received_fds(received, None)
        with pytest.raises(OSError):
            os.fstat(received[0])
    finally:
        sender.close()
        receiver.close()
        os.close(read_end)
        os.close(write_end)


def test_decodes_only_the_complete_fixed_settlement_record() -> None:
    """Dropping an exact settlement confirmation would let maintenance race a dead broker."""
    module = _module()

    settlement = module.parse_settlement_output("settlement=complete active_committed_jobs=2\n")

    assert settlement.admission_closed is True
    assert settlement.scopes_closed is True
    assert settlement.authentication_settled is True
    assert settlement.outcomes_settled is True
    assert settlement.active_committed_jobs == 2


@pytest.mark.parametrize(
    "output",
    [
        "settlement=complete active_committed_jobs=02\n",
        "settlement=complete active_committed_jobs=2",
        "settlement=complete active_committed_jobs=2 extra=yes\n",
        "settlement=complete active_committed_jobs=-1\n",
    ],
)
def test_rejects_noncanonical_settlement_records(output: str) -> None:
    module = _module()

    with pytest.raises(module.BrokerControlError):
        module.parse_settlement_output(output)

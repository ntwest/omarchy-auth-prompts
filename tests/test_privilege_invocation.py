"""Read-only target inspection never supplies authority to execute a command."""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_invocation import (
    BoundedInspectionCapture,
    InvocationInspectionError,
    TargetInvocationInspector,
    decode_executable_inspection,
)
from privilege_protocol import PublicKey
from privilege_requester_proof_wire import encode_invocation_record, invocation_digest
from privilege_ssh import (
    HostEnrollment,
    LocalRuntimeInspector,
    PreparedPassenger,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_ssh import RuntimeInspector, SshRunner


def _record(path: bytes = b"/usr/bin/true", identity: bytes = b"a" * 128) -> bytes:
    return (
        b"PEXI\x01"
        + len(path).to_bytes(4, "big")
        + path
        + len(identity).to_bytes(4, "big")
        + identity
    )


def test_inspection_retains_the_exact_target_identity() -> None:
    assert (
        decode_executable_inspection(_record(), expected_path=b"/usr/bin/true")
        == b"a" * 128
    )


@pytest.mark.parametrize(
    "record",
    [
        _record(b"/usr/bin/false"),
        _record(identity=b"A" * 128),
        _record(identity=b"a" * 127),
        _record() + b"trailing",
        _record()[:-1],
        b"PEXI\x02" + _record()[5:],
        b"PEXI\x01" + b"\xff" * 4,
    ],
)
def test_bad_inspection_is_refused(record: bytes) -> None:
    with pytest.raises(InvocationInspectionError):
        decode_executable_inspection(record, expected_path=b"/usr/bin/true")


def _plan() -> PrivateRoutePlan:
    def field_bytes(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value

    kind = b"sk-ssh-ed25519@openssh.com"
    blob = field_bytes(kind) + field_bytes(b"k" * 32) + field_bytes(b"ssh:ntw")
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(blob).digest()
    ).decode().rstrip("=")
    host = HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890",
        identity_file=Path("/home/ntw/.ssh/fixture-sk"),
        identity_public_key=f"{kind.decode()} {base64.b64encode(blob).decode()}",
        identity_fingerprint=fingerprint,
    )
    return PrivateRoutePlan(
        route_id=b"r" * 16,
        target_machine="basement",
        selected_key_fingerprint=fingerprint,
        host=host,
        target_broker_pin=PublicKey(b"target-broker"),
    )


@dataclass
class _Runner:
    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        raise AssertionError("injected preparer must not run SSH")


@dataclass
class _Preparer:
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def prepare(
        self,
        *,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: RuntimeInspector,
        uid: int,
        runner: SshRunner,
        ssh: str,
        command_factory: Callable[[float], Sequence[str]],
        environment: Mapping[str, str],
    ) -> PreparedPassenger:
        del lease, inspector, uid, runner, ssh, environment
        self.calls.append(tuple(command_factory(clock())))
        return PreparedPassenger(
            argv=("/usr/bin/ssh", "fixture"), environment={"SAFE": "yes"}
        )


@dataclass
class _Capture:
    packet: bytes = field(default_factory=_record)
    calls: int = 0

    def capture(
        self,
        argv: tuple[str, ...],
        *,
        environment: Mapping[str, str],
        maximum_bytes: int,
        timeout_seconds: float,
    ) -> bytes:
        assert argv == ("/usr/bin/ssh", "fixture")
        assert environment == {"SAFE": "yes"}
        assert maximum_bytes == 8_192
        assert timeout_seconds <= 5.0
        self.calls += 1
        return self.packet


def test_inspection_uses_only_the_bound_private_ssh_passenger(tmp_path: Path) -> None:
    plan = _plan()
    lease = replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "r"),
            host=plan.host,
            now=10.0,
            lifetime_seconds=120,
        ),
        owner=ProcessEntry(pid=123, start_time=4, uid=1000),
        control_device=5,
        control_inode=6,
    )
    preparer, capture = _Preparer(), _Capture()
    inspector = TargetInvocationInspector(
        plan=plan,
        lease=lease,
        output_machine=b"main",
        uid=1000,
        runner=_Runner(),
        clock=lambda: 10.0,
        inspector=LocalRuntimeInspector(),
        preparer=preparer,
        capture=capture,
        environment={"SSH_AUTH_SOCK": "must-not-pass"},
    )
    invocation = inspector.inspect((b"/usr/bin/true",))
    assert invocation.argv == (b"/usr/bin/true",)
    assert invocation.executable_identity == b"a" * 128
    assert invocation.output_machine == b"main"
    assert invocation.output_uid == 1000
    assert invocation.working_directory == b"/"
    assert invocation.environment_policy == bytes.fromhex(
        "3bd28ffc33f578296116b280920079313b69212246ccb37bc4a2438e6c7899bb"
    )
    invocation_record = encode_invocation_record(invocation)
    assert invocation_digest(invocation) == hashlib.sha256(invocation_record).digest()
    assert preparer.calls == [
        ("/usr/libexec/omarchy-privilege/privilege-invocation-inspect", "/usr/bin/true")
    ]
    assert capture.calls == 1

    with pytest.raises(InvocationInspectionError):
        inspector.inspect((b"relative",))
    assert capture.calls == 1


@dataclass
class _CaptureProcess:
    chunks: list[bytes] = field(default_factory=list)
    failure: OSError | None = None
    cleanup_failure: OSError | None = None
    closed: bool = False

    def write(self, data: bytes, *, timeout_seconds: float) -> None:
        raise AssertionError("read-only inspection must not send input")

    def read(self, maximum_bytes: int, *, timeout_seconds: float) -> bytes:
        assert timeout_seconds > 0
        if self.failure is not None:
            raise self.failure
        chunk = self.chunks.pop(0) if self.chunks else b""
        assert len(chunk) <= maximum_bytes
        return chunk

    def close(self) -> None:
        self.closed = True
        if self.cleanup_failure is not None:
            raise self.cleanup_failure


@dataclass
class _CaptureStarter:
    process: _CaptureProcess

    def start(
        self, argv: tuple[str, ...], *, environment: Mapping[str, str]
    ) -> _CaptureProcess:
        assert argv == ("/usr/bin/ssh", "fixture")
        assert environment == {"SAFE": "yes"}
        return self.process


def _capture_output(process: _CaptureProcess, maximum: int = 10) -> bytes:
    return BoundedInspectionCapture(starter=_CaptureStarter(process)).capture(
        ("/usr/bin/ssh", "fixture"),
        environment={"SAFE": "yes"},
        maximum_bytes=maximum,
        timeout_seconds=1.0,
    )


def test_capture_accumulates_partial_reads_and_closes_after_eof() -> None:
    process = _CaptureProcess(chunks=[b"first", b"other", b""])
    assert _capture_output(process) == b"firstother"
    assert process.closed


def test_capture_rejects_even_one_byte_over_its_limit_and_closes() -> None:
    process = _CaptureProcess(chunks=[b"1234567890", b"!"])
    with pytest.raises(InvocationInspectionError, match="output limit"):
        _capture_output(process)
    assert process.closed


def test_capture_preserves_read_failure_when_cleanup_also_fails() -> None:
    failure = OSError("read timed out")
    process = _CaptureProcess(
        failure=failure, cleanup_failure=OSError("cleanup failed")
    )
    with pytest.raises(OSError, match="read timed out") as caught:
        _capture_output(process)
    assert caught.value is failure
    assert process.closed
    assert "cleanup failed" in " ".join(caught.value.__notes__)


def test_capture_requires_successful_cleanup_after_valid_output() -> None:
    process = _CaptureProcess(chunks=[b"ok"], cleanup_failure=OSError("cleanup"))
    with pytest.raises(OSError, match="cleanup"):
        _capture_output(process)


def test_capture_reads_a_real_benign_child_with_exact_environment() -> None:
    output = BoundedInspectionCapture().capture(
        (
            "/usr/bin/python3",
            "-I",
            "-c",
            "import os; os.write(1, os.environ['INSPECT_FIXTURE'].encode())",
        ),
        environment={"INSPECT_FIXTURE": "metadata"},
        maximum_bytes=8,
        timeout_seconds=2.0,
    )
    assert output == b"metadata"

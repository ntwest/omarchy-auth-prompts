"""One-shot remote entry over an already checked SSH master."""

from __future__ import annotations

import base64
import hashlib
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_cli import ParsedRequest
from privilege_connection import ConnectionStatus
from privilege_enrollment import (
    KeyEnrollment,
    MachineEnrollment,
    PrivilegeEnrollment,
    RouteEnrollment,
    SelectedRoute,
)
from privilege_protocol import PublicKey
from privilege_ssh import (
    PreparedPassenger,
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from privilege_ssh import RuntimeEntry


def _security_key_public(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            len(kind).to_bytes(4, "big"),
            kind,
            (32).to_bytes(4, "big"),
            bytes((seed,)) * 32,
            (4).to_bytes(4, "big"),
            b"ssh:",
        )
    )
    return (
        f"{kind.decode()} {base64.b64encode(blob).decode()}",
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
    )


def _route() -> tuple[PrivilegeEnrollment, SelectedRoute]:
    public, fingerprint = _security_key_public(6)
    main = MachineEnrollment("main", "Main", PublicKey(b"m" * 51))
    laptop = MachineEnrollment("laptop", "Laptop", PublicKey(b"l" * 51))
    key = KeyEnrollment(fingerprint, "0406", public)
    route = RouteEnrollment(
        route_id=b"r" * 16,
        requester="main",
        target="main",
        seat="laptop",
        allowed_fingerprints=(fingerprint,),
        address="100.64.0.12",
        port=22,
        host_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 main",
        identity_files={fingerprint: Path("/home/ntw/.ssh/id_ed25519_sk_0406")},
    )
    enrollment = PrivilegeEnrollment(
        machines={"main": main, "laptop": laptop},
        keys={fingerprint: key},
        routes={("main", "main", "laptop"): route},
        local_machine="laptop",
        policy_generation=7,
    )
    return enrollment, enrollment.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )


def _lease(route: SelectedRoute, tmp_path: Path) -> PrivilegeSshLease:
    return replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
            host=route.host,
            now=10.0,
            lifetime_seconds=120,
        ),
        owner=ProcessEntry(123, 9, 1000),
        control_device=1,
        control_inode=2,
    )


@dataclass
class _Provider:
    value: ConnectionStatus
    status_calls: int = 0

    def status(self) -> ConnectionStatus:
        self.status_calls += 1
        return self.value


@dataclass
class _Preparer:
    commands: list[tuple[str, ...]] = field(default_factory=list)

    def prepare(
        self,
        *,
        lease: PrivilegeSshLease,
        clock: Callable[[], float],
        inspector: object,
        uid: int,
        runner: object,
        ssh: str,
        command: Sequence[str],
        environment: Mapping[str, str],
    ) -> PreparedPassenger:
        del lease, clock, inspector, uid, runner, ssh, environment
        self.commands.append(tuple(command))
        return PreparedPassenger(("/usr/bin/ssh", "fixture"), {"SAFE": "yes"})


@dataclass
class _Executor:
    result: int
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls.append((tuple(argv), dict(environment)))
        return self.result


@dataclass
class _UnusedInspector:
    def inspect(self, path: Path) -> RuntimeEntry:
        raise AssertionError(path)

    def inspect_process(self, pid: int) -> ProcessEntry | None:
        raise AssertionError(pid)


@dataclass
class _UnusedRunner:
    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        del argv, environment
        raise AssertionError("injected preparer must avoid a second master check")


def test_entry_transport_encodes_newlines_without_shell_interpolation(
    tmp_path: Path,
) -> None:
    import privilege_entry_transport as entry_transport

    enrollment, route = _route()
    lease = _lease(route, tmp_path)
    provider = _Provider(ConnectionStatus("connected", 120, lease))
    preparer = _Preparer()
    executor = _Executor(23)
    transport = entry_transport.ExistingEntryTransport(
        enrollment=enrollment,
        selected_route=route,
        master_provider=provider,
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedInspector(),
        runner=_UnusedRunner(),
        preparer=preparer,
        executor=executor,
    )

    assert (
        transport.run(
            operation="run",
            argv=("two words", "newline\nvalue"),
            approval_ttl_seconds=60,
        )
        == 23
    )
    assert provider.status_calls == 1
    assert executor.calls == [(("/usr/bin/ssh", "fixture"), {"SAFE": "yes"})]
    assert preparer.commands[0][:2] == (
        "/home/ntw/.local/bin/privilege-seat",
        "--remote-entry-v1",
    )
    encoded = preparer.commands[0][2]
    assert all(character in "0123456789abcdef" for character in encoded)
    decoded = entry_transport.decode_remote_entry_request(bytes.fromhex(encoded))
    assert decoded.request.operation == "run"
    assert decoded.request.on == "main"
    assert decoded.request.target == "main"
    assert decoded.seat_machine == "laptop"
    assert decoded.key_label == route.key.label
    assert decoded.route_id == route.route_id
    assert decoded.selected_key_fingerprint == route.key.fingerprint
    assert decoded.request.argv == ("two words", "newline\nvalue")


def test_entry_transport_maps_ambiguous_ssh_255_to_unknown_without_retry(
    tmp_path: Path,
) -> None:
    import privilege_entry_transport as entry_transport

    enrollment, route = _route()
    lease = _lease(route, tmp_path)
    provider = _Provider(ConnectionStatus("connected", 120, lease))
    preparer = _Preparer()
    executor = _Executor(255)
    transport = entry_transport.ExistingEntryTransport(
        enrollment=enrollment,
        selected_route=route,
        master_provider=provider,
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedInspector(),
        runner=_UnusedRunner(),
        preparer=preparer,
        executor=executor,
    )

    assert (
        transport.run(operation="launch", argv=("terminal",), approval_ttl_seconds=60)
        == 74
    )
    assert provider.status_calls == 1
    assert len(preparer.commands) == 1
    assert len(executor.calls) == 1


def test_run_remote_entry_returns_a_cli_response_for_one_checked_lease(
    tmp_path: Path,
) -> None:
    import privilege_entry_transport as entry_transport

    _enrollment, route = _route()
    lease = _lease(route, tmp_path)
    preparer = _Preparer()
    executor = _Executor(255)
    request = ParsedRequest(
        operation="run",
        on="main",
        target="main",
        allowed_targets=(),
        selected_key=None,
        route_ttl_seconds=None,
        approval_ttl_seconds=60,
        argv=("/usr/bin/printf", "line\nvalue"),
        request_id=None,
        attach_existing=False,
        replace_route=False,
    )

    response = entry_transport.run_remote_entry(
        request,
        route,
        lease,
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedInspector(),
        runner=_UnusedRunner(),
        preparer=preparer,
        executor=executor,
    )

    assert response.exit_status == 74
    assert response.diagnostic is not None
    assert len(preparer.commands) == 1
    decoded = entry_transport.decode_remote_entry_request(
        bytes.fromhex(preparer.commands[0][2])
    )
    assert decoded.request.argv == request.argv
    assert decoded.seat_machine == "laptop"
    assert decoded.key_label == "0406"


def test_entry_transport_refuses_a_missing_checked_master_before_preparing(
    tmp_path: Path,
) -> None:
    import privilege_entry_transport as entry_transport

    enrollment, route = _route()
    provider = _Provider(ConnectionStatus("disconnected", 0, None))
    preparer = _Preparer()
    executor = _Executor(0)
    transport = entry_transport.ExistingEntryTransport(
        enrollment=enrollment,
        selected_route=route,
        master_provider=provider,
        clock=lambda: 10.0,
        uid=1000,
        inspector=_UnusedInspector(),
        runner=_UnusedRunner(),
        preparer=preparer,
        executor=executor,
    )

    with pytest.raises(entry_transport.EntryTransportError, match="checked SSH master"):
        transport.run(operation="run", argv=("id",), approval_ttl_seconds=60)
    assert provider.status_calls == 1
    assert not preparer.commands
    assert not executor.calls


def test_subprocess_executor_inherits_streams_and_uses_only_the_prepared_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import privilege_entry_transport as entry_transport

    calls: list[dict[str, object]] = []

    def run(*argv: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(("/usr/bin/ssh", "fixture"), 17)

    monkeypatch.setattr(entry_transport.subprocess, "run", run)

    assert (
        entry_transport.SubprocessEntryPassengerExecutor().run(
            ("/usr/bin/ssh", "fixture"), environment={"SAFE": "yes"}
        )
        == 17
    )
    assert calls == [
        {
            "argv": (("/usr/bin/ssh", "fixture"),),
            "stdin": None,
            "stdout": None,
            "stderr": None,
            "env": {"SAFE": "yes"},
            "close_fds": True,
            "check": False,
        }
    ]

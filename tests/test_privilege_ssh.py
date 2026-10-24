"""Contracts for the dedicated, non-forwarding privilege SSH control connection."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from types import ModuleType


@dataclass
class _Clock:
    value: float = 1_000.0

    def monotonic(self) -> float:
        return self.value


@dataclass
class _Runner:
    results: list[int] = field(default_factory=lambda: [0, 0])
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)

    def run(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        self.calls.append((tuple(argv), dict(environment)))
        if not self.results:
            raise AssertionError("test supplied too few SSH results")
        return self.results.pop(0)


def _module() -> ModuleType:
    return import_module("privilege_ssh")


def _enrollment(module: ModuleType) -> object:
    return module.HostEnrollment(
        host_id="basement",
        address="100.64.0.12",
        port=22,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement",
    )


def _lease(module: ModuleType, clock: _Clock) -> object:
    return module.PrivilegeSshLease.open(
        paths=module.PrivilegeSshPaths.for_runtime(Path("/run/user/1000/omarchy-privilege/ssh-main")),
        host=_enrollment(module),
        now=clock.monotonic(),
        lifetime_seconds=600,
    )


def test_config_has_dedicated_host_pin_and_disables_forwarding() -> None:
    module = _module()
    clock = _Clock()
    lease = _lease(module, clock)

    known_hosts = module.render_known_hosts(_enrollment(module))
    config = module.render_config(lease)

    assert known_hosts == (
        "basement ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 basement\n"
    )
    assert "UserKnownHostsFile \"/run/user/1000/omarchy-privilege/ssh-main/known_hosts\"" in config
    assert "GlobalKnownHostsFile /dev/null" in config
    for setting in (
        "StrictHostKeyChecking yes",
        "ForwardAgent no",
        "ClearAllForwardings yes",
        "ProxyCommand none",
        "ProxyJump none",
        "ControlMaster no",
        "ControlPath none",
        "ControlPersist no",
    ):
        assert setting in config
    assert "Host basement\n  HostName 100.64.0.12\n  HostKeyAlias basement\n  Port 22\n" in config


def test_runtime_paths_are_bounded_absolute_and_dedicated() -> None:
    module = _module()
    paths = module.PrivilegeSshPaths.for_runtime(
        Path("/run/user/1000/omarchy-privilege/ssh-main")
    )

    assert paths.control == Path("/run/user/1000/omarchy-privilege/ssh-main/control")
    assert paths.config == Path("/run/user/1000/omarchy-privilege/ssh-main/config")
    assert paths.known_hosts == Path("/run/user/1000/omarchy-privilege/ssh-main/known_hosts")
    for unsafe in (Path("relative"), Path("/run/user/1000/../evil"), Path("/")):
        with pytest.raises(module.PrivilegeSshError):
            module.PrivilegeSshPaths.for_runtime(unsafe)


def test_private_runtime_validation_requires_owned_private_files_and_socket() -> None:
    module = _module()
    paths = module.PrivilegeSshPaths.for_runtime(
        Path("/run/user/1000/omarchy-privilege/ssh-main")
    )

    @dataclass(frozen=True)
    class Entry:
        kind: str
        uid: int
        mode: int

    @dataclass
    class Inspector:
        entries: dict[Path, Entry]

        def inspect(self, path: Path) -> Entry:
            return self.entries[path]

    inspector = Inspector(
        {
            paths.root: Entry("directory", 1000, 0o700),
            paths.config: Entry("regular", 1000, 0o600),
            paths.known_hosts: Entry("regular", 1000, 0o600),
            paths.control: Entry("socket", 1000, 0o600),
        }
    )
    module.validate_private_runtime(paths=paths, inspector=inspector, uid=1000)
    inspector.entries[paths.control] = Entry("socket", 1001, 0o600)
    with pytest.raises(module.PrivilegeSshError):
        module.validate_private_runtime(paths=paths, inspector=inspector, uid=1000)


@pytest.mark.parametrize("lifetime", [0, -1, 86_401])
def test_lease_refuses_nonfinite_or_overlong_lifetime(lifetime: int) -> None:
    module = _module()
    with pytest.raises(module.PrivilegeSshError):
        module.PrivilegeSshLease.open(
            paths=module.PrivilegeSshPaths.for_runtime(Path("/run/user/1000/omarchy-privilege/ssh")),
            host=_enrollment(module),
            now=1.0,
            lifetime_seconds=lifetime,
        )


def test_passenger_checks_live_master_then_forbids_every_fresh_auth_path() -> None:
    module = _module()
    clock = _Clock()
    runner = _Runner()
    lease = _lease(module, clock)

    result = module.execute_passenger(
        lease=lease,
        clock=clock.monotonic,
        runner=runner,
        ssh="/usr/bin/ssh",
        command=("/usr/lib/omarchy-privilege/broker-relay", "status"),
        environment={"SSH_AUTH_SOCK": "/tmp/agent", "SSH_ASKPASS": "/tmp/askpass", "LANG": "C"},
    )

    assert result == 0
    assert len(runner.calls) == 2
    check_argv, check_environment = runner.calls[0]
    passenger_argv, passenger_environment = runner.calls[1]
    assert check_argv[-3:] == ("-O", "check", "basement")
    assert "SSH_AUTH_SOCK" not in check_environment
    assert "SSH_ASKPASS" not in check_environment
    assert passenger_argv[-3:] == ("basement", "/usr/lib/omarchy-privilege/broker-relay", "status")
    for option in (
        "ControlMaster=no",
        "ControlPersist=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ProxyCommand=/usr/bin/false",
        "ProxyJump=none",
        "BatchMode=yes",
        "PubkeyAuthentication=no",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "HostbasedAuthentication=no",
        "GSSAPIAuthentication=no",
        "IdentityAgent=none",
    ):
        assert option in passenger_argv
    assert passenger_environment["SSH_ASKPASS_REQUIRE"] == "never"


def test_master_argv_is_separate_finite_and_has_no_agent_forwarding() -> None:
    module = _module()
    lease = _lease(module, _Clock())

    argv = module.master_argv(
        lease=lease,
        ssh="/usr/bin/ssh",
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_privilege"),
    )

    for option in (
        "ControlMaster=yes",
        "ControlPersist=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ProxyCommand=/usr/bin/false",
        "ProxyJump=none",
        "IdentityAgent=none",
        "IdentitiesOnly=yes",
        "IdentityFile=/home/ntw/.ssh/id_ed25519_sk_privilege",
        "BatchMode=no",
    ):
        assert option in argv
    assert argv[-2:] == ("-N", "basement")


def test_dead_or_expired_master_fails_before_passenger_without_a_retry() -> None:
    module = _module()
    clock = _Clock()
    lease = _lease(module, clock)
    runner = _Runner(results=[1])

    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            runner=runner,
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )
    assert len(runner.calls) == 1

    clock.value += 600.0
    with pytest.raises(module.ColdPrivilegeConnection):
        module.execute_passenger(
            lease=lease,
            clock=clock.monotonic,
            runner=runner,
            ssh="/usr/bin/ssh",
            command=("true",),
            environment={},
        )
    assert len(runner.calls) == 1


def test_master_can_disappear_after_check_without_triggering_authentication() -> None:
    module = _module()
    clock = _Clock()
    runner = _Runner(results=[0, 255])

    result = module.execute_passenger(
        lease=_lease(module, clock),
        clock=clock.monotonic,
        runner=runner,
        ssh="/usr/bin/ssh",
        command=("true",),
        environment={"SSH_AUTH_SOCK": "/tmp/agent"},
    )

    assert result == 255
    assert len(runner.calls) == 2
    assert "PubkeyAuthentication=no" in runner.calls[1][0]
    assert "SSH_AUTH_SOCK" not in runner.calls[1][1]


def test_host_or_command_injection_is_refused_before_control_check() -> None:
    module = _module()
    clock = _Clock()
    runner = _Runner()
    with pytest.raises(module.PrivilegeSshError):
        module.HostEnrollment(
            host_id="bad host",
            address="100.64.0.12",
            port=22,
            public_key="ssh-ed25519 key",
        )
    with pytest.raises(module.PrivilegeSshError):
        module.execute_passenger(
            lease=_lease(module, clock),
            clock=clock.monotonic,
            runner=runner,
            ssh="ssh with spaces",
            command=(),
            environment={},
        )
    assert runner.calls == []

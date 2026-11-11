"""The user-side refresh command: local socket, SSH fan-out and the printed sync plan."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, final, override

import privilege_refresh
import pytest
from privilege_refresh import RemoteRun, Reply, Runtime

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

_LINES = {
    "main": "refresh=enabled profile_changed=true generation=5",
    "laptop": "refresh=enabled profile_changed=false generation=3",
    "basement": "refresh=enabled profile_changed=true generation=2",
    "asus": "refresh=maintenance profile_changed=false generation=7",
}
_ALIASES = {"basement": "basement", "laptop": "laptop", "asus-l203m": "asus"}
_CAT = "cat /etc/omarchy-privilege/public-enrollment-v2.json"


def _enrollment(generation: int | None) -> str:
    if generation is None:
        return json.dumps({"version": 2, "routes": []})
    return json.dumps({"version": 3, "policy_generation": generation, "routes": []})


@final
@dataclass
class _Fake(Runtime):
    host: str = "omarchy-main"
    seats: frozenset[str] = frozenset({"main", "laptop", "asus"})
    failing: frozenset[str] = frozenset()
    outputs: dict[str, str] = field(default_factory=dict)
    enrollments: dict[str, str] = field(
        default_factory=lambda: {
            "main": _enrollment(5),
            "laptop": _enrollment(3),
            "basement": _enrollment(2),
            "asus": _enrollment(None),
        }
    )
    socket_requests: list[Mapping[str, object]] = field(default_factory=list)
    ssh_calls: list[tuple[str, str]] = field(default_factory=list)

    @override
    def hostname(self) -> str:
        return self.host

    @override
    def socket_request(self, request: Mapping[str, object]) -> Reply:
        self.socket_requests.append(request)
        return Reply(
            "main" not in self.failing, self.outputs.get("main", _LINES["main"])
        )

    @override
    def ssh(self, alias: str, command: str, stdin: bytes | None = None) -> RemoteRun:
        assert stdin is None
        self.ssh_calls.append((alias, command))
        machine = _ALIASES[alias]
        if machine in self.failing:
            return RemoteRun(1, "", "the key stick is not present")
        return RemoteRun(0, self.outputs.get(machine, _LINES[machine]) + "\n", "")

    @override
    def seat_machines(self) -> frozenset[str]:
        return self.seats

    @override
    def public_enrollment(self, machine: privilege_refresh.Machine) -> Reply:
        return Reply(machine not in self.failing, self.enrollments[machine])


def test_all_refreshes_every_machine_and_never_syncs(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _Fake()

    code = privilege_refresh.main(["all"], runtime=fake)

    assert code == 0
    assert fake.socket_requests == [{"op": "refresh"}]
    assert fake.ssh_calls == [
        ("laptop", "~/.local/bin/privilege-refresh local"),
        ("basement", "~/.local/bin/privilege-refresh local"),
        ("asus-l203m", "~/.local/bin/privilege-refresh local"),
    ]
    output = capsys.readouterr().out
    assert "main: refresh=enabled profile_changed=true generation=5" in output
    assert "sync" not in output


def test_a_failed_machine_is_reported_and_the_others_still_refresh(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _Fake(failing=frozenset({"basement"}))

    code = privilege_refresh.main([], runtime=fake)

    assert code == 1
    output = capsys.readouterr().out
    assert "basement: FAILED basement refused: the key stick is not present" in output
    assert "asus: refresh=maintenance profile_changed=false generation=7" in output


@pytest.mark.parametrize(
    "output",
    [
        "x refresh=enabled profile_changed=true generation=5",
        "refresh=enabled profile_changed=true generation=5 extra",
        "refresh=enabled profile_changed=maybe generation=5",
        "no result at all",
    ],
)
def test_output_that_is_not_a_whole_result_line_is_a_failure(
    output: str, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = _Fake(outputs={"laptop": output})

    assert privilege_refresh.main(["laptop"], runtime=fake) == 1

    assert "laptop: FAILED" in capsys.readouterr().out


def test_a_result_line_among_other_lines_is_accepted_whole() -> None:
    text = "note\n" + _LINES["laptop"] + "\n"

    assert privilege_refresh.parse_refresh_line(text) == (_LINES["laptop"], 3)
    assert privilege_refresh.parse_refresh_line("pre " + _LINES["laptop"]) is None


def test_one_remote_machine_refreshes_over_ssh_without_the_socket() -> None:
    fake = _Fake()

    assert privilege_refresh.main(["laptop"], runtime=fake) == 0

    assert fake.ssh_calls == [("laptop", "~/.local/bin/privilege-refresh local")]
    assert fake.socket_requests == []


def test_the_local_machine_uses_the_socket_not_ssh() -> None:
    fake = _Fake()

    assert privilege_refresh.main(["main"], runtime=fake) == 0

    assert fake.socket_requests == [{"op": "refresh"}]
    assert fake.ssh_calls == []


def test_local_prints_the_refresh_line(capsys: pytest.CaptureFixture[str]) -> None:
    assert privilege_refresh.main(["local"], runtime=_Fake()) == 0

    assert capsys.readouterr().out == _LINES["main"] + "\n"


def test_the_sync_command_no_longer_exists_in_the_user_command() -> None:
    assert privilege_refresh.main(["local-sync"], runtime=_Fake()) == 2


def test_sync_plan_prints_the_root_command_for_each_seat_and_runs_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _Fake()

    code = privilege_refresh.main(["sync-plan"], runtime=fake)

    assert code == 0
    assert fake.socket_requests == []
    output = capsys.readouterr().out
    payload = '{"asus":1,"basement":2,"laptop":3,"main":5}'
    command = (
        f"printf '%s' '{payload}' | pkexec-queued "
        "/usr/libexec/omarchy-privilege/install-root.py sync-target-generations"
    )
    for seat in ("main", "laptop", "asus"):
        assert f"{seat}: run on {seat} as the administrator:\n  {command}" in output
    assert "basement: run on" not in output


def test_sync_plan_reports_an_unreadable_enrollment_and_still_exits_nonzero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _Fake(failing=frozenset({"basement"}))

    assert privilege_refresh.main(["sync-plan"], runtime=fake) == 1

    output = capsys.readouterr().out
    assert "basement: FAILED" in output
    assert '"basement"' not in output


def test_the_production_runtime_reads_remote_enrollments_with_a_fixed_cat() -> None:
    calls: list[tuple[str, str]] = []

    @final
    class _Probe(privilege_refresh.ProductionRuntime):
        @override
        def hostname(self) -> str:
            return "omarchy-main"

        @override
        def ssh(
            self, alias: str, command: str, stdin: bytes | None = None
        ) -> RemoteRun:
            calls.append((alias, command))
            return RemoteRun(0, _enrollment(4), "")

    reply = _Probe().public_enrollment("laptop")

    assert reply == Reply(True, _enrollment(4))
    assert calls == [("laptop", _CAT)]


@pytest.mark.parametrize(
    ("text", "generation"),
    [(_enrollment(None), 1), (_enrollment(9), 9)],
)
def test_generations_come_from_the_enrollment(text: str, generation: int) -> None:
    assert privilege_refresh.policy_generation(text) == generation


@pytest.mark.parametrize(
    "text",
    [
        "nope",
        "[]",
        json.dumps({"version": 3}),
        json.dumps({"version": 3, "policy_generation": 0}),
        json.dumps({"version": 3, "policy_generation": True}),
        json.dumps({"version": 2, "policy_generation": 4}),
        json.dumps({"version": 4, "policy_generation": 4}),
    ],
)
def test_an_enrollment_without_a_usable_generation_is_refused(text: str) -> None:
    with pytest.raises(privilege_refresh.RefreshCliError):
        privilege_refresh.policy_generation(text)


def test_an_unknown_machine_is_a_usage_error() -> None:
    assert privilege_refresh.main(["mars"], runtime=_Fake()) == 2


def test_socket_replies_parse_and_malformed_replies_fail_closed() -> None:
    assert privilege_refresh.parse_socket_reply(
        b'{"ok":true,"output":"refresh=enabled profile_changed=false generation=4"}\n'
    ) == Reply(True, "refresh=enabled profile_changed=false generation=4")
    assert privilege_refresh.parse_socket_reply(
        b'{"ok":false,"message":"no key"}'
    ) == Reply(False, "no key")
    for bad in (b"", b"[]", b'{"ok":"yes","output":"x"}', b'{"ok":true}'):
        assert not privilege_refresh.parse_socket_reply(bad).ok


def test_seats_come_from_the_public_enrollment_routes(tmp_path: Path) -> None:
    path = tmp_path / "public.json"
    path.write_text(
        json.dumps(
            {
                "routes": [
                    {"seat": "main", "target": "laptop"},
                    {"seat": "asus", "target": "main"},
                    {"target": "basement"},
                ]
            }
        )
    )

    assert privilege_refresh.seats_from_enrollment(path) == {"main", "asus"}
    path.write_text("{}")
    with pytest.raises(privilege_refresh.RefreshCliError):
        privilege_refresh.seats_from_enrollment(path)

"""The user-side refresh command: local socket, SSH fan-out and seat generation sync."""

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


@final
@dataclass
class _Fake(Runtime):
    host: str = "omarchy-main"
    seats: frozenset[str] = frozenset({"main", "laptop", "asus"})
    failing: frozenset[str] = frozenset()
    socket_requests: list[Mapping[str, object]] = field(default_factory=list)
    ssh_calls: list[tuple[str, str, bytes | None]] = field(default_factory=list)

    @override
    def hostname(self) -> str:
        return self.host

    @override
    def socket_request(self, request: Mapping[str, object]) -> Reply:
        self.socket_requests.append(request)
        if request["op"] == "refresh":
            return Reply("main" not in self.failing, _LINES["main"])
        return Reply(True, "sync routes_raised=1")

    @override
    def ssh(self, alias: str, command: str, stdin: bytes | None = None) -> RemoteRun:
        self.ssh_calls.append((alias, command, stdin))
        machine = {"basement": "basement", "laptop": "laptop", "asus-l203m": "asus"}[
            alias
        ]
        if machine in self.failing:
            return RemoteRun(1, "", "the key stick is not present")
        if command.endswith("local-sync"):
            return RemoteRun(0, "sync routes_raised=2\n", "")
        return RemoteRun(0, _LINES[machine] + "\n", "")

    @override
    def seat_machines(self) -> frozenset[str]:
        return self.seats


def test_all_refreshes_every_machine_then_syncs_each_seat_with_every_generation(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _Fake()

    code = privilege_refresh.main(["all"], runtime=fake)

    assert code == 0
    assert fake.socket_requests[0] == {"op": "refresh"}
    assert [(alias, command) for alias, command, _ in fake.ssh_calls[:3]] == [
        ("laptop", "~/.local/bin/privilege-refresh local"),
        ("basement", "~/.local/bin/privilege-refresh local"),
        ("asus-l203m", "~/.local/bin/privilege-refresh local"),
    ]
    expected = {"main": 5, "laptop": 3, "basement": 2, "asus": 7}
    assert fake.socket_requests[1] == {"op": "sync", "generations": expected}
    syncs = fake.ssh_calls[3:]
    assert [(alias, command) for alias, command, _ in syncs] == [
        ("laptop", "~/.local/bin/privilege-refresh local-sync"),
        ("asus-l203m", "~/.local/bin/privilege-refresh local-sync"),
    ]
    assert all(
        stdin is not None and json.loads(stdin) == expected for _, _, stdin in syncs
    )
    output = capsys.readouterr().out
    assert "main: refresh=enabled profile_changed=true generation=5" in output
    assert "asus: sync routes_raised=2" in output
    assert "basement: sync" not in output


def test_a_failed_machine_is_reported_and_the_others_still_sync(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _Fake(failing=frozenset({"basement"}))

    code = privilege_refresh.main([], runtime=fake)

    assert code == 1
    output = capsys.readouterr().out
    assert "basement: FAILED basement refused: the key stick is not present" in output
    assert fake.socket_requests[1] == {
        "op": "sync",
        "generations": {"main": 5, "laptop": 3, "asus": 7},
    }


def test_one_remote_machine_refreshes_over_ssh_without_any_sync() -> None:
    fake = _Fake()

    code = privilege_refresh.main(["laptop"], runtime=fake)

    assert code == 0
    assert fake.ssh_calls == [("laptop", "~/.local/bin/privilege-refresh local", None)]
    assert fake.socket_requests == []


def test_the_local_machine_uses_the_socket_not_ssh() -> None:
    fake = _Fake()

    assert privilege_refresh.main(["main"], runtime=fake) == 0

    assert fake.socket_requests == [{"op": "refresh"}]
    assert fake.ssh_calls == []


def test_a_machine_that_is_not_local_is_reached_by_its_alias() -> None:
    fake = _Fake(host="omarchy-legion-laptop")

    privilege_refresh.main(["laptop"], runtime=fake)

    assert fake.socket_requests == [{"op": "refresh"}]
    assert fake.ssh_calls == []


def test_local_prints_the_refresh_line(capsys: pytest.CaptureFixture[str]) -> None:
    assert privilege_refresh.main(["local"], runtime=_Fake()) == 0

    assert capsys.readouterr().out == _LINES["main"] + "\n"


def test_local_sync_reads_generations_from_stdin() -> None:
    fake = _Fake()

    code = privilege_refresh.main(
        ["local-sync"], runtime=fake, stdin=b'{"main":4,"laptop":2}'
    )

    assert code == 0
    assert fake.socket_requests == [
        {"op": "sync", "generations": {"main": 4, "laptop": 2}}
    ]


@pytest.mark.parametrize("stdin", [b"nope", b"{}", b'{"mars":1}', b'{"main":0}'])
def test_local_sync_refuses_bad_generations(stdin: bytes) -> None:
    fake = _Fake()

    assert privilege_refresh.main(["local-sync"], runtime=fake, stdin=stdin) == 2

    assert fake.socket_requests == []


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

"""Actual forwarded SSH sessions, disposable host pins and credentials only."""

from __future__ import annotations

import getpass
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

from seat_agent_lab import bound_sign, create_lab, run


def test_allowed_return_to_seat_destination(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        result = lab.login(destination="seat")
        assert result.returncode == 0, (lab.agent_start, lab.messages, result.stderr)
        context = lab.messages[0]["context"]
        assert isinstance(context, dict)
        assert context.get("user_hex") == getpass.getuser().encode().hex()
        hosts: object = context.get("hosts")
        assert isinstance(hosts, list)
        assert len(hosts) == 2
        assert hosts[0] != hosts[1]


def test_wrong_user_rejected_before_prepare(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        assert lab.login(user="nobody").returncode != 0
        assert lab.messages == []


def test_missing_binding_rejected_before_prepare(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        result = run(
            ["/usr/bin/ssh-add", "-T", str(tmp_path / "software.pub")], lab.env
        )
        assert result.returncode != 0
        assert lab.messages == []


def test_unlisted_host_key_rejected_before_prepare(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load(targets=())
        assert lab.login().returncode != 0
        assert lab.messages == []


def test_extra_hop_rejected_before_prepare(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        # Forward through R a second time, then request D through three bindings.
        assert lab.login(extra_hop=True).returncode != 0
        assert lab.messages == []


def test_signature_budget_counts_returned_signatures(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        assert lab.login(key="sk").returncode == 0
        calls = (tmp_path / "sk-calls").read_text()
        assert lab.login(key="sk").returncode != 0
        assert (tmp_path / "sk-calls").read_text() == calls
        assert sum(message["phase"] == "finish" for message in lab.messages) == 1


def test_concurrent_requests_do_not_swap_labels(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.budget = 2
        lab.load()
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(lab.login)
            second = pool.submit(lab.login, destination="back")
            assert first.result().returncode == 0
            assert second.result().returncode == 0
        requests = [
            message["request"]
            for message in lab.messages
            if message["phase"] == "prepare"
        ]
        assert len({str(request) for request in requests}) == 2
        contexts = [
            message["context"]
            for message in lab.messages
            if message["phase"] == "prepare"
        ]
        assert contexts[0] != contexts[1]
        for request in requests:
            group = [
                message for message in lab.messages if message["request"] == request
            ]
            assert group[-1]["phase"] == "completed"
            assert all(message["context"] == group[0]["context"] for message in group)


def test_budget_consumed_when_destination_rejects_login(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.reject_login = True
        lab.load()
        assert lab.login().returncode != 0
        assert lab.budget == 0
        assert [message["phase"] for message in lab.messages].count("finish") == 1
        assert lab.login(destination="back").returncode != 0


def test_root_destination_denied_before_prepare(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        assert lab.login(user="root", key="sk").returncode != 0
        assert lab.messages == []
        assert not (tmp_path / "sk-calls").exists()


def test_outer_same_identity_bypasses_delegated_signer(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        (tmp_path / "authorized-r").write_text((tmp_path / "software.pub").read_text())
        result = lab.login(outer_same_identity=True)
        assert result.returncode == 0, result.stderr
        assert [message["phase"] for message in lab.messages] == [
            "prepare",
            "confirm",
            "finish",
            "completed",
        ]
        empty = run(
            ["/usr/bin/ssh-add", "-l"],
            {**lab.env, "SSH_AUTH_SOCK": str(tmp_path / "empty-agent")},
        )
        assert empty.returncode == 1
        assert "no identities" in empty.stdout


def test_bound_root_request_rejected(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        # Wildcard constraints allow this user through upstream restriction checks;
        # the private agent's explicit admission must still reject root.
        result = run(
            [
                "/usr/bin/ssh-add",
                "-H",
                str(tmp_path / "pins"),
                "-h",
                "r",
                "-h",
                "r>d",
                str(tmp_path / "software"),
            ],
            lab.env,
        )
        assert result.returncode == 0, result.stderr
        assert bound_sign(lab, "root") == b"\x05"
        assert lab.messages == []


def test_bound_wrong_user_request_rejected(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        result = run(
            [
                "/usr/bin/ssh-add",
                "-H",
                str(tmp_path / "pins"),
                "-h",
                "r",
                "-h",
                "r>d",
                str(tmp_path / "software"),
            ],
            lab.env,
        )
        assert result.returncode == 0, result.stderr
        assert bound_sign(lab, "nobody") == b"\x05"
        assert lab.messages == []

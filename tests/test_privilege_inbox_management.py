"""Management readiness comes only from the fixed root socket reply."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest


@dataclass
class _Exchange:
    replies: list[bytes]
    calls: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.calls.append(message)
        return self.replies.pop(0)


def test_open_requires_real_ready_and_polls_status_without_reopening() -> None:
    from privilege_inbox_management import InboxManagementClient, InboxState

    exchange = _Exchange([b"SIMA\1\0\1\2", b"SIMA\1\0\2\3"])
    client = InboxManagementClient(exchange=exchange, sleeper=lambda _duration: None)

    assert client.open(b"r" * 16, b"SHA256:key") is InboxState.ready
    assert [packet[5] for packet in exchange.calls] == [1, 2]
    assert exchange.calls[0] == b"SIMQ\1\1" + b"r" * 16 + b"\0\x0aSHA256:key"


def test_malformed_or_refused_readiness_never_reports_ready() -> None:
    from privilege_inbox_management import InboxManagementClient, InboxManagementError

    for packet in (b"SIMA\1\0\3\3", b"SIMA\1\1\1\2", b"SIMA\1\0\1\3x", b"SIMA\1\0\1\4"):
        exchange = _Exchange([packet])
        with pytest.raises(InboxManagementError):
            InboxManagementClient(exchange=exchange).open(b"r" * 16, b"SHA256:key")
        assert len(exchange.calls) == 1

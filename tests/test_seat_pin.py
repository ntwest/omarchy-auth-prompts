"""One-use PIN banks retain no secret after delivery or cancellation."""
from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING

import procs
import pytest
from seat_context import PromptContext
from seat_pin import PinHandoff, PinState

if TYPE_CHECKING:
    from pathlib import Path

    from _pytest.monkeypatch import MonkeyPatch
    from conftest import FakeSystem


def context() -> PromptContext:
    return PromptContext('a' * 32, 'b' * 32, 10, 20, 'seat', 'requester', 'ntw', 'destination', 'key', 'job', time.monotonic() + 60, 1)


@pytest.fixture
def bank(monkeypatch: MonkeyPatch) -> PinHandoff:
    def process(pid: int) -> procs.Proc:
        return procs.Proc(pid, 10 if pid != 10 else 1, 'S', 20 if pid == 10 else 30, 'askpass')
    def uid(pid: int) -> int:
        return os.getuid()
    def environ(pid: int, name: str) -> str:
        return 'b' * 32
    monkeypatch.setattr(procs, 'stat', process)
    monkeypatch.setattr(procs, 'uid', uid)
    monkeypatch.setattr(procs, 'environ_value', environ)
    return PinHandoff(context(), 1)


def test_single_offer_reader_consumption(bank: PinHandoff) -> None:
    secret = bytearray(b'1234')
    bank.offer(secret, 11, 30)
    assert not any(secret)
    assert bank.state is PinState.READY
    owned = bank.claim(12, 30)
    assert len(owned) == 4
    with pytest.raises(ValueError):
        bank.claim(13, 30)
    bank.delivered()
    assert not any(owned)
    assert bank.admitted()
    with pytest.raises(ValueError):
        bank.offer(bytearray(b'5678'), 11, 30)
    bank.cancel()
    assert not bank.admitted()


def test_foreign_reader_preserves_correct_handoff(bank: PinHandoff) -> None:
    bank.offer(bytearray(b'1234'), 11, 30)
    foreign_deliveries = 0
    with pytest.raises(ValueError):
        bank.claim(12, 31)

    assert foreign_deliveries == 0
    assert bank.state is PinState.READY
    bank.claim(12, 30)
    bank.delivered()
    authorized_deliveries = int(bank.admitted())
    assert authorized_deliveries == 1


@pytest.mark.parametrize('stage', ['before', 'claimed', 'delivered'])
def test_cancelled_claim_cannot_return_signature(bank: PinHandoff, stage: str) -> None:
    bank.offer(bytearray(b'1234'), 11, 30)
    claimed = bank.claim(12, 30) if stage != 'before' else bytearray()
    if stage == 'delivered':
        bank.delivered()
    bank.cancel()
    assert not any(claimed)
    returned_signatures = int(bank.admitted())
    assert returned_signatures == 0


def test_five_second_expiry(bank: PinHandoff, monkeypatch: MonkeyPatch) -> None:
    bank.offer(bytearray(b'1234'), 11, 30)
    assert bank.deadline <= time.monotonic() + 5
    monkeypatch.setattr(time, 'monotonic', lambda: bank.deadline)
    with pytest.raises(ValueError):
        bank.claim(12, 30)
    assert bank.state is PinState.EXPIRED
    assert not bank.admitted()


@pytest.mark.parametrize('value', [b'', b'a\0b', b'x' * 1025])
def test_reject_invalid_pin(bank: PinHandoff, value: bytes) -> None:
    secret = bytearray(value)
    with pytest.raises(ValueError):
        bank.offer(secret, 11, 30)
    assert not any(secret)


@pytest.mark.parametrize('reason', ['dead', 'wrong-parent', 'wrong-request', 'wrong-uid'])
def test_reader_identity_refused_without_consumption(bank: PinHandoff, monkeypatch: MonkeyPatch, reason: str) -> None:
    bank.offer(bytearray(b'1234'), 11, 30)
    original = procs.stat
    def process(pid: int) -> procs.Proc | None:
        if pid == 12:
            return None if reason == 'dead' else procs.Proc(pid, 99 if reason == 'wrong-parent' else 10, 'S', 30, 'askpass')
        return original(pid)
    def environ(pid: int, name: str) -> str:
        return 'c' * 32 if reason == 'wrong-request' and pid == 12 else 'b' * 32
    def uid(pid: int) -> int:
        return os.getuid() + 1 if reason == 'wrong-uid' and pid == 12 else os.getuid()
    monkeypatch.setattr(procs, 'stat', process)
    monkeypatch.setattr(procs, 'environ_value', environ)
    monkeypatch.setattr(procs, 'uid', uid)
    with pytest.raises(ValueError):
        bank.claim(12, 30)
    assert bank.state is PinState.READY
    bank.claim(13, 30)
    bank.delivered()
    assert bank.admitted()


def test_parallel_requests_never_share_pin(bank: PinHandoff, monkeypatch: MonkeyPatch) -> None:
    from dataclasses import replace
    other = PinHandoff(replace(context(), job_id='c' * 32, request_id='d' * 32), 2)
    def environ(pid: int, name: str) -> str:
        return ('d' if pid in (14, 15) else 'b') * 32
    monkeypatch.setattr(procs, 'environ_value', environ)
    bank.offer(bytearray(b'1234'), 11, 30)
    other.offer(bytearray(b'5678'), 14, 30)
    with pytest.raises(ValueError):
        bank.claim(15, 30)
    with pytest.raises(ValueError):
        other.claim(12, 30)
    bank.claim(12, 30)
    bank.delivered()
    other.claim(15, 30)
    other.delivered()
    assert bank.admitted()
    assert other.admitted()
    bank.cancel()
    assert other.admitted()


def test_claim_expiry_wipes_shared_read_buffer(bank: PinHandoff, monkeypatch: MonkeyPatch) -> None:
    bank.offer(bytearray(b'1234'), 11, 30)
    owned = bank.claim(12, 30)
    monkeypatch.setattr(time, 'monotonic', lambda: bank.deadline)
    with pytest.raises(ValueError):
        bank.delivered()
    assert not any(owned)
    assert bank.state is PinState.EXPIRED


@pytest.mark.parametrize('barrier', ['claim', 'read', 'delivery', 'finish'])
def test_cancellation_barriers_never_admit_signature(bank: PinHandoff, barrier: str) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor
    reached = threading.Event()
    resume = threading.Event()
    bank.offer(bytearray(b'1234'), 11, 30)
    def consumer() -> tuple[int, int]:
        provider_calls = 0
        returned_signatures = 0
        try:
            if barrier == 'claim':
                reached.set()
                assert resume.wait(2)
            owned = bank.claim(12, 30)
            if barrier == 'read':
                reached.set()
                assert resume.wait(2)
            # Read only length: the evidence must not include a PIN.
            assert len(owned) == 4
            if barrier == 'delivery':
                reached.set()
                assert resume.wait(2)
            bank.delivered()
            if barrier == 'finish':
                reached.set()
                assert resume.wait(2)
            if bank.admitted():
                provider_calls += 1
                returned_signatures += 1
        except ValueError:
            return provider_calls, returned_signatures
        return provider_calls, returned_signatures
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(consumer)
        assert reached.wait(2)
        bank.cancel()
        resume.set()
        provider_calls, returned_signatures = pending.result()
    assert provider_calls == 0
    assert returned_signatures == 0


@pytest.mark.parametrize('mismatch', ['seq', 'request', 'executable', 'start'])
def test_context_channel_foreign_reader_preserves_bank(tmp_path: Path, fake: FakeSystem, mismatch: str) -> None:
    import json
    import socket
    import struct
    import threading

    from seat_context import ContextStore
    executable = tmp_path / 'askpass'
    executable.write_text('#!/usr/bin/python3 -I\n')
    store = ContextStore(executable)
    ctx = context()
    store.set(ctx)
    store.begin_pin(7)
    bank = store.handoff
    assert bank is not None
    fake.process(10, 'agent', start_ticks=20, uid=os.getuid())
    fake.process(os.getpid(), 'askpass', ppid=10, start_ticks=30, uid=os.getuid(),
                 argv=['/usr/bin/python3', '-I', str(executable)], env={'SSH_SEAT_REQUEST': ctx.request_id})
    link = fake.proc / str(os.getpid()) / 'exe'
    link.symlink_to('/usr/bin/python3')
    bank.offer(bytearray(b'1234'), os.getpid(), 30)
    store.phase = 'pin'
    request = 'c' * 32 if mismatch == 'request' else ctx.request_id
    seq = 8 if mismatch == 'seq' else 7
    if mismatch == 'executable':
        link.unlink()
        link.symlink_to('/usr/bin/false')
    if mismatch == 'start':
        # The agent's original start identity remains pinned by the context.
        fake.process(10, 'agent', start_ticks=21, uid=os.getuid())
    def exchange(request: str, seq: int) -> int:
        server, client = socket.socketpair()
        def serve() -> None:
            with server:
                store.serve(server)
        worker = threading.Thread(target=serve)
        worker.start()
        try:
            with client:
                client.settimeout(1)
                raw = json.dumps({'v': 1, 'request': request, 'operation': 'claim', 'seq': seq}, separators=(',', ':')).encode()
                client.sendall(struct.pack('>I', len(raw)) + raw)
                header = client.recv(4)
                if not header:
                    return 0
                size = struct.unpack('>I', header)[0]
                received = bytearray(size)
                assert client.recv_into(received) == size
                from seat_pin import wipe
                wipe(received)
                client.sendall(b'1')
                return int(client.recv(1) == b'1')
        finally:
            worker.join(timeout=2)
            assert not worker.is_alive()
    foreign_deliveries = exchange(request, seq)
    assert foreign_deliveries == 0
    assert bank.state is PinState.READY
    if mismatch == 'executable':
        link.unlink()
        link.symlink_to('/usr/bin/python3')
    if mismatch == 'start':
        fake.process(10, 'agent', start_ticks=20, uid=os.getuid())
    authorized_deliveries = exchange(ctx.request_id, 7)
    assert authorized_deliveries == 1
    assert bank.admitted()


@pytest.mark.parametrize('cancelled', [False, True])
def test_stalled_pin_reader_is_bounded_and_wiped(bank: PinHandoff, monkeypatch: MonkeyPatch, cancelled: bool) -> None:
    import json
    import socket
    import struct
    import threading

    from seat_context import ContextStore
    from seat_pin import wipe
    store = ContextStore()
    store.set(bank.context)
    store.handoff = bank
    store.phase = 'pin'
    def argv(pid: int) -> list[str]:
        return [str(store.askpass)]
    def canonical(self: ContextStore, pid: int) -> bool:
        return True  # Peer executable rejection is exercised by the raw-channel tests above.
    monkeypatch.setattr(procs, 'cmdline', argv)
    monkeypatch.setattr(ContextStore, '_canonical_peer', canonical)
    bank.offer(bytearray(b'1234'), 11, 30)
    stop = threading.Event()
    server, client = socket.socketpair()
    def serve() -> None:
        with server:
            store.serve(server, cancelled=stop.is_set)
    worker = threading.Thread(target=serve)
    began = time.monotonic()
    worker.start()
    try:
        with client:
            client.settimeout(2)
            raw = json.dumps({'v': 1, 'request': bank.context.request_id, 'operation': 'claim', 'seq': bank.seq}, separators=(',', ':')).encode()
            client.sendall(struct.pack('>I', len(raw)) + raw)
            size = struct.unpack('>I', client.recv(4))[0]
            received = bytearray(size)
            assert client.recv_into(received) == size
            wipe(received)
            assert bank.state is PinState.CLAIMED
            if cancelled:
                stop.set()
            # No reader acknowledgement is sent: cancellation or the absolute I/O bound wins.
            assert client.recv(1) == b''
    finally:
        worker.join(timeout=2)
    assert not worker.is_alive()
    assert time.monotonic() - began < 0.5 if cancelled else time.monotonic() - began < 1.5
    assert bank.state is PinState.CANCELLED
    assert not bank.admitted()


def test_expensive_cancel_check_cannot_send_after_deadline() -> None:
    import json
    import socket
    import struct

    from seat_context import ContextStore
    server, client = socket.socketpair()
    calls = 0
    def healthy_but_slow() -> bool:
        nonlocal calls
        calls += 1
        if calls == 3:  # Header and metadata were read; the next check precedes sending.
            time.sleep(0.03)
        return False
    try:
        raw = json.dumps({'v': 1, 'request': 'b' * 32}, separators=(',', ':')).encode()
        client.sendall(struct.pack('>I', len(raw)) + raw)
        ContextStore().serve(server, deadline=time.monotonic() + 0.01, cancelled=healthy_but_slow)
        assert calls == 3
        client.setblocking(False)
        with pytest.raises(BlockingIOError):
            client.recv(1)
    finally:
        server.close()
        client.close()

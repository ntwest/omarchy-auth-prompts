"""Silent fallbacks never probe a key; recovery refuses changed devices and restores ports."""
from __future__ import annotations

import json
from typing import TYPE_CHECKING

import key_recovery as recovery
import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence, Set
    from pathlib import Path


def test_notice_threshold_cue_reset_and_replug(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    plug = ('/fake/key', 'boot:1:10')
    sent: list[dict[str, object]] = []
    monkeypatch.setattr(recovery.settings, 'state_dir', lambda: tmp_path)
    monkeypatch.setattr(recovery, 'identity', lambda: plug)
    def unsupported(usb: str) -> bool:
        return False

    monkeypatch.setattr(recovery, 'supported', unsupported)
    def send(summary: str, body: str, *, urgency: str = 'normal', click: Sequence[str] = ()) -> None:
        sent.append({'click': list(click)})

    monkeypatch.setattr(recovery.events, 'send', send)
    recovery.fallback(plug)
    assert not sent
    recovery.fallback(plug)
    assert len(sent) == 1
    assert sent[0]['click'] == []
    recovery.fallback(plug)
    assert len(sent) == 1
    recovery.fallback(plug, cue=True)
    assert json.loads((tmp_path / 'key-fallback.json').read_text())['count'] == 0
    recovery.fallback(('/fake/key', 'boot:1:11'))
    assert json.loads((tmp_path / 'key-fallback.json').read_text())['count'] == 0


def test_supported_notice_captures_exact_plug(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    plug = ('/fake/key', 'boot:1:10')
    sent: list[dict[str, object]] = []
    monkeypatch.setattr(recovery.settings, 'state_dir', lambda: tmp_path)
    monkeypatch.setattr(recovery, 'identity', lambda: plug)
    def supported(usb: str) -> bool:
        return True

    monkeypatch.setattr(recovery, 'supported', supported)
    def send(summary: str, body: str, *, urgency: str = 'normal', click: Sequence[str] = ()) -> None:
        sent.append({'body': body, 'click': list(click)})

    monkeypatch.setattr(recovery.events, 'send', send)
    recovery.fallback(plug)
    recovery.fallback(plug)
    assert sent[0]['click'] == [str(recovery.ENTRY), 'reset-key-port', '--usb', plug[0], '--plug', plug[1]]
    # Omarchy's card shows 3 body lines: the click hint must not be cut off.
    assert len(str(sent[0]['body'])) <= 100
    assert 'click to reset' in str(sent[0]['body'])


def test_supported_requires_key_hub_and_empty_peer(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key = tmp_path / '1-2.4'
    hub = tmp_path / '1-2'
    key.mkdir()
    hub.mkdir()
    peer = tmp_path / "2-2"
    peer.mkdir()
    for path, value in ((key/'idVendor', '1050'), (key/'idProduct', '0406'),
                        (hub/'idVendor', '2109'), (hub/'idProduct', '2811'),
                        (peer/'idVendor', '2109'), (peer/'idProduct', '8110')):
        path.write_text(value)
    ports = (tmp_path / 'usb2-disable', tmp_path / 'usb3-disable')
    for port in ports:
        port.write_text('0')
    monkeypatch.setattr(recovery, 'TARGET', key)
    monkeypatch.setattr(recovery, 'PORTS', ports)
    assert recovery.supported(str(key))
    (tmp_path/'2-2.4').mkdir()
    assert not recovery.supported(str(key))
    (tmp_path/'2-2.4').rmdir()
    (key/'idVendor').write_text('1234')
    assert not recovery.supported(str(key))


def test_cycle_refuses_changed_identity_before_writes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(recovery.os, 'geteuid', lambda: 0)
    monkeypatch.setenv('PKEXEC_UID', '123')
    monkeypatch.setattr(recovery, 'idle', lambda: True)
    monkeypatch.setattr(recovery, 'identity', lambda: ('new', 'plug'))
    queue = tmp_path/'123/omarchy-auth-prompts'
    queue.mkdir(parents=True)
    monkeypatch.setattr(recovery, 'QUEUE_ROOT', tmp_path)
    with pytest.raises(RuntimeError, match='Key changed'):
        recovery.cycle('old', 'plug')


def test_ports_restored_when_cycle_interrupted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key = tmp_path/'key'
    key.mkdir()
    (key/'devnum').write_text('10')
    ports = (tmp_path/'port2', tmp_path/'port3')
    for port in ports:
        port.write_text('0')
    monkeypatch.setattr(recovery.os, 'geteuid', lambda: 0)
    monkeypatch.setenv('PKEXEC_UID', '123')
    monkeypatch.setattr(recovery, 'idle', lambda: True)
    monkeypatch.setattr(recovery, 'identity', lambda: ('old', 'plug'))
    def supported(usb: str) -> bool:
        return True

    monkeypatch.setattr(recovery, 'supported', supported)
    monkeypatch.setattr(recovery, 'TARGET', key)
    monkeypatch.setattr(recovery, 'PORTS', ports)
    queue = tmp_path/'123/omarchy-auth-prompts'
    queue.mkdir(parents=True)
    monkeypatch.setattr(recovery, 'QUEUE_ROOT', tmp_path)

    def interrupt(seconds: float) -> None:
        assert all(p.read_text().strip() == '1' for p in ports)
        raise RuntimeError('interrupted')

    monkeypatch.setattr(recovery.time, 'sleep', interrupt)
    with pytest.raises(RuntimeError, match='interrupted'):
        recovery.cycle('old', 'plug')
    assert all(p.read_text().strip() == '0' for p in ports)


def test_idle_empty_scanner_result_is_not_busy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(recovery.fido_locks, 'PROC', str(tmp_path))

    def nodes() -> tuple[recovery.fido_locks.Nodes, int]:
        return {}, 0

    def locks(nodes: recovery.fido_locks.Nodes) -> list[tuple[int, str, bool]]:
        return []

    def openers(nodes: recovery.fido_locks.Nodes, exclude: Set[int]) -> tuple[list[recovery.fido_locks.Opener], int]:
        assert exclude == {recovery.os.getpid()}
        return [], 0

    monkeypatch.setattr(recovery.fido_locks, 'fido_nodes', nodes)
    monkeypatch.setattr(recovery.fido_locks, 'parse_locks', locks)
    monkeypatch.setattr(recovery.fido_locks, 'openers', openers)
    assert recovery.idle()
    helper = tmp_path/'123'
    helper.mkdir()
    (helper/'comm').write_text('polkit-agent-he')
    assert not recovery.idle()

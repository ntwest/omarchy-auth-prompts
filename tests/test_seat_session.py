"""Session facade and real localhost daemon/watchdog lifecycle proofs.

Only the subprocess test launcher substitutes a disposable software key snapshot.
Production roster validation, native binding validation, queue admission, daemon,
watchdog, helper handshake and actual OpenSSH mux paths all run normally.
"""
from __future__ import annotations

import fcntl
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

import procs
import pytest
import seat_session
from seat_agent_wire import RequesterBinding
from seat_policy import load_roster
from test_integration_sshd import free_port, wait_for
from test_seat_policy import public, roster

if TYPE_CHECKING:
    from collections.abc import Iterator

REPO = Path(__file__).resolve().parent.parent


def script(path: Path, body: str) -> None:
    path.write_text('#!/usr/bin/python3\n' + body)
    path.chmod(0o700)


@dataclass
class Lab:
    path: Path
    env: dict[str, str]
    launcher: Path
    sshd: subprocess.Popen[bytes]

    def cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(['/usr/bin/python3', '-I', str(self.launcher), *args],
                              env=self.env, capture_output=True, text=True, timeout=12, check=False)

    def start(self, *args: str) -> subprocess.Popen[str]:
        return subprocess.Popen(['/usr/bin/python3', '-I', str(self.launcher), *args],
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def lease(self) -> seat_session.SessionLease:
        found = self.manager().find(load_roster(self.path / 'roster'), 'requester')
        assert found is not None
        return found

    def manager(self) -> seat_session.SessionManager:
        return seat_session.SessionManager(Path(self.env['OMARCHY_AUTH_PROMPTS_RUNTIME']) / 'seats')

    def count(self, word: str) -> int:
        return (self.path / 'ssh.log').read_text().count(word)

    def pid(self, role: str) -> int:
        return int((self.path / role).read_text())

    def stopped(self, lease: seat_session.SessionLease) -> bool:
        return (not procs.alive(lease.master_pid, lease.master_start)
                and not lease.control_path.parent.exists()
                and not self.manager().record_path(lease.identity_digest).exists())


def runtime_length(lab: Lab, monkeypatch: pytest.MonkeyPatch, size: int) -> Path:
    """Match production path bytes inside an owned disposable localhost fixture."""
    runtime = lab.path / ("r" * (size - len(os.fsencode(lab.path)) - 1))
    assert len(os.fsencode(runtime)) == size
    runtime.mkdir(mode=0o700)
    (runtime / ".nobackup").touch()
    lab.env["OMARCHY_AUTH_PROMPTS_RUNTIME"] = str(runtime)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", str(runtime))
    return runtime


@pytest.fixture
def lab(monkeypatch: pytest.MonkeyPatch) -> Iterator[Lab]:
    # The lab deliberately exercises the kernel's 107-byte Unix-socket path limit.
    short_parent = "/tmp" if os.environ.get("AUTH_PROMPTS_TEST_SCRATCH") else None
    with tempfile.TemporaryDirectory(prefix='session-', dir=short_parent) as directory:
        path = Path(directory)
        (path / '.nobackup').touch()
        (path / 'rt').mkdir(mode=0o700)
        (path / 'home').mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith(('SSH_', 'OMARCHY_', 'NOTIFY_'))}
        env.update(HOME=str(path / 'home'), OMARCHY_AUTH_PROMPTS_TEST='1',
                   OMARCHY_AUTH_PROMPTS_RUNTIME=str(path / 'rt'))
        for key in ('key', 'host'):
            subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path / key)],
                           env=env, check=True, stdin=subprocess.DEVNULL, capture_output=True)
        (path / 'authorized').write_text((path / 'key.pub').read_text())
        port = free_port()
        config = path / 'sshd-config'
        config.write_text(f'Port {port}\nListenAddress 127.0.0.1\nHostKey {path / "host"}\n'
                          f'PidFile {path / "sshd.pid"}\nAuthorizedKeysFile {path / "authorized"}\n'
                          'UsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
                          'AllowAgentForwarding yes\nLogLevel VERBOSE\n')
        sshd = subprocess.Popen(['/usr/bin/sshd', '-D', '-f', str(config), '-E', str(path / 'sshd.log')],
                                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert wait_for(lambda: (path / 'sshd.log').exists() and 'Server listening' in (path / 'sshd.log').read_text(), 3)
        host_key = ' '.join((path / 'host.pub').read_text().split()[:2])
        data = {'v': 1, 'seat': 'seat',
                'key': {'handle': str(path / 'key'), 'label': 'Disposable software seam',
                        'public_key': public(4, 'sk-ssh-ed25519@openssh.com')},
                'hosts': [{'id': name, 'name': name.title(), 'aliases': [socket.gethostname()] if name == 'seat' else [],
                           'address': '127.0.0.1', 'port': port, 'public_key': host_key if name == 'requester' else public(1 if name == 'seat' else 2)}
                          for name in ('seat', 'requester', 'third')]}
        (path / 'roster').write_text(json.dumps(data))
        (path / 'lock').write_text('unlocked')
        shell = path / 'shell'
        script(shell, f'''import json, pathlib, sys
root = pathlib.Path({str(path)!r})
if sys.argv[1:3] == ['lock', 'status']:
    state = (root / 'lock').read_text()
    print(json.dumps({{k: state != 'unlocked' for k in ('locked','requested','pending','sessionLocked','secure')}}) if state != 'unknown' else '{{}}')
elif sys.argv[1:3] == ['ssh-askpass-seat', 'status']:
    if (root / 'pause-admission').exists():
        import time
        (root / 'admission-barrier').touch()
        time.sleep(.15)
    print('{{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}}')
''')
        launcher = path / 'launcher'
        script(launcher, f'''import os, pathlib, sys
sys.path[:0] = [{str(REPO / 'lib')!r}, {str(REPO / 'polkit-dialog')!r}]
from seat_policy import KeyPin
from seat_session_cli import main
import seat_agent_wire, seat_session_runtime, procs, time
if pathlib.Path({str(path / 'fail-publication')!r}).exists():
    def publication_failure(self):
        raise RuntimeError('injected publication acknowledgement failure')
    seat_session_runtime.SessionWatchdog.record_published = publication_failure
if pathlib.Path({str(path / 'fail-cleanup')!r}).exists():
    original_remove_record = seat_session_runtime._remove_record
    def cleanup_failure(*args):
        original_remove_record(*args)
        raise RuntimeError('injected cleanup failure after record removal')
    seat_session_runtime._remove_record = cleanup_failure
original_connect = seat_agent_wire._connect
def connect_validator(connection, target, deadline, stopped):
    if pathlib.Path({str(path / 'pause-validator')!r}).exists() and target.parent.name.startswith('v-'):
        candidates = [pid for pid in procs.descendants(os.getpid()) if procs.cmdline(pid)[:1] == ['/usr/bin/ssh-agent']]
        assert len(candidates) == 1
        pathlib.Path({str(path / 'validator')!r}).write_text(str(candidates[0]))
        while pathlib.Path({str(path / 'pause-validator')!r}).exists(): time.sleep(.01)
    return original_connect(connection, target, deadline, stopped)
seat_agent_wire._connect = connect_validator
# Test-only boundary substitution. Real production KeyPin validation is unchanged.
def snapshot(self):
    return self.handle.read_bytes()
KeyPin.validate_handle = snapshot
if sys.argv[1:2] == ['--daemon']:
    pathlib.Path({str(path / 'daemon')!r}).write_text(str(os.getpid()))
    if pathlib.Path({str(path / 'blocked-output')!r}).exists():
        read_fd, write_fd = os.pipe()
        os.dup2(write_fd, 2)
        os.close(write_fd)
sys.exit(main(sys.argv[1:]))
''')
        ssh = path / 'ssh'
        script(ssh, f'''import json, os, pathlib, sys, time
root = pathlib.Path({str(path)!r})
args = sys.argv[1:]
if '-M' in args:
    entries = [json.loads(p.read_text()) for p in (pathlib.Path(os.environ['OMARCHY_AUTH_PROMPTS_RUNTIME']) / 'turns').glob('*.json')]
    assert len(entries) == 1, entries
    entry = entries[0]
    assert all(k in entry['outer_context'] for k in ('job_id','description','deadline','key','seat','requester','destination','user'))
    assert 'Open reusable SSH session' in entry['label']
    (root / 'opening-label').write_text(json.dumps(entry))
    (root / 'master').write_text(str(os.getpid()))
    with (root / 'ssh.log').open('a') as log: log.write('master-start\\n')
    while (root / 'pause').exists(): time.sleep(.02)
if '-A' in args:
    (root / 'bootstrap').write_text(str(os.getpid()))
    with (root / 'ssh.log').open('a') as log: log.write('bootstrap-forwarded\\n')
os.execv('/usr/bin/ssh', ['/usr/bin/ssh', '-o', 'SecurityKeyProvider=/usr/bin/false', *args])
''')
        helper = path / 'helper'
        script(helper, f'''import json, os, pathlib, socket, struct, sys, time
sys.path[:0] = [{str(REPO / 'lib')!r}, {str(REPO / 'polkit-dialog')!r}]
from seat_session_protocol import session_frame, capability
def read(n):
    result = b''
    while len(result) < n:
        part = os.read(0, n-len(result))
        if not part: sys.exit(1)
        result += part
    return result
def message():
    n = struct.unpack('>I', read(4))[0]
    assert n < 4096
    return json.loads(read(n))
hello = message()
assert hello['phase'] == 'hello' and hello['capability'] == capability()
root = pathlib.Path({str(path)!r})
while (root / 'before-binding').exists(): time.sleep(.02)
agent = socket.socket(socket.AF_UNIX)
agent.connect(os.environ['SSH_AUTH_SOCK'])
agent.sendall(b'\\0\\0\\0\\1\\x0b')
assert agent.recv(9) == b'\\0\\0\\0\\5\\x0c\\0\\0\\0\\0'
agent.close()
os.write(1, session_frame('ready', hello['token']))
assert message()['phase'] == 'accept'
(root / 'accepted').touch()
while (root / 'before-ready').exists(): time.sleep(.02)
if (root / 'flood').exists(): os.write(2, b'FULL-DIAGNOSTIC-' * (1000000 if (root / 'blocked-output').exists() else 10000))
os.write(1, session_frame('ready', hello['token']))
while os.read(0, 1): pass
''')
        validator = path / 'bundle-validator'
        script(validator, "import sys\nassert sys.argv[1:]==['--validate-only']\n")
        env.update(OMARCHY_AUTH_PROMPTS_SEAT_AGENT=str(validator),
                   OMARCHY_AUTH_PROMPTS_SEAT_ROSTER=str(path / 'roster'),
                   OMARCHY_AUTH_PROMPTS_SEAT_SESSION=str(launcher),
                   OMARCHY_AUTH_PROMPTS_SEAT_SSH=str(ssh), OMARCHY_AUTH_PROMPTS_SEAT_REMOTE=str(helper),
                   OMARCHY_AUTH_PROMPTS_SHELL=str(shell))
        for key, value in env.items():
            if key.startswith('OMARCHY_'):
                monkeypatch.setenv(key, value)
        instance = Lab(path, env, launcher, sshd)
        try:
            yield instance
        finally:
            for lease in instance.manager().list():
                instance.manager().close(lease.session_id)
            sshd.terminate()
            sshd.wait(timeout=3)


def test_invalid_local_bundle_refuses_before_outer_authentication(lab: Lab) -> None:
    invalid = lab.path / "invalid-agent"
    script(invalid, "raise SystemExit(2)\n")
    lab.env["OMARCHY_AUTH_PROMPTS_SEAT_AGENT"] = str(invalid)
    result = lab.cli("open", "--on", "requester")
    assert result.returncode != 0, result.stdout
    assert not (lab.path / "ssh.log").exists()
    assert "Accepted publickey" not in (lab.path / "sshd.log").read_text()


def test_version_two_ui_refuses_before_outer_authentication(lab: Lab) -> None:
    shell = lab.path / "shell"
    shell.write_text(shell.read_text().replace('"version":3', '"version":2'))
    result = lab.cli("open", "--on", "requester")
    assert result.returncode != 0
    assert not (lab.path / "ssh.log").exists()
    assert "Accepted publickey" not in (lab.path / "sshd.log").read_text()


def test_concurrent_cold_open_authenticates_once(lab: Lab) -> None:
    first = lab.start('open', '--on', 'requester')
    second = lab.start('open', '--on', 'requester')
    first_out, first_err = first.communicate(timeout=10)
    second_out, second_err = second.communicate(timeout=10)
    assert first.returncode == second.returncode == 0, first_err + second_err
    assert first_out == second_out
    lease = lab.lease()
    assert lease.session_id == first_out.strip()
    assert not lease.binding.verified_for_relay()
    assert lab.count('master-start') == 1
    assert (lab.path / 'sshd.log').read_text().count('Accepted publickey') == 1
    assert 590 < lease.deadline - time.monotonic() <= 600
    assert lab.cli('open', '--on', 'requester', '--ttl', '900s').stdout.strip() == lease.session_id
    assert lab.lease().deadline == lease.deadline
    assert lease.session_id in lab.cli('list').stdout
    assert lab.cli('close', '--on', 'requester').returncode == 0
    assert lab.stopped(lease)


def test_bootstrap_requests_agent_forwarding(lab: Lab) -> None:
    result = lab.cli('open', '--on', 'requester')
    assert result.returncode == 0, result.stderr
    assert lab.count('bootstrap-forwarded') == 1
    assert lab.lease().binding.packet.startswith(b'\x1b')
    label = json.loads((lab.path / 'opening-label').read_text())
    assert label['outer_job'] == lab.lease().session_id


@pytest.mark.parametrize('cause', ['daemon', 'bootstrap', 'master', 'lock', 'unknown', 'expiry', 'stopped-controller'])
def test_independent_watchdog_cleanup(lab: Lab, cause: str) -> None:
    result = lab.cli('open', '--on', 'requester', '--ttl', '2s' if cause in ('expiry', 'stopped-controller') else '30s')
    assert result.returncode == 0, result.stderr
    lease = lab.lease()
    if cause in ('daemon', 'bootstrap', 'master'):
        os.kill(lab.pid(cause), signal.SIGKILL)
    elif cause == 'stopped-controller':
        os.kill(lab.pid('daemon'), signal.SIGSTOP)
    elif cause in ('lock', 'unknown'):
        (lab.path / 'lock').write_text(cause)
    assert wait_for(lambda: lab.stopped(lease), 5)
    assert lab.cli('list').stdout == ''


def test_controller_death_during_opening(lab: Lab) -> None:
    (lab.path / 'pause').touch()
    opening = lab.start('open', '--on', 'requester')
    assert wait_for(lambda: (lab.path / 'master').exists(), 4)
    master = procs.stat(lab.pid('master'))
    assert master is not None
    os.kill(lab.pid('daemon'), signal.SIGKILL)
    opening.communicate(timeout=5)
    assert opening.returncode != 0
    assert wait_for(lambda: not procs.alive(master.pid, master.start), 3)
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 3)
    assert not list((lab.path / 'rt/turns').glob('*.json'))


def test_missing_mux_cannot_fall_back_to_new_authentication(lab: Lab) -> None:
    result = lab.cli('open', '--on', 'requester')
    assert result.returncode == 0, result.stderr
    lease = lab.lease()
    # The mux was live at check time; remove its name immediately before attach.
    lease.control_path.unlink()
    result = subprocess.run(['/usr/bin/ssh', '-F', str(lease.control_path.parent / 'config'),
        '-S', str(lease.control_path), '-o', 'ControlMaster=no', '-o', 'ProxyCommand=/usr/bin/false',
        '-o', 'PubkeyAuthentication=no', '-o', 'PasswordAuthentication=no',
        '-o', 'KbdInteractiveAuthentication=no', 'requester', 'true'], env=lab.env,
        capture_output=True, timeout=3, check=False)
    assert result.returncode != 0
    assert (lab.path / 'sshd.log').read_text().count('Accepted publickey') == 1


def test_identity_covers_full_pins_and_capability(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = roster(tmp_path)
    manager = seat_session.SessionManager(tmp_path / 'sessions')
    original = manager.identity_digest(config, 'laptop')
    assert manager.identity_digest(replace(config, seat=replace(config.seat, public_key=public(9))), 'laptop') != original
    assert manager.identity_digest(replace(config, key=replace(config.key, public_key=public(8))), 'laptop') != original
    monkeypatch.setattr(seat_session, 'capability', lambda: 'different-protocol')
    assert manager.identity_digest(config, 'laptop') != original


def test_lock_wait_is_cancellable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = roster(tmp_path)
    tool_requests: list[str] = []

    def unexpected_tool(name: str) -> str | None:
        tool_requests.append(name)
        raise AssertionError("cancelled lock wait must not reach authentication tools")

    monkeypatch.setattr(seat_session.settings, "tool", unexpected_tool)
    short_parent = "/tmp" if os.environ.get("AUTH_PROMPTS_TEST_SCRATCH") else None
    with tempfile.TemporaryDirectory(prefix="session-lock-", dir=short_parent) as directory:
        root = Path(directory)
        (root / ".nobackup").touch()
        lock = root / '.opening.lock'
        with lock.open('wb') as stream:
            lock.chmod(0o600)
            fcntl.flock(stream, fcntl.LOCK_EX)
            monkeypatch.setattr(seat_session, 'seat_unlocked', lambda: True)
            started = time.monotonic()
            with pytest.raises(InterruptedError):
                seat_session.SessionManager(root).open(config, 'laptop', '600s', lambda: time.monotonic() - started > .1)
        assert time.monotonic() - started < .5
        assert not tool_requests


def test_unsafe_record_and_stale_pid(lab: Lab) -> None:
    assert lab.cli('open', '--on', 'requester').returncode == 0
    lease = lab.lease()
    record = lab.manager().record_path(lease.identity_digest)
    record.chmod(0o644)
    with pytest.raises(PermissionError):
        lab.manager().list()
    record.chmod(0o600)
    assert lab.cli('close', '--on', 'requester').returncode == 0
    lease = replace(lease, deadline=time.monotonic() + 30, master_start=lease.master_start + 1,
                    binding=RequesterBinding(lease.binding.packet, lease.binding.requester_fingerprint))
    lease.control_path.parent.mkdir(mode=0o700)
    lab.manager().write_record(lease)
    assert lab.manager().find(load_roster(lab.path / 'roster'), 'requester') is None


def test_record_requires_binding_and_mutual_readiness(lab: Lab) -> None:
    before_binding = lab.path / 'before-binding'
    before_ready = lab.path / 'before-ready'
    before_binding.touch()
    before_ready.touch()
    opening = lab.start('open', '--on', 'requester')
    assert wait_for(lambda: (lab.path / 'bootstrap').exists(), 4)
    root = lab.manager().root
    assert not [p for p in root.glob('*.json') if not p.name.startswith('.')]
    before_binding.unlink()
    assert wait_for(lambda: (lab.path / 'accepted').exists(), 4)
    assert not [p for p in root.glob('*.json') if not p.name.startswith('.')]
    before_ready.unlink()
    out, error = opening.communicate(timeout=5)
    assert opening.returncode == 0, error
    assert lab.lease().session_id == out.strip()


def test_unresponsive_owner_never_opens_another_master(lab: Lab) -> None:
    assert lab.cli('open', '--on', 'requester').returncode == 0
    lease = lab.lease()
    daemon = lab.pid('daemon')
    os.kill(daemon, signal.SIGSTOP)
    try:
        result = lab.cli('open', '--on', 'requester')
        assert result.returncode != 0
        assert 'refusing fresh authentication' in result.stderr
        assert lab.count('master-start') == 1
        assert lab.manager().record_path(lease.identity_digest).exists()
    finally:
        os.kill(daemon, signal.SIGCONT)


def test_full_diagnostics_and_blocked_output_expiry(lab: Lab) -> None:
    (lab.path / 'flood').touch()
    result = lab.cli('open', '--on', 'requester')
    assert result.returncode == 0, result.stderr
    lease = lab.lease()
    diagnostic = lease.control_path.parent / 'diagnostics'
    assert wait_for(lambda: diagnostic.stat().st_size >= 150000, 2)
    assert diagnostic.read_bytes().count(b'FULL-DIAGNOSTIC-') == 10000
    lab.manager().close(lease.session_id)
    (lab.path / 'blocked-output').touch()
    result = lab.cli('open', '--on', 'requester', '--ttl', '2s')
    assert result.returncode != 0
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 4)


def test_cancelled_open_cleans_watchdog_owned_children(lab: Lab) -> None:
    (lab.path / 'pause').touch()
    started = time.monotonic()

    def cancel_after_master_starts() -> bool:
        try:
            master = lab.pid('master')
        except (OSError, ValueError):
            return False
        return master > 0 and time.monotonic() - started > 1

    with pytest.raises(TimeoutError):
        lab.manager().open(load_roster(lab.path / 'roster'), 'requester', '30s',
                           cancel_after_master_starts)
    master = lab.pid('master')
    assert wait_for(lambda: procs.stat(master) is None, 3)
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 4)


@pytest.mark.parametrize('damage', ['record-symlink', 'socket-mode', 'identity', 'binding', 'path', 'nan'])
def test_rejects_unsafe_or_mismatched_records(lab: Lab, damage: str) -> None:
    assert lab.cli('open', '--on', 'requester').returncode == 0
    lease = lab.lease()
    path = lab.manager().record_path(lease.identity_digest)
    original = path.read_bytes()
    data: dict[str, object] = json.loads(original)
    try:
        if damage == 'record-symlink':
            copy = lab.path / 'record-copy'
            copy.write_bytes(original)
            path.unlink()
            path.symlink_to(copy)
        elif damage == 'socket-mode':
            lease.mux_path.chmod(0o666)
        else:
            if damage == 'identity':
                data['session_id'] = 'a' * 32
            elif damage == 'binding':
                data['requester_fingerprint'] = 'SHA256:other'
            elif damage == 'path':
                data['control_path'] = '/tmp/not-owned'
            else:
                data['deadline'] = float('nan')
            path.write_text(json.dumps(data))
        with pytest.raises((ValueError, RuntimeError)):
            lab.manager().find(load_roster(lab.path / 'roster'), 'requester')
    finally:
        if path.is_symlink():
            path.unlink()
        path.write_bytes(original)
        path.chmod(0o600)
        lease.mux_path.chmod(0o600)


def test_failed_bootstrap_preserves_complete_diagnostics(lab: Lab) -> None:
    helper = lab.path / 'helper'
    script(helper, "import os\nos.write(2, b'failure-detail:' + b'x' * 16000 + b'\\n')\nraise SystemExit(1)\n")
    result = lab.cli('open', '--on', 'requester')
    assert result.returncode != 0
    assert 'failure-detail:' + 'x' * 16000 in result.stderr
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 3)


def test_watchdog_exists_before_authentication_exec_barrier(lab: Lab) -> None:
    (lab.path / 'pause-admission').touch()
    opening = lab.start('open', '--on', 'requester')
    assert wait_for(lambda: (lab.path / 'admission-barrier').exists(), 4)
    daemon = lab.pid('daemon')
    children = procs.descendants(daemon)
    assert children
    assert not (lab.path / 'master').exists()
    os.kill(daemon, signal.SIGKILL)
    opening.communicate(timeout=4)
    assert opening.returncode != 0
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 3)
    assert not (lab.path / 'master').exists()
    assert 'Accepted publickey' not in (lab.path / 'sshd.log').read_text()


def test_unknown_rpc_and_stalled_peer_do_not_stop_the_session(lab: Lab) -> None:
    assert lab.cli('open', '--on', 'requester').returncode == 0
    lease = lab.lease()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(.5)
        peer.connect(str(lease.mux_path))
        peer.sendall(b'X' * 9000)
        assert peer.recv(1) == b'0'
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.connect(str(lease.mux_path))
        time.sleep(.15)
        assert lab.lease().session_id == lease.session_id


def test_daemon_death_during_binding_validation_cleans_keyless_child(lab: Lab) -> None:
    (lab.path / 'pause-validator').touch()
    opening = lab.start('open', '--on', 'requester')
    assert wait_for(lambda: (lab.path / 'validator').exists(), 4)
    validator = procs.stat(lab.pid('validator'))
    assert validator is not None
    assert list(lab.manager().root.glob('*/v-*/agent'))
    os.kill(lab.pid('daemon'), signal.SIGKILL)
    opening.communicate(timeout=4)
    assert opening.returncode != 0
    assert wait_for(lambda: not procs.alive(validator.pid, validator.start), 3)
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 3)
    assert not list(lab.manager().root.glob('*/v-*/agent'))


def test_past_deadline_record_cannot_replace_live_session(lab: Lab) -> None:
    assert lab.cli('open', '--on', 'requester').returncode == 0
    lease = lab.lease()
    record = lab.manager().record_path(lease.identity_digest)
    original = record.read_bytes()
    changed: dict[str, object] = json.loads(original)
    changed['deadline'] = time.monotonic() - 1
    try:
        record.write_text(json.dumps(changed))
        result = lab.cli('open', '--on', 'requester')
        assert result.returncode != 0
        assert lab.count('master-start') == 1
        assert (lab.path / 'sshd.log').read_text().count('Accepted publickey') == 1
        assert json.loads(record.read_bytes()) == changed
        assert procs.alive(lease.master_pid, lease.master_start)
    finally:
        # On RED, close any incorrectly created replacement before restoring the original.
        for found in lab.manager().list():
            if found.session_id != lease.session_id:
                lab.manager().close(found.session_id)
        record.write_bytes(original)
        record.chmod(0o600)
        lab.manager().close(lease.session_id)


def test_expiry_reopen_requires_old_owner_cleanup(lab: Lab) -> None:
    assert lab.cli('open', '--on', 'requester', '--ttl', '4s').returncode == 0
    lease = lab.lease()
    master = procs.stat(lease.master_pid)
    assert master is not None
    daemon = lab.pid('daemon')
    watchdog = master.ppid
    os.kill(daemon, signal.SIGSTOP)
    os.kill(watchdog, signal.SIGSTOP)
    try:
        time.sleep(max(0, lease.deadline - time.monotonic()) + .03)
        result = lab.cli('open', '--on', 'requester')
        assert result.returncode != 0
        assert lab.count('master-start') == 1
        assert procs.alive(lease.master_pid, lease.master_start)
    finally:
        os.kill(watchdog, signal.SIGCONT)
        os.kill(daemon, signal.SIGCONT)
    assert wait_for(lambda: lab.stopped(lease), 4)
    assert lab.cli('open', '--on', 'requester').returncode == 0
    assert lab.count('master-start') == 2


@pytest.mark.parametrize("cleanup_failure", [False, True])
def test_malformed_record_does_not_interrupt_watchdog_cleanup(lab: Lab, cleanup_failure: bool) -> None:
    if cleanup_failure:
        (lab.path / "fail-cleanup").touch()
    assert lab.cli('open', '--on', 'requester', '--ttl', '4s').returncode == 0
    lease = lab.lease()
    record = lab.manager().record_path(lease.identity_digest)
    original = record.read_bytes()
    daemon = lab.pid('daemon')
    identities = [procs.stat(pid) for pid in {daemon, *procs.descendants(daemon)}]
    os.kill(daemon, signal.SIGSTOP)
    record.write_bytes(b'{broken-json')
    try:
        assert wait_for(lambda: all(proc is None or not procs.alive(proc.pid, proc.start)
                                   for proc in identities), 7)
        assert not lease.control_path.parent.exists()
        assert not record.exists()
    finally:
        for proc in identities:
            if proc is not None and procs.alive(proc.pid, proc.start):
                os.kill(proc.pid, signal.SIGKILL)
        # Restore a parseable stale record for fixture cleanup after the expected RED failure.
        if record.exists():
            record.write_bytes(original)


@pytest.mark.parametrize('field', ['master_pid', 'master_start'])
def test_stale_process_fields_cannot_bypass_live_owner(lab: Lab, field: str) -> None:
    assert lab.cli('open', '--on', 'requester').returncode == 0
    lease = lab.lease()
    record = lab.manager().record_path(lease.identity_digest)
    original = record.read_bytes()
    changed: dict[str, object] = json.loads(original)
    changed[field] = 2**31 - 1
    try:
        record.write_text(json.dumps(changed))
        result = lab.cli('open', '--on', 'requester')
        assert result.returncode != 0
        assert lab.count('master-start') == 1
        assert (lab.path / 'sshd.log').read_text().count('Accepted publickey') == 1
    finally:
        for found in lab.manager().list():
            if found.session_id != lease.session_id:
                lab.manager().close(found.session_id)
        record.write_bytes(original)
        record.chmod(0o600)
        lab.manager().close(lease.session_id)


def test_record_publication_acknowledgement_failure_cleans_owned_state(lab: Lab) -> None:
    (lab.path / 'fail-publication').touch()
    result = lab.cli('open', '--on', 'requester')
    assert result.returncode != 0
    assert 'publication acknowledgement failure' in result.stderr
    assert wait_for(lambda: not list(lab.manager().root.glob('*/key-handle')), 3)
    assert not list(lab.manager().root.glob('*.json'))
    master = lab.pid('master')
    assert wait_for(lambda: procs.stat(master) is None, 3)


@pytest.mark.parametrize("multibyte", [False, True])
def test_overlong_runtime_refuses_before_daemon_or_authentication(lab: Lab, monkeypatch: pytest.MonkeyPatch, multibyte: bool) -> None:
    if multibyte:
        runtime = lab.path / ("é" * 12)
        assert len(str(runtime)) < 44 < len(os.fsencode(runtime))
        runtime.mkdir(mode=0o700)
        (runtime / ".nobackup").touch()
        lab.env["OMARCHY_AUTH_PROMPTS_RUNTIME"] = str(runtime)
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", str(runtime))
    else:
        runtime = runtime_length(lab, monkeypatch, 44)
    result = lab.cli("open", "--on", "requester")
    assert result.returncode != 0
    assert "session socket path is invalid" in result.stderr
    assert not (lab.path / "daemon").exists()
    assert not (lab.path / "ssh.log").exists()
    assert not list(runtime.glob("*/*/key-handle"))
    assert "Accepted publickey" not in (lab.path / "sshd.log").read_text()


def test_daemon_rechecks_socket_budget_before_key_snapshot(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    from seat_policy import KeyPin

    runtime_length(lab, monkeypatch, 44)
    snapshots: list[Path] = []

    def snapshot(key: KeyPin) -> bytes:
        snapshots.append(key.handle)
        raise AssertionError("key must not be read for an unsupported socket layout")

    monkeypatch.setattr(KeyPin, "validate_handle", snapshot)
    with pytest.raises(ValueError, match="session socket path is invalid"):
        lab.manager().start_owner(load_roster(lab.path / "roster"), "requester", time.monotonic() + 10, lambda: False)
    assert not snapshots
    assert not lab.manager().root.exists()

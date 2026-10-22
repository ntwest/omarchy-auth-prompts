"""Actual R-to-D rsync under pinned profiles, fake SK provider and disposable localhost sshd."""

from __future__ import annotations

import hashlib
import os
import shlex
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
import seat_policy
from seat_agent_lab import REPO, SOURCE, create_lab, run
from seat_remote import SeatTransport
from seat_session import SessionManager
from seat_supervisor import OwnedProcess
from turns import TurnList

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping

    from seat_session import SessionLease


def script(path: Path, text: str) -> str:
    path.write_text(text)
    path.chmod(0o700)
    return str(path)


@pytest.fixture(autouse=True)
def proof_bundle_validator(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    validator = script(tmp_path / "proof-validator", "#!/usr/bin/python3 -I\nimport sys\nassert sys.argv[1:]==['--validate-only']\n")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_AGENT", validator)


@contextmanager
def reusable(policy: seat_policy.JobPolicy, cancelled: Callable[[], bool]) -> Generator[tuple[SessionLease, SessionManager]]:
    hosts = tuple(dict.fromkeys((policy.seat, policy.requester, *(pin.host for pin in policy.destinations))))
    roster = seat_policy.SeatRoster(policy.seat, policy.key, hosts)
    with tempfile.TemporaryDirectory(prefix="transfer-session-") as directory:
        root = Path(directory)
        (root / ".nobackup").touch()
        manager = SessionManager(root)
        try:
            yield manager.open(roster, policy.requester.id, "60s", cancelled), manager
        finally:
            for lease in manager.list():
                manager.close(lease.session_id)


@pytest.mark.parametrize(("requester", "return_to_seat"), [("r", False), ("d", False), ("r", True), ("d", True)])
def test_direct_rsync_pinned_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], requester: str, return_to_seat: bool) -> None:
    with create_lab(tmp_path / "lab", dummy_no_pin=True) as lab:
        path = lab.path
        path.chmod(0o700)
        target = "d" if requester == "r" else "r"
        pins: dict[str, seat_policy.HostPin] = {}
        for role in ("r", "d"):
            config = (path / f"sshd-{role}.conf").read_text()
            port = int(config.split("Port ")[1].splitlines()[0])
            public, fingerprint, _ = seat_policy.public_identity(" ".join((path / f"host-{role}.pub").read_text().split()[:2]))
            pins[role] = seat_policy.HostPin(role, "Main" if role == "r" else "Laptop", (role + "-alias",), "127.0.0.1", port, public, fingerprint)
        seat = pins[target] if return_to_seat else seat_policy.HostPin("other", "Other seat", (), "127.0.0.1", 1, pins[requester].public_key, pins[requester].fingerprint)
        public, fingerprint, _ = seat_policy.public_identity(" ".join((path / "sk.pub").read_text().split()[:2]), security_key=True)
        key = seat_policy.KeyPin(path / "sk", "Fake owner key", public, fingerprint)
        policy = seat_policy.JobPolicy("a" * 32, seat, pins[requester], (seat_policy.DestinationPin("ntw", pins[target]),), key, "fixture direct copy", time.monotonic() + 30, 1)
        runtime = path / "runtime"
        runtime.mkdir(mode=0o700)
        (runtime / ".nobackup").touch()
        (runtime / "key-handle").write_bytes(key.validate_handle())
        (runtime / "key-handle").chmod(0o600)
        known = path / "job-pins"
        known.write_text("".join(f"{host.id} {host.public_key}\n" for host in pins.values()))
        loaded = run(["/usr/bin/ssh-add", "-c", "-H", str(known), "-h", requester, "-h", f"{requester}>ntw@{target}", "-S", str(SOURCE / "regress/misc/sk-dummy/sk-dummy.so"), str(path / "sk")], lab.env)
        assert loaded.returncode == 0, loaded.stderr
        shell = script(path / "shell", '#!/usr/bin/python3 -I\nimport sys\nprint(\'{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}\' if sys.argv[1:]==["ssh-askpass-seat","status"] else \'{"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}\')\n')
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", shell)
        outer = script(path / "outer-ssh", "#!/bin/sh\nexec /usr/bin/ssh -o " + shlex.quote("SecurityKeyProvider=" + str(SOURCE / "regress/misc/sk-dummy/sk-dummy.so")) + ' "$@"\n')
        onward = script(path / "onward-ssh", "#!/bin/sh\nexec /usr/bin/ssh \"$@\"\n")
        helper = script(path / "remote-helper", "#!/bin/sh\nexport OMARCHY_AUTH_PROMPTS_TEST=1\nexport OMARCHY_AUTH_PROMPTS_RUNTIME=" + shlex.quote(str(runtime)) + "\nexport OMARCHY_AUTH_PROMPTS_SEAT_SSH=" + shlex.quote(onward) + "\nexec " + shlex.quote(str(REPO / "bin/ssh-seat-remote")) + ' "$@"\n')
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", outer)
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", helper)
        # Neither outer nor onward SSH may read this user's config or run a key probe.
        sshdir = path / ".ssh"
        sshdir.mkdir()
        sentinel = path / "forbidden-probe"
        (sshdir / "config").write_text(f"Host *\n  ProxyCommand touch {sentinel}\n  ControlMaster auto\n  ControlPath {path / 'stale-master'}\nMatch exec \"touch {sentinel}\"\n")
        (path / "stale-master").touch()
        data = os.urandom(16384) + b"FILE-CONTENTS-MUST-NOT-TRANSIT-SEAT"
        source, destination = path / "source 'quoted' \\ name.bin", path / "destination 'quoted' \\ name.bin"
        source.write_bytes(data)
        endpoint = path / "requester-endpoint"
        command = script(path / "copy-job", "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$SSH_CONNECTION\" > " + shlex.quote(str(endpoint)) + "\n/usr/bin/rsync --checksum -e ssh-seat-remote " + shlex.quote(str(source)) + " " + shlex.quote(f"ntw@{target}-alias:{destination}") + "\nprintf 'COPY-DONE\\n'\n")
        env: Mapping[str, str] = {**os.environ, **lab.env, "SSH_SEAT_REQUEST": "must-not-leak", "SSH_SEAT_CONTEXT": "must-not-leak", "RSYNC_PROTECT_ARGS": "0", "RSYNC_OLD_ARGS": "1"}
        # Delegated callback must start after the outer turn has been released.
        def admitted(event: dict[str, seat_policy.Json]) -> bool:
            assert not any("outer_context" in entry for entry in TurnList().entries())
            return True
        lab.on_event = admitted
        monkeypatch.setenv("HOME", str(path))
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SESSION", str(REPO / "bin/ssh-seat-session"))
        for name, value in lab.env.items():
            if name.startswith("SEAT_"):
                monkeypatch.setenv(name, value)
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS", lab.env["SSH_ASKPASS"])
        with reusable(policy, lambda: False) as (lease, manager):
            transport = SeatTransport(lease, manager)
            process = transport.start(policy, [command], path / "agent", runtime, env, lambda: False)
            owned = OwnedProcess.record(process)
            try:
                until = time.monotonic() + 15
                while not owned.exited() and time.monotonic() < until:
                    time.sleep(0.02)
                assert owned.exited()
                assert process.stdout is not None
                output = process.stdout.read()
                assert owned.stop() == 0
            finally:
                if process.returncode is None:
                    owned.stop()
                transport.close()
        captured = capfd.readouterr()
        assert b"COPY-DONE" in output
        assert b"FILE-CONTENTS-MUST-NOT-TRANSIT-SEAT" not in output
        assert "FILE-CONTENTS-MUST-NOT-TRANSIT-SEAT" not in captured.out
        assert [item.name for item in path.glob("destination*")] == [destination.name]
        assert hashlib.sha256(destination.read_bytes()).digest() == hashlib.sha256(data).digest()
        assert endpoint.read_text().split()[-1] == str(pins[requester].port)
        target_log = (path / f"sshd-{target}.log").read_text()
        assert "Starting session: command" in target_log
        requester_log = (path / f"sshd-{requester}.log").read_text()
        assert requester_log.count("Starting session: command") == 2
        assert sum(event["phase"] == "prepare" for event in lab.messages) == 1
        context = lab.messages[0]["context"]
        assert isinstance(context, dict)
        assert context["hosts"] == [pins[requester].fingerprint, pins[target].fingerprint]
        assert not sentinel.exists()
        assert TurnList().entries() == []


@pytest.mark.parametrize("socket_mode", ["empty", "dead"])
def test_onward_refusal_never_probes_hardware(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, socket_mode: str) -> None:
    from seat_profiles import RemoteProfile

    with create_lab(tmp_path / "lab") as lab:
        path = lab.path
        path.chmod(0o700)
        port = int((path / "sshd-d.conf").read_text().split("Port ")[1].splitlines()[0])
        public, fingerprint, _ = seat_policy.public_identity(" ".join((path / "host-d.pub").read_text().split()[:2]))
        target = seat_policy.HostPin("d", "Destination", (), "127.0.0.1", port, public, fingerprint)
        profile = RemoteProfile(" ".join((path / "sk.pub").read_text().split()[:2]), (target,), 20)
        runtime = path / "profile-runtime"
        runtime.mkdir(mode=0o700)
        (runtime / ".nobackup").touch()
        profile.write(runtime)
        marker = path / "hardware-probe"
        sentinel = script(path / "never-probe", "#!/bin/sh\ntouch " + shlex.quote(str(marker)) + "\nexit 1\n")
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", "/usr/bin/ssh")
        sock = path / "empty-agent" if socket_mode == "empty" else path / "dead-agent"
        if socket_mode == "dead":
            import socket
            with socket.socket(socket.AF_UNIX) as dead:
                dead.bind(str(sock))
        before = (path / "sk-calls").read_bytes() if (path / "sk-calls").exists() else b""
        env = {**os.environ, "SSH_AUTH_SOCK": str(sock), "SSH_SEAT_PROFILE": str(runtime / "profile"), "SSH_SK_HELPER": sentinel, "SSH_SK_PROVIDER": sentinel, "SSH_ASKPASS": sentinel, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "fake"}
        result = subprocess.run([str(REPO / "bin/ssh-seat-remote"), "-l", "ntw", "d", "true"], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False)
        assert result.returncode != 0
        assert not marker.exists()
        after = (path / "sk-calls").read_bytes() if (path / "sk-calls").exists() else b""
        assert after == before


@pytest.mark.parametrize("cancel", [False, True])
def test_terminal_session_labels_one_outer_pin_and_touch_attempt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel: bool) -> None:
    import json
    import pty

    import procs
    from test_seat_prompt_context import unlocked

    with create_lab(tmp_path / "lab", dummy_delay=0.3) as lab:
        path = lab.path
        path.chmod(0o700)
        unlocked(monkeypatch, path)
        port = int((path / "sshd-r.conf").read_text().split("Port ")[1].splitlines()[0])
        public, fingerprint, _ = seat_policy.public_identity(" ".join((path / "host-r.pub").read_text().split()[:2]))
        requester = seat_policy.HostPin("r", "Laptop", (), "127.0.0.1", port, public, fingerprint)
        seat = seat_policy.HostPin("seat", "Main", (), "127.0.0.1", 1, public, fingerprint)
        public, fingerprint, _ = seat_policy.public_identity(" ".join((path / "sk.pub").read_text().split()[:2]), security_key=True)
        key = seat_policy.KeyPin(path / "sk", "Fake owner key", public, fingerprint)
        policy = seat_policy.JobPolicy("a" * 32, seat, requester, (seat_policy.DestinationPin("ntw", seat),), key, "outer prompt fixture", time.monotonic() + 15, 1)
        runtime = path / "runtime"
        runtime.mkdir(mode=0o700)
        (runtime / ".nobackup").touch()
        (runtime / "key-handle").write_bytes(key.validate_handle())
        (runtime / "key-handle").chmod(0o600)
        prompts = path / "outer-prompts"
        terminal = path / "terminal-check"
        outer = script(path / "outer-ssh", '#!/usr/bin/python3 -I\nimport os,sys\n'
            f'with open({str(terminal)!r},"a") as f: f.write(str(os.getpid())+" "+str(os.isatty(2))+"\\n")\n'
            'os.write(2,b"outer diagnostic delivered\\n")\n'
            f'os.execv("/usr/bin/ssh",["/usr/bin/ssh","-o",{("SecurityKeyProvider=" + str(SOURCE / "regress/misc/sk-dummy/sk-dummy.so"))!r},*sys.argv[1:]])\n')
        # Delay only the disposable helper so both notifiers can reach the fake UI
        # before the dummy provider answers PIN_REQUIRED or finishes signing.
        helper = script(path / "sk-helper", '#!/usr/bin/python3 -I\nimport os,sys,time\ntime.sleep(0.2)\n'
            f'os.execv({str(SOURCE / "ssh-sk-helper")!r},[{str(SOURCE / "ssh-sk-helper")!r},*sys.argv[1:]])\n')
        fake_ui = script(path / "outer-askpass", '#!/usr/bin/python3 -I\nimport os,sys,json\n'
            f'sys.path[:0]={[str(REPO / "lib"), str(REPO / "polkit-dialog")]!r}\n'
            'import askpass\nctx=askpass.context();mode=askpass.classify(sys.argv[1],os.environ.get("SSH_ASKPASS_PROMPT",""))\n'
            f'fd=os.open({str(prompts)!r},os.O_CREAT|os.O_APPEND|os.O_WRONLY,0o600)\n'
            'os.write(fd,(json.dumps({"parent":os.getppid(),"mode":mode,"context":ctx,"payload":json.loads(askpass.payload(mode,sys.argv[1],ctx))})+"\\n").encode());os.close(fd)\n'
            'if mode=="pin": print("1234")\n')
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", outer)
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", str(REPO / "bin/ssh-seat-remote"))
        monkeypatch.setenv("HOME", str(path))
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SESSION", str(REPO / "bin/ssh-seat-session"))
        for name, value in lab.env.items():
            if name.startswith("SEAT_"):
                monkeypatch.setenv(name, value)
        monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS", fake_ui)
        # The session watchdog deliberately strips inherited provider/helper vars;
        # this disposable SSH launcher alone opts into the compiled dummy helper.
        outer_path = Path(outer)
        outer_path.write_text(outer_path.read_text().replace('os.execv("/usr/bin/ssh",',
            f'os.environ["SSH_SK_HELPER"]={helper!r}\nos.execv("/usr/bin/ssh",'))
        master, slave = pty.openpty()
        saved = os.dup(2)
        session_id = ""
        diagnostics = b""
        def cancelled() -> bool:
            if not cancel or not prompts.exists():
                return False
            records = [json.loads(line) for line in prompts.read_text().splitlines()]
            return [item["mode"] for item in records] == ["touch", "pin", "touch"]
        try:
            os.dup2(slave, 2)
            if cancel:
                with pytest.raises((InterruptedError, TimeoutError)), reusable(policy, cancelled):
                    pytest.fail("cancelled opening unexpectedly succeeded")
            else:
                with reusable(policy, cancelled) as (lease, _manager):
                    session_id = lease.session_id
                    diagnostics = (lease.control_path.parent / "diagnostics").read_bytes()
        finally:
            os.dup2(saved, 2)
            os.close(saved)
            os.close(slave)
            os.close(master)
        records = [json.loads(line) for line in prompts.read_text().splitlines()]
        pids = list(dict.fromkeys(item["parent"] for item in records))
        assert len(pids) == 1
        assert [item["mode"] for item in records] == ["touch", "pin", "touch"]
        for item in records:
            ctx = item["context"]
            assert ctx["verified"] is True
            assert ctx["label"] == "ntw@Laptop"
            assert ctx["requestingMachine"] == "Main"
            assert ctx["turnIdentity"][0] == pids[0]
            for label in ("Main", "ntw@Laptop", "Fake owner key", "Expires", "Open reusable SSH session"):
                assert label in ctx["seatDetails"]
            if session_id:
                assert session_id in ctx["seatDetails"]
            assert "ntw@Main" not in ctx["seatDetails"]
        if not cancel:
            assert b"outer diagnostic delivered" in diagnostics
        assert all(line.endswith(" False") for line in terminal.read_text().splitlines())
        from test_integration_sshd import wait_for
        assert wait_for(lambda: all(state is None or state.state == "Z" for state in (procs.stat(pid) for pid in pids)), 4)
        assert procs.alive(lab.agent_pid, int(lab.agent_start))
        assert wait_for(lambda: TurnList().entries() == [], 4)

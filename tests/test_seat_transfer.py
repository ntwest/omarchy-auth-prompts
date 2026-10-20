"""Actual R-to-D rsync under pinned profiles, fake SK provider and disposable localhost sshd."""

from __future__ import annotations

import hashlib
import os
import shlex
import subprocess
import time
from typing import TYPE_CHECKING

import pytest
import seat_policy
from seat_agent_lab import REPO, SOURCE, create_lab, run
from seat_remote import SeatTransport
from seat_supervisor import OwnedProcess
from turns import TurnList

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path


def script(path: Path, text: str) -> str:
    path.write_text(text)
    path.chmod(0o700)
    return str(path)


@pytest.mark.parametrize(("requester", "return_to_seat"), [("r", False), ("d", False), ("r", True), ("d", True)])
def test_direct_rsync_pinned_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], requester: str, return_to_seat: bool) -> None:
    with create_lab(tmp_path / "lab", dummy_no_pin=True) as lab:
        path = lab.path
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
        shell = script(path / "shell", '#!/usr/bin/python3 -I\nimport sys\nprint(\'{"version":2,"completeContext":true,"requestCleanup":true}\' if sys.argv[1:]==["ssh-askpass-seat","status"] else \'{"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}\')\n')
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
        transport = SeatTransport()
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
def test_terminal_transport_labels_both_outer_pin_and_touch_attempts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel: bool) -> None:
    import json
    import pty

    import procs
    import seat_remote
    from test_seat_prompt_context import unlocked

    with create_lab(tmp_path / "lab", dummy_delay=0.3) as lab:
        path = lab.path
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
        env = {**os.environ, **lab.env, "SSH_ASKPASS": fake_ui, "SSH_SK_HELPER": helper}
        transport = SeatTransport()
        master, slave = pty.openpty()
        saved = os.dup(2)
        owned: OwnedProcess | None = None
        owners: list[OwnedProcess] = []
        original_record = OwnedProcess.record

        def record(process: subprocess.Popen[bytes]) -> OwnedProcess:
            owner = original_record(process)
            owners.append(owner)
            return owner

        monkeypatch.setattr(seat_remote.OwnedProcess, "record", record)
        relay_pids: list[int] = []
        original_relay = seat_remote.DiagnosticRelay

        def relay(source: int) -> seat_remote.DiagnosticRelay:
            value = original_relay(source)
            relay_pids.append(value.process.pid)
            return value

        monkeypatch.setattr(seat_remote, "DiagnosticRelay", relay)

        def cancelled() -> bool:
            if not cancel or not prompts.exists():
                return False
            records = [json.loads(line) for line in prompts.read_text().splitlines()]
            pids = list(dict.fromkeys(item["parent"] for item in records))
            return len(pids) == 2 and [item["mode"] for item in records if item["parent"] == pids[1]] == ["touch", "pin", "touch"]

        try:
            os.dup2(slave, 2)
            if cancel:
                with pytest.raises(InterruptedError):
                    transport.start(policy, ["true"], path / "agent", runtime, env, cancelled)
            else:
                process = transport.start(policy, ["true"], path / "agent", runtime, env, cancelled)
                owned = original_record(process)
                until = time.monotonic() + 3
                while not owned.exited() and time.monotonic() < until:
                    transport.check()
                    time.sleep(0.01)
                assert owned.exited()
                assert owned.stop() == 0
        finally:
            if owned is not None and owned.process.returncode is None:
                owned.stop()
            transport.close()
            os.dup2(saved, 2)
            os.close(saved)
            os.close(slave)
        try:
            diagnostics = os.read(master, 4096)
            assert diagnostics.count(b"outer diagnostic delivered") == 2
        finally:
            os.close(master)
        records = [json.loads(line) for line in prompts.read_text().splitlines()]
        pids = list(dict.fromkeys(item["parent"] for item in records))
        assert len(pids) == 2
        assert terminal.read_text().splitlines() == [f"{pid} False" for pid in pids]
        for pid in pids:
            own = [item for item in records if item["parent"] == pid]
            assert [item["mode"] for item in own] == ["touch", "pin", "touch"]
            for item in own:
                ctx = item["context"]
                assert ctx["verified"] is True
                assert ctx["label"] == "ntw@Laptop"
                assert ctx["requestingMachine"] == "Main"
                assert ctx["turnIdentity"][0] == pid
                for label in ("Main", "ntw@Laptop", "Fake owner key", policy.job_id, "Expires", policy.description):
                    assert label in ctx["seatDetails"]
                assert "ntw@Main" not in ctx["seatDetails"]
        assert records[0]["payload"]["requestKey"] != records[-1]["payload"]["requestKey"]
        assert len(relay_pids) == 2
        assert all(procs.stat(pid) is None for pid in relay_pids)
        assert all(procs.stat(owner.process.pid) is None for owner in owners)
        assert procs.alive(lab.agent_pid, int(lab.agent_start))
        assert TurnList().entries() == []

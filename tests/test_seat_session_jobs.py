"""Real local mux job ownership and remote command barriers."""

from __future__ import annotations

import base64
import json
import os
import socket
import struct
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from seat_session import SessionLease
    from test_seat_session import Lab

import procs
import pytest
import test_seat_session as session_fixtures
from seat_policy import make_policy
from seat_profiles import RemoteProfile
from seat_remote import bootstrap_request
from test_seat_policy import roster

REPO = Path(__file__).resolve().parent.parent
lab = session_fixtures.lab


def test_job_helper_acknowledges_exact_private_socket_before_command(
    tmp_path: Path,
) -> None:
    from seat_request_details import decode

    policy = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="barrier")
    child = subprocess.Popen(
        [str(REPO / "bin/ssh-seat-remote"), "--seat-job"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(os.environ),
    )
    assert child.stdin is not None
    assert child.stdout is not None
    try:
        child.stdin.write(
            bootstrap_request(
                RemoteProfile.for_job(policy),
                ["touch", str(tmp_path / "ran")],
                "a" * 32,
                setup=False,
                request_details=json.dumps(
                    {
                        "agent_context": {"agent": "Codex", "reason": "review"},
                        "pid": 999,
                        "start": 999,
                        "program": "spoofed",
                    }
                ),
            )
        )
        child.stdin.flush()
        size = child.stdout.read(4)
        assert len(size) == 4
        reply = json.loads(child.stdout.read(struct.unpack(">I", size)[0]))
        runtime = Path(reply["directory"])
        assert reply["socket"] == str(runtime / "agent")
        details = decode(reply.get("request_details"))
        assert details is not None
        assert details.program == "touch"
        assert details.agent_context == {"agent": "Codex", "reason": "review"}
        assert details.pid is not None
        assert details.pid != 999
        assert details.start is not None
        process = procs.stat(details.pid)
        assert process is not None
        assert process.start == details.start
        assert runtime.name.startswith("ssh-seat-job-" + "a" * 32 + "-")
        assert runtime.stat().st_mode & 0o777 == 0o700
        assert not (runtime / "agent").exists()
        assert not (tmp_path / "ran").exists()
        child.stdin.close()
        assert child.wait(timeout=3) != 0
        assert not runtime.exists()
        assert not (tmp_path / "ran").exists()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def test_job_helper_releases_bare_ssh_seat_remote_from_controlled_path(
    tmp_path: Path,
) -> None:
    policy = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="barrier")
    child = subprocess.Popen(
        [str(REPO / "bin/ssh-seat-remote"), "--seat-job"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(os.environ),
    )
    assert child.stdin is not None
    assert child.stdout is not None
    assert child.stderr is not None
    listener: socket.socket | None = None
    try:
        child.stdin.write(
            bootstrap_request(
                RemoteProfile.for_job(policy),
                ["ssh-seat-remote", "--seat-session"],
                "a" * 32,
                setup=False,
            )
        )
        child.stdin.flush()
        size = child.stdout.read(4)
        assert len(size) == 4
        reply = json.loads(child.stdout.read(struct.unpack(">I", size)[0]))
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(reply["socket"])
        listener.listen()
        child.stdin.write(b"F")
        child.stdin.flush()
        from seat_remote import readiness

        expected = readiness("a" * 32)
        assert child.stdout.read(len(expected)) == expected
        child.stdin.write(b"1")
        child.stdin.flush()
        assert child.wait(timeout=3) == 1
        assert b"ssh-seat-remote: remote bootstrap disconnected" in child.stderr.read()
    finally:
        if listener is not None:
            listener.close()
        if child.poll() is None:
            child.kill()
            child.wait()


def test_real_session_helper_requires_empty_identity_trigger(tmp_path: Path) -> None:
    from seat_agent_wire import EmptyAgent
    from seat_session_protocol import session_frame

    empty = EmptyAgent(tmp_path / "empty")
    child = subprocess.Popen(
        [str(REPO / "bin/ssh-seat-remote"), "--seat-session"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "SSH_AUTH_SOCK": str(empty.path)},
    )
    assert child.stdin is not None
    assert child.stdout is not None
    try:
        child.stdin.write(session_frame("hello", "b" * 32))
        child.stdin.flush()
        expected = session_frame("ready", "b" * 32)
        assert child.stdout.read(len(expected)) == expected
        child.stdin.write(session_frame("accept", "b" * 32))
        child.stdin.flush()
        assert child.stdout.read(len(expected)) == expected
        child.stdin.close()
        assert child.wait(timeout=3) == 0
    finally:
        empty.close()
        if child.poll() is None:
            child.kill()
            child.wait()


@pytest.mark.parametrize(
    "runtime_bytes",
    [
        pytest.param(len("/run/user/1000/omarchy-auth-prompts"), id="uid1000"),
        pytest.param(len("/run/user/4294967294/omarchy-auth-prompts"), id="uid32max"),
        pytest.param(43, id="107-byte-limit"),
    ],
)
def test_warm_transport_runs_two_jobs_over_one_authentication(
    lab: Lab, monkeypatch: pytest.MonkeyPatch, runtime_bytes: int
) -> None:
    from seat_agent_wire import EmptyAgent
    from seat_policy import load_roster
    from seat_remote import SeatTransport

    session_fixtures.runtime_length(lab, monkeypatch, runtime_bytes)
    helper = str(REPO / "bin/ssh-seat-remote")
    lab.env["OMARCHY_AUTH_PROMPTS_SEAT_REMOTE"] = helper
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", helper)
    result = lab.cli("open", "--on", "requester")
    assert result.returncode == 0, result.stderr
    lease = lab.lease()
    sockets: list[str] = []
    for index in range(2):
        runtime = lab.path / f"job-{index}"
        runtime.mkdir(mode=0o700)
        (runtime / ".nobackup").touch()
        empty = EmptyAgent(runtime / "agent")
        transport = SeatTransport(lease, lab.manager())
        policy = make_policy(
            load_roster(lab.path / "roster"),
            "requester",
            ["ntw@seat"],
            label=f"job {index}",
            ttl="10s",
        )
        process: subprocess.Popen[bytes] | None = None
        try:
            process = transport.start(
                policy,
                ["/usr/bin/printenv", "SSH_AUTH_SOCK"],
                empty.path,
                runtime,
                lab.env,
                lambda: False,
            )
            (relay,) = lease.control_path.parent.glob("j-*")
            assert len(os.fsencode(relay)) == runtime_bytes + 64 <= 107
            assert relay.is_socket()
            assert relay.stat().st_mode & 0o777 == 0o600
            assert transport.job_id is not None
            assert (
                base64.urlsafe_b64decode(relay.name[2:] + "==").hex()
                == transport.job_id
            )
            assert len(transport.job_id) == len(lease.session_id) == 32
            assert process.stdout is not None
            output = process.stdout.read().decode().strip()
            assert process.wait(timeout=3) == 0
            sockets.append(output)
        finally:
            transport.close()
            empty.close()
            if process is not None:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
        assert not Path(sockets[-1]).parent.exists()
    assert sockets[0] != sockets[1]
    assert lab.count("master-start") == 1
    assert (lab.path / "sshd.log").read_text().count("Accepted publickey") == 1
    assert lab.manager().find(load_roster(lab.path / "roster"), "requester") == lease


@pytest.fixture
def session(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> Lab:
    helper = str(REPO / "bin/ssh-seat-remote")
    lab.env["OMARCHY_AUTH_PROMPTS_SEAT_REMOTE"] = helper
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", helper)
    result = lab.cli("open", "--on", "requester")
    assert result.returncode == 0, result.stderr
    return lab


@pytest.fixture
def signing_lab(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> Iterator[Lab]:
    import json

    from seat_session_lab import BUILD, SOURCE
    from test_integration_sshd import free_port, wait_for
    from test_seat_session import script

    if os.environ.get("OMARCHY_SEAT_AGENT_LAB") != "1":
        pytest.skip("compiled dummy-agent proof requires opt-in")
    dummy = SOURCE / "regress/misc/sk-dummy/sk-dummy.so"
    assert (BUILD / "omarchy-seat-agent").exists()
    env = {**lab.env, "SSH_SK_HELPER": str(SOURCE / "ssh-sk-helper")}
    subprocess.run(
        [
            str(SOURCE / "ssh-keygen"),
            "-q",
            "-t",
            "ed25519-sk",
            "-w",
            str(dummy),
            "-O",
            "verify-required",
            "-N",
            "",
            "-f",
            str(lab.path / "sk"),
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        [
            "/usr/bin/ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            str(lab.path / "destination"),
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    port = free_port()
    destination_config = lab.path / "destination-config"
    destination_config.write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {lab.path / 'destination'}\n"
        f"AuthorizedKeysFile {lab.path / 'sk.pub'}\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\nAllowAgentForwarding no\nPermitUserRC no\nLogLevel VERBOSE\n"
    )
    server = subprocess.Popen(
        [
            "/usr/bin/sshd",
            "-D",
            "-f",
            str(destination_config),
            "-E",
            str(lab.path / "destination.log"),
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    assert wait_for(
        lambda: (
            (lab.path / "destination.log").exists()
            and "Server listening" in (lab.path / "destination.log").read_text()
        ),
        3,
    )
    data = json.loads((lab.path / "roster").read_text())
    data["key"]["handle"] = str(lab.path / "sk")
    data["key"]["public_key"] = " ".join((lab.path / "sk.pub").read_text().split()[:2])
    data["hosts"][2]["port"] = port
    data["hosts"][2]["public_key"] = " ".join(
        (lab.path / "destination.pub").read_text().split()[:2]
    )
    (lab.path / "roster").write_text(json.dumps(data))
    lab.launcher.write_text(
        lab.launcher.read_text().replace(
            "return self.handle.read_bytes()",
            f"return pathlib.Path({str(lab.path / 'key')!r}).read_bytes()",
        )
    )
    shell = lab.path / "shell"
    shell.write_text(
        shell.read_text()
        + "\nif sys.argv[1:3] == ['shell', 'summon']:\n    with (root / 'ui.log').open('a') as log: log.write(sys.argv[-1] + '\\n')\n"
    )
    ssh = lab.path / "ssh"
    ssh.write_text(
        ssh.read_text().replace(
            "args = sys.argv[1:]",
            "args = sys.argv[1:]\nif any('--seat-job' in arg for arg in args) or ('-O' in args and args[args.index('-O')+1] in ('forward','cancel')):\n    assert 'ForwardAgent=no' in args\n    assert 'ProxyCommand=/usr/bin/false' in args\n    assert 'PubkeyAuthentication=no' in args\n    assert 'PasswordAuthentication=no' in args\n    assert 'KbdInteractiveAuthentication=no' in args\n    with (root / 'channels.log').open('a') as log: log.write(json.dumps(args)+'\\n')",
        )
    )
    agent = lab.path / "agent-wrapper"
    script(
        agent,
        f"""import json, os, pathlib, sys
args = sys.argv[1:]
if args == ['--validate-only']: sys.exit(0)
args[args.index('-P')+1] = {str(dummy)!r}
agent = args[args.index('-a')+1]
os.environ['SSH_SK_HELPER'] = {str(SOURCE / "ssh-sk-helper")!r}
os.environ['SEAT_DUMMY_LOG'] = agent + '.provider'
os.environ['SEAT_DUMMY_DELAY_US'] = '200000'
with open({str(lab.path / "agents.log")!r}, 'a') as log: log.write(json.dumps({{'pid':os.getpid(),'socket':agent}})+'\\n')
os.execv({str(BUILD / "omarchy-seat-agent")!r}, [{str(BUILD / "omarchy-seat-agent")!r}, *args])
""",
    )
    loader = lab.path / "loader-wrapper"
    script(
        loader,
        f"import os,sys\nos.execv('/usr/bin/ssh-add',['/usr/bin/ssh-add','-S',{str(dummy)!r},*sys.argv[1:]])\n",
    )
    askpass = lab.path / "askpass"
    script(
        askpass,
        f"""import os,time,sys
sys.path[:0]=[{str(REPO / "lib")!r},{str(REPO / "polkit-dialog")!r}]
import askpass
from askpass import main
def record(name, outcome):
    with open({str(lab.path / "handoff-events")!r}, 'a') as log:
        log.write(str(time.monotonic())+' '+str(os.getpid())+' '+name+' '+str(outcome)+'\\n')
def observed(name):
    old = getattr(askpass, name)
    def call(*args, **kwargs):
        record(name, 'begin')
        result = old(*args, **kwargs)
        record(name, result is not None if name in ('lookup_context','pin_exchange') else bool(result))
        return result
    setattr(askpass, name, call)
for name in ('lookup_context','pin_exchange','prompt_ui_ready'):
    observed(name)
record('main', 'begin')
sys.exit(main(sys.argv[1:]))
""",
    )
    shell.write_text(
        shell.read_text()
        + "\nif sys.argv[1:3] == ['shell', 'summon']:\n    import os\n    payload=json.loads(sys.argv[-1])\n    if payload.get('mode')=='approve-pin' and os.fork()==0:\n        fd=os.open(os.devnull,os.O_RDWR);os.dup2(fd,1);os.dup2(fd,2)\n        with open(payload['reply'],'w') as fifo: fifo.write('OK:1234\\n')\n        os._exit(0)\n    print('ok')\n"
    )
    job_cli = lab.path / "job-cli"
    script(
        job_cli,
        f"""import json,sys,pathlib
sys.path[:0] = [{str(REPO / "lib")!r}, {str(REPO / "polkit-dialog")!r}]
from seat_cli import main
from seat_supervisor import SeatHooks
from seat_context import ContextStore
original_serve = ContextStore.serve
def serve(self, *args, **kwargs):
    import time
    start = time.monotonic()
    result = original_serve(self, *args, **kwargs)
    with open({str(lab.path / "handoff-events")!r}, 'a') as log:
        log.write(str(time.monotonic())+' serve '+self.phase+' '+str(time.monotonic()-start)+' '+str(self.handoff.state if self.handoff else None)+'\\n')
    return result
ContextStore.serve = serve
old = SeatHooks.phase
def phase(self, context, phase):
    import dataclasses, os
    with open({str(lab.path / "contexts.log")!r}, 'a') as log: log.write(json.dumps({{'phase':phase,'controller':os.getpid(), **dataclasses.asdict(context)}})+'\\n')
    return old(self, context, phase)
SeatHooks.phase = phase
sys.exit(main(sys.argv[1:]))
""",
    )
    script(
        lab.path / "requester-job",
        f"""import json,os,sys
with open({str(lab.path / "remote-jobs.log")!r}, 'a') as log:
    log.write(json.dumps({{'pid':os.getpid(), 'socket':os.environ['SSH_AUTH_SOCK'], 'profile':os.environ['SSH_SEAT_PROFILE']}})+'\\n')
os.execv({str(REPO / "bin/ssh-seat-remote")!r}, [{str(REPO / "bin/ssh-seat-remote")!r}, *sys.argv[1:]])
""",
    )
    lab.env.update(
        OMARCHY_AUTH_PROMPTS_SEAT_REMOTE=str(REPO / "bin/ssh-seat-remote"),
        OMARCHY_AUTH_PROMPTS_SEAT_AGENT=str(agent),
        OMARCHY_AUTH_PROMPTS_SEAT_SSH_ADD=str(loader),
        OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS=str(askpass),
    )
    for key, value in lab.env.items():
        if key.startswith("OMARCHY_"):
            monkeypatch.setenv(key, value)
    try:
        yield lab
    finally:
        server.terminate()
        server.wait(timeout=3)
        diagnostic = lab.path / "handoff-events"
        if diagnostic.exists():
            print(diagnostic.read_text())


def job_cli(
    lab: Lab, label: str, *, command: list[str] | None = None, ttl: str = "15s"
) -> subprocess.Popen[str]:
    command = command if command is not None else ["/usr/bin/true"]
    return subprocess.Popen(
        [
            str(lab.path / "job-cli"),
            "--on",
            "requester",
            "--to",
            "ntw@third",
            "--label",
            label,
            "--ttl",
            ttl,
            "--signatures",
            "1",
            "--",
            str(lab.path / "requester-job"),
            "third",
            *command,
        ],
        env=lab.env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


@pytest.mark.parametrize("runtime_bytes", [35, 41, 43])
def test_warm_jobs_authenticate_onward_only(
    signing_lab: Lab, monkeypatch: pytest.MonkeyPatch, runtime_bytes: int
) -> None:
    import json

    lab = signing_lab
    session_fixtures.runtime_length(lab, monkeypatch, runtime_bytes)
    for label in ("first", "second"):
        child = job_cli(lab, label)
        output, error = child.communicate(timeout=15)
        assert child.returncode == 0, (
            output + error,
            (lab.path / "contexts.log").read_text()
            if (lab.path / "contexts.log").exists()
            else "no context",
            (lab.path / "ui.log").read_text()
            if (lab.path / "ui.log").exists()
            else "no UI",
        )
    assert lab.count("master-start") == 1
    assert (lab.path / "sshd.log").read_text().count("Accepted publickey") == 1
    assert (lab.path / "destination.log").read_text().count("Accepted publickey") == 2
    remote = [
        json.loads(line)
        for line in (lab.path / "remote-jobs.log").read_text().splitlines()
    ]
    assert len({row["socket"] for row in remote}) == 2
    assert len({row["profile"] for row in remote}) == 2
    assert all(not Path(row["socket"]).parent.exists() for row in remote)

    cards = [
        json.loads(line) for line in (lab.path / "ui.log").read_text().splitlines()
    ]
    modes = [card["mode"] for card in cards if "mode" in card]
    assert modes == ["approve-pin", "touch", "approve-pin", "touch"]
    approvals = [card for card in cards if card.get("mode") == "approve-pin"]
    assert len({card["requestKey"] for card in approvals}) == 2
    assert all(
        card["verified"] and card["seatDetails"] and card["cancelSeq"]
        for card in approvals
    )


@pytest.mark.parametrize("protocol", ["ssh-seat-remote/1", "ssh-seat-remote/2:changed"])
def test_mixed_remote_capability_refuses_before_onward_provider(
    signing_lab: Lab, protocol: str
) -> None:
    from test_seat_session import script

    lab = signing_lab
    helper = lab.path / "incompatible-helper"
    script(
        helper,
        f"""import sys
sys.path[:0] = [{str(REPO / "lib")!r}, {str(REPO / "polkit-dialog")!r}]
import seat_session_protocol
seat_session_protocol.PROTOCOL = {protocol!r}
from seat_remote import main
sys.exit(main(sys.argv[1:]))
""",
    )
    lab.env["OMARCHY_AUTH_PROMPTS_SEAT_REMOTE"] = str(helper)
    child = job_cli(lab, "incompatible helper")
    output, error = child.communicate(timeout=15)
    assert child.returncode != 0, output + error
    assert lab.count("master-start") == 1
    assert (lab.path / "sshd.log").read_text().count("Accepted publickey") == 1
    assert "Accepted publickey" not in (lab.path / "destination.log").read_text()
    assert not (lab.path / "agents.log").exists()
    assert not (lab.path / "remote-jobs.log").exists()
    assert not lab.manager().list()


def test_parallel_jobs_keep_distinct_signers(signing_lab: Lab) -> None:
    import json

    import procs

    lab = signing_lab
    opened = lab.cli("open", "--on", "requester")
    assert opened.returncode == 0, opened.stderr
    first = job_cli(lab, "first concurrent", command=["/bin/sleep", ".5"])
    second = job_cli(lab, "second concurrent", command=["/bin/sleep", ".5"])
    from test_integration_sshd import wait_for

    assert wait_for(
        lambda: (
            (lab.path / "agents.log").exists()
            and len((lab.path / "agents.log").read_text().splitlines()) == 2
        ),
        5,
    )
    running_agents = [
        json.loads(line) for line in (lab.path / "agents.log").read_text().splitlines()
    ]
    assert all(procs.stat(row["pid"]) is not None for row in running_agents)
    for child in (first, second):
        output, error = child.communicate(timeout=15)
        assert child.returncode == 0, output + error
    agents = [
        json.loads(line) for line in (lab.path / "agents.log").read_text().splitlines()
    ]
    contexts = [
        json.loads(line)
        for line in (lab.path / "contexts.log").read_text().splitlines()
    ]
    assert len(agents) == 2
    assert agents[0]["socket"] != agents[1]["socket"]
    assert len({row["job_id"] for row in contexts}) == 2
    assert len({row["request_id"] for row in contexts}) == 2
    assert len({row["agent_pid"] for row in contexts}) == 2
    assert {row["signatures_remaining"] for row in contexts} == {1}
    assert {row["description"] for row in contexts} == {
        "first concurrent",
        "second concurrent",
    }
    assert all(procs.stat(row["pid"]) is None for row in agents)
    assert all(not Path(row["socket"]).parent.exists() for row in agents)
    assert lab.count("master-start") == 1
    assert (lab.path / "sshd.log").read_text().count("Accepted publickey") == 1
    assert (lab.path / "destination.log").read_text().count("Accepted publickey") == 2
    remote = [
        json.loads(line)
        for line in (lab.path / "remote-jobs.log").read_text().splitlines()
    ]
    assert len({row["socket"] for row in remote}) == 2
    assert len({row["profile"] for row in remote}) == 2
    assert all(not Path(row["socket"]).parent.exists() for row in remote)


@pytest.mark.parametrize(
    "cause",
    [
        "owner-kill",
        "owner-stop-expiry",
        "caller-kill",
        "blocked-output",
        "session-close",
        "lock",
        "unknown",
        "daemon-death",
    ],
)
def test_independent_job_cleanup_preserves_session(
    signing_lab: Lab, cause: str
) -> None:
    import json
    import signal

    import procs
    from test_integration_sshd import wait_for

    lab = signing_lab
    opened = lab.cli("open", "--on", "requester")
    assert opened.returncode == 0, opened.stderr
    lease = lab.lease()
    if cause != "blocked-output":
        # Stall the private provider after the prepare/pin callback so the prompt
        # and signing turn remain live while the controller is stopped or killed.
        text = (lab.path / "askpass").read_text()
        (lab.path / "askpass").write_text(
            text.replace(
                "sys.exit(main",
                "if os.environ.get('SSH_ASKPASS_PROMPT') != 'confirm': time.sleep(20)\nsys.exit(main",
            )
        )
    child = job_cli(
        lab,
        "faulted job",
        command=["/usr/bin/python3", "-c", "import os; os.write(1,b'x'*2000000)"],
        ttl="4s",
    )
    assert wait_for(
        lambda: (
            (lab.path / "contexts.log").exists()
            and (
                '"phase": "pin"' in (lab.path / "contexts.log").read_text()
                if cause != "blocked-output"
                else True
            )
        ),
        5,
    )
    contexts = [
        json.loads(line)
        for line in (lab.path / "contexts.log").read_text().splitlines()
    ]
    controller = contexts[0]["controller"]
    tracked = {pid: procs.stat(pid) for pid in procs.descendants(child.pid)}
    assert controller in tracked
    from seat_context import reply_fifo

    context = contexts[0]
    fifo = reply_fifo(f"seat:{context['job_id']}:{context['request_id']}")
    if cause != "blocked-output":
        fifo.parent.mkdir(mode=0o700, exist_ok=True)
        os.mkfifo(fifo, 0o600)
        assert list((lab.path / "rt/turns").glob("*.json"))
    if cause == "owner-kill":
        os.kill(controller, signal.SIGKILL)
    elif cause == "owner-stop-expiry":
        os.kill(controller, signal.SIGSTOP)
    elif cause == "caller-kill":
        child.kill()
    elif cause == "session-close":
        lab.manager().close(lease.session_id)
    elif cause in {"lock", "unknown"}:
        (lab.path / "lock").write_text("locked" if cause == "lock" else "unknown")
    elif cause == "daemon-death":
        os.kill(lab.pid("daemon"), signal.SIGKILL)
    # Deliberately do not drain output until the deadline; guardian must remain live.
    assert wait_for(
        lambda: all(
            not procs.alive(pid, state.start)
            for pid, state in tracked.items()
            if state is not None
        ),
        7,
    )
    output, error = child.communicate(timeout=3)
    assert child.returncode != 0, output + error
    agents = [
        json.loads(line) for line in (lab.path / "agents.log").read_text().splitlines()
    ]
    assert all(not Path(row["socket"]).parent.exists() for row in agents)
    if cause in {"session-close", "lock", "unknown", "daemon-death"}:
        assert wait_for(lambda: lab.stopped(lease), 4)
    else:
        assert lab.lease() == lease
    assert not fifo.exists()
    if cause != "blocked-output":
        ui = [
            json.loads(line) for line in (lab.path / "ui.log").read_text().splitlines()
        ]
        assert {"action": "close", "requestKey": fifo.name.removeprefix("r.")} in ui
    remote = [
        json.loads(line)
        for line in (lab.path / "remote-jobs.log").read_text().splitlines()
    ]
    assert wait_for(
        lambda: all(not Path(row["socket"]).parent.exists() for row in remote), 3
    )
    assert not list((lab.path / "rt/turns").glob("*.json"))
    assert not list(lease.control_path.parent.glob("j-*"))
    assert lab.count("master-start") == 1


@pytest.mark.parametrize("cause", ["cancel", "expire"])
def test_one_job_cleanup_preserves_another_live_job(
    signing_lab: Lab, cause: str
) -> None:
    import json

    import procs
    from test_integration_sshd import wait_for

    lab = signing_lab
    assert lab.cli("open", "--on", "requester").returncode == 0
    lease = lab.lease()
    first = job_cli(
        lab,
        "ending",
        command=["/bin/sleep", "20"],
        ttl="3s" if cause == "expire" else "15s",
    )
    second = job_cli(lab, "survivor", command=["/bin/sleep", "4"])
    assert wait_for(
        lambda: (
            (lab.path / "contexts.log").exists()
            and len(
                {
                    json.loads(line)["job_id"]
                    for line in (lab.path / "contexts.log").read_text().splitlines()
                }
            )
            == 2
        ),
        5,
    )
    if cause == "cancel":
        first.terminate()
    first.communicate(timeout=7)
    assert first.returncode != 0
    assert second.poll() is None
    assert lab.lease() == lease
    entries = [
        json.loads(line)
        for line in (lab.path / "contexts.log").read_text().splitlines()
    ]
    survivor = next(row for row in entries if row["description"] == "survivor")
    assert procs.alive(survivor["agent_pid"], survivor["agent_start"])
    output, error = second.communicate(timeout=8)
    assert second.returncode == 0, output + error
    assert lab.count("master-start") == 1
    assert (lab.path / "sshd.log").read_text().count("Accepted publickey") == 1
    assert not list(lease.control_path.parent.glob("j-*"))


@pytest.mark.parametrize(
    "failure",
    [
        "capability",
        "forward",
        "missing-master-race",
        "cancel",
        "wrong-owner",
        "changed-lease",
        "expired",
    ],
)
def test_failed_job_readiness_never_releases_command(
    session: Lab, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    import time
    from dataclasses import replace

    import procs
    import seat_remote
    from seat_agent_wire import EmptyAgent
    from seat_policy import load_roster
    from seat_session import SessionManager
    from test_integration_sshd import wait_for

    lab = session
    lease = lab.lease()
    runtime = lab.path / "negative-job"
    runtime.mkdir(mode=0o700)
    (runtime / ".nobackup").touch()
    empty = EmptyAgent(runtime / "agent")
    manager = lab.manager()
    selected = (
        replace(lease, master_start=lease.master_start + 1)
        if failure == "changed-lease"
        else lease
    )
    transport = seat_remote.SeatTransport(selected, manager)
    policy = make_policy(
        load_roster(lab.path / "roster"),
        "requester",
        ["ntw@seat"],
        label="barrier",
        ttl="2s",
    )
    if failure == "expired":
        policy = replace(policy, deadline=time.monotonic() - 1)
    owners: list[int] = []
    remotes: list[Path] = []
    original_attach = SessionManager.attach_job
    original_response = seat_remote.receive_job_socket

    def attach(
        self: SessionManager, current: SessionLease, token: str, pid: int, start: int
    ) -> None:
        owners.append(pid)
        original_attach(
            self, current, token, pid, start + 1 if failure == "wrong-owner" else start
        )
        if failure == "missing-master-race":
            current.control_path.rename(current.control_path.with_name("held-control"))

    def response(
        fd: int, token: str, deadline: float, cancelled: Callable[[], bool]
    ) -> Path:
        path = original_response(fd, token, deadline, cancelled)
        remotes.append(path)
        return path

    monkeypatch.setattr(SessionManager, "attach_job", attach)
    monkeypatch.setattr(seat_remote, "receive_job_socket", response)
    if failure == "capability":
        monkeypatch.setattr(seat_remote, "capability", lambda: "mismatch")
    if failure == "forward":
        ssh = lab.path / "ssh"
        ssh.write_text(
            ssh.read_text().replace(
                "args = sys.argv[1:]",
                "args = sys.argv[1:]\nif '-O' in args and args[args.index('-O')+1] == 'forward': sys.exit(1)",
            )
        )
    try:
        with pytest.raises((OSError, RuntimeError, ValueError, InterruptedError)):
            transport.start(
                policy,
                ["/usr/bin/touch", str(lab.path / "ran")],
                empty.path,
                runtime,
                lab.env,
                lambda: failure == "cancel",
            )
    finally:
        held = lease.control_path.with_name("held-control")
        if held.exists():
            held.rename(lease.control_path)
        empty.close()
    assert not (lab.path / "ran").exists()
    assert all(procs.stat(pid) is None for pid in owners)
    assert wait_for(lambda: all(not path.parent.exists() for path in remotes), 3)
    assert not list(lease.control_path.parent.glob("j-*"))
    assert lab.count("master-start") == 1
    assert (lab.path / "sshd.log").read_text().count("Accepted publickey") == 1


def test_effective_job_deadline_and_complete_output(signing_lab: Lab) -> None:
    import json

    lab = signing_lab
    assert lab.cli("open", "--on", "requester", "--ttl", "8s").returncode == 0
    lease = lab.lease()
    child = job_cli(
        lab,
        "full output",
        command=[
            "/usr/bin/python3",
            "-c",
            "import os; os.write(1,b'x'*150000); os.write(2,b'y'*160000)",
        ],
        ttl="600s",
    )
    output, error = child.communicate(timeout=12)
    assert child.returncode == 0, error
    assert output == "x" * 150000
    assert "y" * 160000 in error
    assert "signature budget 1" in error
    assert "failed logins can consume it" in error
    contexts = [
        json.loads(line)
        for line in (lab.path / "contexts.log").read_text().splitlines()
    ]
    assert {row["deadline"] for row in contexts} == {lease.deadline}


def test_unavailable_streamlocal_forwarding_fails_command_barrier(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    import signal

    from seat_agent_wire import EmptyAgent
    from seat_policy import load_roster
    from seat_remote import SeatTransport
    from test_integration_sshd import wait_for

    config = lab.path / "sshd-config"
    config.write_text(config.read_text() + "AllowStreamLocalForwarding no\n")
    os.kill(lab.sshd.pid, signal.SIGHUP)
    assert wait_for(
        lambda: (lab.path / "sshd.log").read_text().count("Server listening") >= 2, 3
    )
    helper = str(REPO / "bin/ssh-seat-remote")
    lab.env["OMARCHY_AUTH_PROMPTS_SEAT_REMOTE"] = helper
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", helper)
    opened = lab.cli("open", "--on", "requester")
    assert opened.returncode == 0, opened.stderr
    lease = lab.lease()
    policy = make_policy(
        load_roster(lab.path / "roster"),
        "requester",
        ["ntw@seat"],
        label="no forwarding",
        ttl="5s",
    )
    empty = EmptyAgent(lab.path / "empty")
    transport = SeatTransport(lease, lab.manager())
    try:
        with pytest.raises(RuntimeError, match="forward failed"):
            transport.start(
                policy,
                ["/usr/bin/touch", str(lab.path / "ran")],
                empty.path,
                lab.path,
                lab.env,
                lambda: False,
            )
    finally:
        empty.close()
    assert not (lab.path / "ran").exists()
    assert not list(lease.control_path.parent.glob("j-*"))
    assert lab.lease() == lease


@pytest.mark.parametrize("field", ["pid", "start"])
def test_job_registration_requires_kernel_peer_identity(
    session: Lab, field: str
) -> None:
    import procs
    from seat_agent_wire import EmptyAgent
    from seat_policy import load_roster

    lab = session
    lease = lab.lease()
    owner = procs.stat(os.getpid())
    assert owner is not None
    policy = make_policy(
        load_roster(lab.path / "roster"),
        "requester",
        ["ntw@seat"],
        label="owner",
        ttl="5s",
    )
    empty = EmptyAgent(lab.path / "empty")
    try:
        with pytest.raises(RuntimeError, match="owner"):
            lab.manager().register_job(
                lease,
                policy,
                empty.path,
                owner.pid + (field == "pid"),
                owner.start + (field == "start"),
            )
    finally:
        empty.close()
    assert not list(lease.control_path.parent.glob("j-*"))


@pytest.mark.parametrize(
    "name",
    [
        "seat_job_runtime.py",
        "seat_agent_wire.py",
        "seat_session.py",
        "seat_session_runtime.py",
        "seat_session_protocol.py",
    ],
)
def test_capability_covers_job_session_wire_and_runtime_modules(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    from seat_session_protocol import PROTOCOL, capability

    assert PROTOCOL == "ssh-seat-remote/2"
    before = capability()
    original = Path.read_bytes

    def changed(self: Path) -> bytes:
        value = original(self)
        return (
            value + b"# simulated release change"
            if self == REPO / "lib" / name
            else value
        )

    monkeypatch.setattr(Path, "read_bytes", changed)
    assert capability() != before


def test_job_input_is_devnull_and_agent_is_exact_forward(tmp_path: Path) -> None:
    import time

    from seat_agent_wire import EmptyAgent
    from seat_remote import readiness, receive_job_socket

    policy = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="stdin")
    token = "c" * 32
    command = [
        "/usr/bin/python3",
        "-c",
        "import os; print(repr(os.read(0,1))); print(os.environ['SSH_AUTH_SOCK'])",
    ]
    child = subprocess.Popen(
        [str(REPO / "bin/ssh-seat-remote"), "--seat-job"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "SSH_AUTH_SOCK": "/never/inherit/capture"},
    )
    assert child.stdin is not None
    assert child.stdout is not None
    agent: EmptyAgent | None = None
    try:
        child.stdin.write(
            bootstrap_request(
                RemoteProfile.for_job(policy), command, token, setup=False
            )
        )
        child.stdin.flush()
        path = receive_job_socket(
            child.stdout.fileno(), token, time.monotonic() + 3, lambda: False
        )
        agent = EmptyAgent(path)
        child.stdin.write(b"F")
        child.stdin.flush()
        expected = readiness(token)
        assert child.stdout.read(len(expected)) == expected
        child.stdin.write(b"1")
        child.stdin.flush()
        assert child.stdout.read() == f"b''\n{path}\n".encode()
        assert child.wait(timeout=3) == 0
        assert not path.parent.exists()
    finally:
        if agent is not None:
            agent.close()
        if child.poll() is None:
            child.kill()
            child.wait()
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()


def test_guardian_rechecks_pid_start_before_signalling(session: Lab) -> None:
    import procs

    lab = session
    lease = lab.lease()
    sibling = subprocess.Popen(
        ["/bin/sleep", "20"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Production invokes the guardian in a fresh CLI process. An xdist worker
        # has its own threads, so run the same identity race in a fresh process.
        code = f"""import os,sys
from pathlib import Path
from dataclasses import replace
sys.path[:0] = [{str(REPO / "lib")!r}, {str(REPO / "polkit-dialog")!r}]
import procs
from seat_job_runtime import run_guarded
from seat_policy import load_roster, make_policy
original_scan = procs.scan
injected = False
def stale_scan():
    global injected
    table = original_scan()
    if not injected:
        injected = True
        for pid in ({sibling.pid}, {lease.master_pid}):
            row = table.procs[pid]
            table.procs[pid] = replace(row, ppid=os.getpid(), start=row.start + 1)
            table.children.setdefault(os.getpid(), []).append(pid)
        Path({str(lab.path / "identity-injected")!r}).write_text('both stale identities injected')
    return table
procs.scan = stale_scan
policy = make_policy(load_roster(Path({str(lab.path / "roster")!r})), 'requester', ['ntw@seat'], label='identity race', ttl='5s')
assert run_guarded(policy, lambda runtime: 0, lambda: True, lambda: False) == 0
assert Path({str(lab.path / "identity-injected")!r}).read_text() == 'both stale identities injected'
assert procs.alive({lease.master_pid}, {lease.master_start})
assert procs.stat({sibling.pid}) is not None
print('guardian returned 0; injected identities survived')
"""
        done = subprocess.run(
            ["/usr/bin/python3", "-I", "-c", code],
            env=lab.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        assert done.stdout == "guardian returned 0; injected identities survived\n"
        assert done.stderr == ""
        assert sibling.poll() is None
        assert procs.alive(lease.master_pid, lease.master_start)
        assert lab.lease() == lease
    finally:
        if sibling.poll() is None:
            sibling.terminate()
        sibling.wait(timeout=3)


def test_warm_handoff_tolerates_bounded_status_latency(signing_lab: Lab) -> None:
    """Several healthy status checks must fit one raw handoff transaction."""
    lab = signing_lab
    shell = lab.path / "shell"
    shell.write_text(
        shell.read_text().replace(
            "    state = (root / 'lock').read_text()",
            "    import time\n    time.sleep(0.025)\n    state = (root / 'lock').read_text()",
        )
    )
    child = job_cli(lab, "bounded status latency")
    output, error = child.communicate(timeout=15)
    assert child.returncode == 0, output + error

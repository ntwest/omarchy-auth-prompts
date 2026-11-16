from __future__ import annotations

import json
import os
import signal
import socket
import struct
import subprocess
import threading
import time
from typing import TYPE_CHECKING, override

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path

    from conftest import FakeSystem

import procs
import pytest
import seat_policy
from seat_context import ContextStore, PromptContext
from seat_supervisor import HookSession, OwnedProcess, SeatSupervisor, decode_event
from test_seat_policy import roster


def event(
    phase: str = "prepare",
    *,
    request: str = "b" * 32,
    token: str = "a" * 32,
    pid: int = 123,
    start: str = "100",
    key: str = "",
    hosts: tuple[str, ...] = (),
) -> bytes:
    return json.dumps(
        {
            "v": 1,
            "job": token,
            "request": request,
            "agent_pid": pid,
            "agent_start": start,
            "phase": phase,
            "context": {"user_hex": "6e7477", "key": key, "hosts": list(hosts)},
        },
        separators=(",", ":"),
    ).encode()


def _dead_soon(pid: int) -> bool:
    """Return whether a killed child is gone or a zombie within two seconds."""
    until = time.monotonic() + 2
    while True:
        entry = procs.stat(pid)
        if entry is None or entry.state == "Z":
            return True
        if time.monotonic() >= until:
            return False
        time.sleep(0.01)


def test_canonical_frames_reject_all_suffixes_and_decimal_forms() -> None:
    raw = event(hosts=("one", "two"))
    assert decode_event(raw).agent_pid == 123
    for bad in (
        raw + b"\0",
        raw + b" ",
        raw + b"{}",
        raw.replace(b":123,", b":1.23e2,"),
        raw.replace(b":123,", b":true,"),
        raw.replace(b'"100"', b'"0100"'),
        raw.replace(b'"100"', b'"+100"'),
        raw.replace(b'"v":1', b'"v":1,"v":1'),
    ):
        with pytest.raises(ValueError):
            decode_event(bad)


def test_session_identity_context_budget_and_replay(tmp_path: Path) -> None:
    config = roster(tmp_path)
    job = seat_policy.make_policy(config, "laptop", ["ntw@main"], label="copy", now=100)
    store = ContextStore()
    session = HookSession(job, 123, 100, store)
    hosts = (job.requester.fingerprint, job.destinations[0].host.fingerprint)

    def packet(phase: str, **kwargs: object) -> bytes:
        raw: dict[str, object] = json.loads(
            event(phase, key=job.key.fingerprint, hosts=hosts)
        )
        raw.update(kwargs)
        return json.dumps(raw, separators=(",", ":")).encode()

    first = packet("prepare")
    assert b'"decision":"deny"' in (session.receive(first, now=101) or b"")
    assert session.active is not None
    # A denied request still has to emit its terminal cleanup before reuse.
    assert session.receive(packet("failed"), now=102) is None
    for bad in (
        packet("prepare"),
        packet("prepare", agent_pid=124),
        packet("prepare", agent_start="101"),
        packet("prepare", job="c" * 32),
    ):
        with pytest.raises(ValueError):
            session.receive(bad, now=103)


def test_context_denies_missing_or_unrelated_process() -> None:
    store = ContextStore()
    assert store.lookup(123, 100, "b" * 32) is None


def test_hook_session_attaches_only_optional_reported_details(tmp_path: Path) -> None:
    from seat_request_details import RemoteRequestDetails

    job = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="copy"
    )
    session = HookSession(
        job,
        123,
        100,
        ContextStore(),
        request_details=lambda: RemoteRequestDetails(321, 654, "ssh-seat-remote"),
    )
    session.receive(
        event(
            key=job.key.fingerprint,
            hosts=(job.requester.fingerprint, job.destinations[0].host.fingerprint),
        )
    )
    assert session.context is not None
    assert session.context.agent_pid == 123
    assert session.context.agent_start == 100
    assert session.context.remote_details


class AllowHooks:
    def __init__(self) -> None:
        self.phases: list[str] = []
        self.released: list[bool] = []

    def phase(self, context: PromptContext, phase: str) -> bool:
        self.phases.append(phase)
        return True

    def terminal(self, context: PromptContext, success: bool) -> None:
        self.released.append(success)

    def cancel(self) -> None:
        self.released.append(False)


def test_admitted_request_budget_lasts_through_terminal(
    tmp_path: Path, fake: FakeSystem
) -> None:
    job = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="copy"
    )
    hooks = AllowHooks()
    store = ContextStore()
    session = HookSession(job, 123, 100, store, hooks)

    def packet(phase: str, request: str = "b" * 32) -> bytes:
        return event(
            phase,
            request=request,
            key=job.key.fingerprint,
            hosts=(job.requester.fingerprint, job.destinations[0].host.fingerprint),
        )

    fake.process(123, "agent", start_ticks=100, uid=os.getuid())
    for pid, start in ((124, 101), (125, 102)):
        fake.process(
            pid,
            "askpass",
            ppid=123,
            start_ticks=start,
            uid=os.getuid(),
            env={"SSH_SEAT_REQUEST": "b" * 32},
        )
    for phase in ("prepare", "confirm", "pin", "touch", "finish"):
        if phase == "pin":
            assert store.handoff is not None
            store.handoff.offer(bytearray(b"1234"), 124, 101)
        if phase == "touch":
            assert store.handoff is not None
            store.handoff.claim(125, 102)
            store.handoff.delivered()
        assert b'"decision":"allow"' in (session.receive(packet(phase)) or b"")
    assert session.remaining == 0
    assert session.active is not None
    assert hooks.released == []
    assert b'"decision":"allow"' in (session.receive(packet("completed")) or b"")
    assert hooks.released == []
    session.acknowledged()
    assert session.active is None
    assert hooks.released == [True]
    assert b'"decision":"deny"' in (session.receive(packet("prepare", "c" * 32)) or b"")
    assert session.receive(packet("failed", "c" * 32)) is None
    assert hooks.phases == ["prepare", "confirm", "pin", "touch", "finish", "completed"]


def test_identity_mutation_and_wrong_user_are_rejected(tmp_path: Path) -> None:
    job = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="copy", now=100
    )
    good = event(
        key=job.key.fingerprint,
        hosts=(job.requester.fingerprint, job.destinations[0].host.fingerprint),
    )
    for name, value in [("agent_pid", 124), ("agent_start", "101")]:
        session = HookSession(job, 123, 100, ContextStore(), AllowHooks())
        raw: dict[str, object] = json.loads(good)
        raw[name] = value
        with pytest.raises(ValueError):
            session.receive(json.dumps(raw, separators=(",", ":")).encode(), now=101)
    for replacement in [
        good.replace(b"6e7477", b"726f6f74"),
        good.replace(job.key.fingerprint.encode(), b"SHA256:wrong"),
    ]:
        with pytest.raises(ValueError):
            HookSession(job, 123, 100, ContextStore(), AllowHooks()).receive(
                replacement, now=101
            )
    session = HookSession(job, 123, 100, ContextStore(), AllowHooks())
    session.receive(good, now=101)
    for replacement in [
        good.replace(b"prepare", b"confirm").replace(b"b" * 32, b"c" * 32),
        good.replace(b"prepare", b"confirm").replace(b"a" * 32, b"c" * 32),
        good,
    ]:
        with pytest.raises(ValueError):
            session.receive(replacement, now=101)


def test_context_live_ancestry_and_request(fake: FakeSystem, tmp_path: Path) -> None:
    askpass = tmp_path / "askpass"
    store = ContextStore(askpass)
    context = PromptContext(
        "a" * 32,
        "b" * 32,
        123,
        100,
        "Main",
        "Laptop",
        "ntw",
        "Main",
        "key",
        "copy",
        time.monotonic() + 600,
        1,
    )
    store.set(context)
    fake.process(123, "agent", start_ticks=100, uid=os.getuid())
    fake.process(
        124,
        "askpass",
        ppid=123,
        start_ticks=101,
        uid=os.getuid(),
        argv=[str(askpass)],
        env={"SSH_SEAT_REQUEST": "b" * 32},
    )
    assert store.lookup(124, 101, "b" * 32) == context
    assert store.lookup(124, 102, "b" * 32) is None
    assert store.lookup(124, 101, "c" * 32) is None
    fake.process(
        124, "askpass", ppid=1, start_ticks=101, uid=os.getuid(), argv=[str(askpass)]
    )
    assert store.lookup(124, 101, "b" * 32) is None


def test_context_socket_uses_kernel_peer_not_client_identity(tmp_path: Path) -> None:
    # This process is not the agent's direct askpass child. A client-supplied PID is rejected.
    store = ContextStore()
    for request in (
        {"v": 1, "request": "b" * 32},
        {"v": 1, "request": "b" * 32, "pid": os.getpid()},
    ):
        server, client = socket.socketpair()
        raw = json.dumps(request, separators=(",", ":")).encode()
        client.sendall(struct.pack(">I", len(raw)) + raw)
        store.serve(server)
        server.close()
        if len(request) == 2:
            assert client.recv(100) == struct.pack(">I", 4) + b"null"
        else:
            assert client.recv(100) == b""
        client.close()


def test_transport_unavailable_before_agent_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="copy"
    )

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("must not launch a subprocess without transport")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    with pytest.raises(RuntimeError, match="transport is unavailable"):
        SeatSupervisor().run(job, ["echo", "secret arguments"])


class LocalTransport:
    def check(self) -> None:
        return None

    def close(self) -> None:
        return None

    def __init__(self, seconds: float = 0.1, *, exit_code: int = 0) -> None:
        self.seconds: float = seconds
        self.exit_code: int = exit_code
        self.process: subprocess.Popen[bytes] | None = None
        self.runtime: Path | None = None
        self.env: dict[str, str] = {}

    def start(
        self,
        policy: seat_policy.JobPolicy,
        command: list[str],
        agent_socket: Path,
        runtime: Path,
        env: Mapping[str, str],
        cancelled: Callable[[], bool],
    ) -> subprocess.Popen[bytes]:
        self.runtime = runtime
        self.env = dict(env)
        self.process = subprocess.Popen(
            [
                "/usr/bin/python3",
                "-I",
                "-c",
                f"import time,sys; time.sleep({self.seconds}); sys.exit({self.exit_code})",
            ],
            start_new_session=True,
        )
        return self.process


def prepare_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, disconnect: bool = False
) -> seat_policy.JobPolicy:
    from dataclasses import replace

    from test_seat_policy import public
    from test_sshkey import ED25519_SK, write_sk

    job = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="copy"
    )
    handle = write_sk(tmp_path / "handle", ED25519_SK, 5)
    identity, fingerprint, _ = seat_policy.public_identity(
        public(1, ED25519_SK), security_key=True
    )
    job = replace(job, key=seat_policy.KeyPin(handle, "key", identity, fingerprint))
    agent = tmp_path / "agent-stub"
    agent.write_text(
        "#!/usr/bin/python3 -I\nimport os,socket,sys,time\n"
        'p=sys.argv[sys.argv.index("-a")+1]\ns=socket.socket(socket.AF_UNIX);s.bind(p);s.listen()\n'
        + ('os.close(int(sys.argv[-1].split("=")[1]))\n' if disconnect else "")
        + "time.sleep(10)\n"
    )
    agent.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_AGENT", str(agent))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH_ADD", "/usr/bin/true")
    monkeypatch.setenv(
        "OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS", str(tmp_path / "never-invoked-askpass")
    )
    return job


@pytest.mark.parametrize("mode", ["exit", "expire", "cancel", "disconnect", "signal"])
def test_owned_process_cleanup_and_private_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from dataclasses import replace

    job = prepare_tools(tmp_path, monkeypatch, disconnect=mode == "disconnect")
    if mode == "expire":
        job = replace(job, deadline=time.monotonic() + 0.3)
    transport = LocalTransport(0.1 if mode == "exit" else 10)
    hooks = AllowHooks()
    supervisor = SeatSupervisor(transport, hooks)
    timer: threading.Timer | None = None
    if mode in ("cancel", "signal"):
        callback = (
            supervisor.cancel
            if mode == "cancel"
            else lambda: os.kill(os.getpid(), signal.SIGTERM)
        )
        timer = threading.Timer(0.3, callback)
        timer.start()
    try:
        if mode == "disconnect":
            with pytest.raises(RuntimeError, match="disconnected"):
                supervisor.run(job, ["echo", "secret arguments"])
        else:
            assert supervisor.run(job, ["echo", "secret arguments"]) == (
                0 if mode == "exit" else 124
            )
    finally:
        if timer is not None:
            timer.join()
    assert hooks.released == [False]
    if transport.runtime is not None:
        assert not transport.runtime.exists()
    if transport.process is not None:
        assert transport.process.returncode is not None
        assert transport.env["SSH_AUTH_SOCK"].endswith("/agent")
        assert transport.env["SSH_SEAT_CONTEXT"].endswith("/context")
        assert "SSH_SK_PROVIDER" not in transport.env


def test_cleanup_kills_descendants_when_leader_exits(tmp_path: Path) -> None:
    marker = tmp_path / "descendant"
    script = (
        "import os,time,sys; pid=os.fork(); "
        + '\nif pid == 0:\n with open(sys.argv[1]+".tmp","w") as marker:\n  marker.write(str(os.getpid()))\n os.replace(sys.argv[1]+".tmp",sys.argv[1]); time.sleep(30)\n'
    )
    process = subprocess.Popen(
        ["/usr/bin/python3", "-I", "-c", script, str(marker)], start_new_session=True
    )
    owned = OwnedProcess.record(process)
    until = time.monotonic() + 2
    while not marker.exists() and time.monotonic() < until:
        time.sleep(0.01)
    assert marker.exists()
    child = int(marker.read_text())
    owned.stop()
    assert _dead_soon(child)


def test_expiry_is_rechecked_after_admission_hook(tmp_path: Path) -> None:
    from dataclasses import replace

    class LateHooks(AllowHooks):
        @override
        def phase(self, context: PromptContext, phase: str) -> bool:
            time.sleep(0.03)
            return True

    job = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="copy"
    )
    job = replace(job, deadline=time.monotonic() + 0.01)
    session = HookSession(job, 123, 100, ContextStore(), LateHooks())
    raw = event(
        key=job.key.fingerprint,
        hosts=(job.requester.fingerprint, job.destinations[0].host.fingerprint),
    )
    assert b'"decision":"deny"' in (session.receive(raw) or b"")


def test_kernel_peer_lookup_for_actual_live_askpass_child(tmp_path: Path) -> None:
    listener = socket.socket(socket.AF_UNIX)
    endpoint = tmp_path / "context-socket"
    listener.bind(str(endpoint))
    listener.listen()
    listener.settimeout(2)
    child_script = tmp_path / "askpass"
    child_script.write_text(
        "#!/usr/bin/python3 -I\nimport os,socket,struct,json,sys\n"
        "s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1])\n"
        'r=json.dumps({"v":1,"request":os.environ["SSH_SEAT_REQUEST"]},separators=(",",":")).encode()\n'
        's.sendall(struct.pack(">I",len(r))+r)\n'
        'd=s.recv(16384);open(sys.argv[2],"wb").write(d)\n'
    )
    child_script.chmod(0o700)
    output = tmp_path / "reply"
    agent_code = (
        'import subprocess,sys,os; subprocess.run(sys.argv[1:],env={**os.environ,"SSH_SEAT_REQUEST":"'
        + "b" * 32
        + '"},check=True)'
    )
    agent = subprocess.Popen(
        [
            "/usr/bin/python3",
            "-I",
            "-c",
            agent_code,
            str(child_script),
            str(endpoint),
            str(output),
        ],
        start_new_session=True,
    )
    owned = OwnedProcess.record(agent)
    store = ContextStore(child_script)
    context = PromptContext(
        "a" * 32,
        "b" * 32,
        agent.pid,
        owned.start,
        "Main",
        "Laptop",
        "ntw",
        "Main",
        "key",
        "copy",
        time.monotonic() + 600,
        1,
    )
    store.set(context)
    try:
        connection, _ = listener.accept()
        with connection:
            store.serve(connection)
        assert agent.wait(timeout=2) == 0
        raw = output.read_bytes()
        size = struct.unpack(">I", raw[:4])[0]
        assert size == len(raw) - 4
        response: dict[str, object] = json.loads(raw[4:])
        assert response["request_id"] == context.request_id
        assert response["seat"] == "Main"
        assert response["destination"] == "Main"
    finally:
        if agent.returncode is None:
            owned.stop()
        listener.close()


def test_callback_loss_cancels_live_loader_before_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    job = prepare_tools(tmp_path, monkeypatch)
    job = replace(job, deadline=time.monotonic() + 2)
    loader_marker = tmp_path / "loader-pid"
    agent_marker = tmp_path / "agent-pid"
    loader = tmp_path / "loader-stub"
    loader.write_text(
        "#!/usr/bin/python3 -I\nimport os,time\n"
        f'open({str(loader_marker)!r},"w").write(str(os.getpid()))\n'
        "time.sleep(30)\n"
    )
    loader.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH_ADD", str(loader))
    agent = tmp_path / "agent-stub"
    agent.write_text(
        "#!/usr/bin/python3 -I\nimport os,socket,sys,time\n"
        's=socket.socket(socket.AF_UNIX);s.bind(sys.argv[sys.argv.index("-a")+1]);s.listen()\n'
        f'open({str(agent_marker)!r},"w").write(str(os.getpid()))\n'
        f"while not os.path.exists({str(loader_marker)!r}): time.sleep(0.01)\n"
        'os.close(int(sys.argv[-1].split("=")[1]));time.sleep(30)\n'
    )
    transport = LocalTransport(30)
    hooks = AllowHooks()
    began = time.monotonic()
    with pytest.raises(RuntimeError, match="callback disconnected"):
        SeatSupervisor(transport, hooks).run(job, ["true"])
    assert time.monotonic() - began < 1
    assert transport.process is None
    assert hooks.released == [False]
    for marker in (loader_marker, agent_marker):
        entry = procs.stat(int(marker.read_text()))
        assert entry is None or entry.state == "Z"


@pytest.mark.parametrize("mode", ["expiry", "cancel", "eof"])
def test_slow_context_client_cannot_delay_active_prompt_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from dataclasses import replace

    job = prepare_tools(tmp_path, monkeypatch)
    if mode == "expiry":
        job = replace(job, deadline=time.monotonic() + 0.4)
    prompt_marker = tmp_path / "prompt-pid"
    askpass = tmp_path / "slow-askpass"
    askpass.write_text(
        "#!/usr/bin/python3 -I\nimport json,os,socket,struct,time\n"
        's=socket.socket(socket.AF_UNIX);s.connect(os.environ["SSH_SEAT_CONTEXT"])\n'
        f'open({str(prompt_marker)!r},"w").write(str(os.getpid()))\n'
        'raw=json.dumps({"v":1,"request":os.environ["SSH_SEAT_REQUEST"]},separators=(",",":")).encode()\n'
        'for byte in struct.pack(">I",len(raw))+raw:\n s.sendall(bytes([byte]));time.sleep(0.05)\n'
        "time.sleep(30)\n"
    )
    askpass.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS", str(askpass))
    agent = tmp_path / "agent-stub"
    agent.write_text(
        "#!/usr/bin/python3 -I\nimport json,os,socket,struct,subprocess,sys,time\n"
        's=socket.socket(socket.AF_UNIX);s.bind(sys.argv[sys.argv.index("-a")+1]);s.listen()\n'
        'channel=socket.socket(fileno=int(sys.argv[-1].split("=")[1]))\n'
        'start=open("/proc/self/stat").read().rsplit(")",1)[1].split()[19]\n'
        'def exact(n):\n data=b""\n while len(data)<n: data+=channel.recv(n-len(data))\n return data\n'
        f'context={{"user_hex":"6e7477","key":{job.key.fingerprint!r},"hosts":{[job.requester.fingerprint, job.destinations[0].host.fingerprint]!r}}}\n'
        'for phase in ("prepare","confirm"):\n'
        ' raw=json.dumps({"v":1,"job":"'
        + "a" * 32
        + '","request":"'
        + "b" * 32
        + '","agent_pid":os.getpid(),"agent_start":start,"phase":phase,"context":context},separators=(",",":")).encode()\n'
        ' channel.sendall(struct.pack(">I",len(raw))+raw);exact(struct.unpack(">I",exact(4))[0])\n'
        'subprocess.Popen([os.environ["SSH_ASKPASS"]],env={**os.environ,"SSH_SEAT_REQUEST":"'
        + "b"
        * 32
        + '"})\n'
        f"while not os.path.exists({str(prompt_marker)!r}): time.sleep(0.005)\n"
        + ("time.sleep(0.1);channel.close()\n" if mode == "eof" else "")
        + "time.sleep(30)\n"
    )
    transport = LocalTransport(30)
    hooks = AllowHooks()
    supervisor = SeatSupervisor(transport, hooks)

    def cancel_after_context_started() -> None:
        until = time.monotonic() + 2
        while not prompt_marker.exists() and time.monotonic() < until:
            time.sleep(0.005)
        time.sleep(0.1)
        supervisor.cancel()

    cancelling: threading.Thread | None = None
    if mode == "cancel":
        cancelling = threading.Thread(target=cancel_after_context_started)
        cancelling.start()
    began = time.monotonic()
    try:
        if mode == "eof":
            with pytest.raises(RuntimeError, match="callback disconnected"):
                supervisor.run(job, ["true"])
        else:
            assert supervisor.run(job, ["true"]) == 124
    finally:
        if cancelling is not None:
            cancelling.join(timeout=3)
    assert time.monotonic() - began < 1.2
    assert hooks.phases == ["prepare", "confirm"]
    assert hooks.released == [False]
    assert transport.process is not None
    assert transport.process.returncode is not None
    assert _dead_soon(int(prompt_marker.read_text()))
    assert transport.runtime is not None
    assert not transport.runtime.exists()


@pytest.mark.parametrize("mode", ["cancel", "expire", "callback", "agent"])
def test_blocking_transport_receives_live_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from dataclasses import replace

    job = prepare_tools(tmp_path, monkeypatch)
    if mode == "expire":
        job = replace(job, deadline=time.monotonic() + 0.2)
    if mode in ("callback", "agent"):
        agent = tmp_path / "agent-stub"
        script = agent.read_text().replace(
            "time.sleep(10)",
            "time.sleep(0.2)\n"
            + (
                'os.close(int(sys.argv[-1].split("=")[1]));time.sleep(10)'
                if mode == "callback"
                else "sys.exit(0)"
            ),
        )
        agent.write_text(script)

    class BlockingTransport(LocalTransport):
        @override
        def start(
            self,
            policy: seat_policy.JobPolicy,
            command: list[str],
            agent_socket: Path,
            runtime: Path,
            env: Mapping[str, str],
            cancelled: Callable[[], bool],
        ) -> subprocess.Popen[bytes]:
            until = time.monotonic() + 2
            while not cancelled() and time.monotonic() < until:
                time.sleep(0.01)
            assert cancelled()
            raise InterruptedError("blocked startup cancelled")

    supervisor = SeatSupervisor(BlockingTransport(), AllowHooks())
    timer = threading.Timer(0.2, supervisor.cancel)
    if mode == "cancel":
        timer.start()
    began = time.monotonic()
    try:
        if mode in ("callback", "agent"):
            with pytest.raises(RuntimeError, match=r"disconnected|exited"):
                supervisor.run(job, ["true"])
        else:
            assert supervisor.run(job, ["true"]) == 124
    finally:
        if mode == "cancel":
            timer.join()
    assert time.monotonic() - began < 1.5


@pytest.mark.parametrize("mode", ["cancel", "expire", "lock", "callback", "agent"])
@pytest.mark.parametrize("remote_exits", [False, True])
def test_full_output_sink_does_not_block_owned_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, remote_exits: bool
) -> None:
    from pathlib import Path

    import settings
    from turns import TurnList

    job = prepare_tools(tmp_path, monkeypatch)
    # The subprocess runner uses the same isolated roster and the already generated fake handle.
    roster_path = tmp_path / "roster.json"
    data = json.loads(roster_path.read_text())
    data["key"] = {
        "handle": str(job.key.handle),
        "label": job.key.label,
        "public_key": job.key.public_key,
    }
    roster_path.write_text(json.dumps(data))
    reached, output_started = tmp_path / "prepared", tmp_path / "output-started"
    expiry = tmp_path / "expiry"
    lock, closed, owners = tmp_path / "lock", tmp_path / "closed", tmp_path / "owners"
    lock.write_text(
        '{"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}'
    )
    shell = tmp_path / "shell"
    shell.write_text(
        "#!/usr/bin/python3 -I\nimport sys\n"
        + f'print(open({str(lock)!r}).read() if sys.argv[1:]==["lock","status"] else \'{{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}}\')\n'
        + f'if len(sys.argv)>2 and sys.argv[1:3]==["shell","summon"]: open({str(closed)!r},"w").write("closed")\n'
    )
    shell.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(shell))
    agent = tmp_path / "agent-stub"
    agent.write_text(
        "#!/usr/bin/python3 -I\nimport os,socket,sys,time,json,struct,signal\n"
        's=socket.socket(socket.AF_UNIX);s.bind(sys.argv[sys.argv.index("-a")+1]);s.listen()\n'
        'channel=socket.socket(fileno=int(sys.argv[-1].split("=")[1]))\n'
        "signal.signal(signal.SIGUSR1,lambda *_:channel.close())\n"
        'start=open("/proc/self/stat").read().rsplit(")",1)[1].split()[19]\n'
        'def exact(n):\n data=b""\n while len(data)<n: data+=channel.recv(n-len(data))\n return data\n'
        f'context={{"user_hex":"6e7477","key":{job.key.fingerprint!r},"hosts":{[job.requester.fingerprint, job.destinations[0].host.fingerprint]!r}}}\n'
        'for phase in ["prepare","confirm"]:\n'
        ' raw=json.dumps({"v":1,"job":"'
        + "a" * 32
        + '","request":"'
        + "b" * 32
        + '","agent_pid":os.getpid(),"agent_start":start,"phase":phase,"context":context},separators=(",",":")).encode()\n'
        ' channel.sendall(struct.pack(">I",len(raw))+raw);reply=json.loads(exact(struct.unpack(">I",exact(4))[0]));assert reply["decision"]=="allow"\n'
        + f'open({str(reached)!r},"w").write(str(os.getpid()))\ntime.sleep(30)\n'
    )
    writer = (
        "import os,time; "
        + f"\nwhile not os.path.exists({str(reached)!r}): time.sleep(0.005)\n"
        + f"open({str(output_started)!r},'w').write('started')\n"
        + (
            "os.write(1,b'x')\n"
            if remote_exits
            else "os.write(1,b'x'*1048576);time.sleep(30)\n"
        )
    )
    library = Path(__file__).resolve().parent.parent / "lib"
    polkit = library.parent / "polkit-dialog"
    # Every fault starts only after output readiness. The expiry branch advances
    # this child process's monotonic clock at that barrier, rather than allowing
    # fixture startup to consume a one-second policy lifetime. The child answers
    # the shell in process, so a slow process start cannot look like a locked seat.
    runner = (
        "import os,sys,time,threading,signal,subprocess,json\n"
        + f"sys.path[:0]={[str(library), str(polkit)]!r}\n"
        + "from pathlib import Path\nimport seat_policy,seat_supervisor\n"
        + f"shell={str(shell)!r}\nlock_path={str(lock)!r}\nclosed_path={str(closed)!r}\n"
        + "real_run=subprocess.run\n"
        + "def run(args,*pos,**kwargs):\n"
        + " argv=list(args)\n"
        + " if argv and argv[0]==shell:\n"
        + "  if argv[1:]==['lock','status']:\n"
        + "   stdout=open(lock_path).read()\n"
        + "  elif len(argv)>2 and argv[1:3]==['shell','summon']:\n"
        + "   open(closed_path,'w').write('closed')\n"
        + "   stdout=''\n"
        + "  else:\n"
        + "   stdout='{\"version\":3,\"completeContext\":true,\"requestCleanup\":true,\"combinedApproval\":true}'\n"
        + "  return subprocess.CompletedProcess(argv,0,stdout=stdout,stderr='')\n"
        + " return real_run(args,*pos,**kwargs)\n"
        + "subprocess.run=run\n"
        + f"expiry=Path({str(expiry)!r})\nactual_monotonic=time.monotonic\ndef monotonic():\n return actual_monotonic() + (60 if expiry.exists() else 0)\ntime.monotonic=monotonic\n"
        + f"job=seat_policy.make_policy(seat_policy.load_roster(Path({str(roster_path)!r})),'laptop',['ntw@main'],label='copy',ttl='30s')\n"
        + "original=seat_supervisor.OwnedProcess.record.__func__\n"
        + f"def record(cls,p):\n owned=original(cls,p)\n with open({str(owners)!r},'a') as f: f.write(json.dumps([p.pid,owned.start])+'\\n')\n return owned\n"
        + "seat_supervisor.OwnedProcess.record=classmethod(record)\n"
        + "class Transport:\n def check(self): pass\n def close(self): pass\n def start(self,*args):\n"
        + f"  return subprocess.Popen(['/usr/bin/python3','-I','-c',{writer!r}],start_new_session=True,stdout=subprocess.PIPE)\n"
        + "supervisor=seat_supervisor.SeatSupervisor(Transport(),seat_supervisor.SeatHooks())\n"
        + "def trigger():\n"
        + f" while not os.path.exists({str(output_started)!r}): time.sleep(0.005)\n time.sleep(0.05)\n"
        + {
            "cancel": " supervisor.cancel()\n",
            "expire": " expiry.touch()\n",
            "lock": f" open({str(lock)!r},'w').write('{{}}')\n",
            "callback": f" os.kill(int(open({str(reached)!r}).read()),signal.SIGUSR1)\n",
            "agent": f" os.kill(int(open({str(reached)!r}).read()),signal.SIGKILL)\n",
        }[mode]
        + "threading.Thread(target=trigger,daemon=True).start()\n"
        + "try:\n result=supervisor.run(job,['true'])\nexcept RuntimeError:\n result=3\n"
        + "sys.exit(result)\n"
    )
    read_fd, write_fd = os.pipe()
    os.set_blocking(write_fd, False)
    try:
        while True:
            os.write(write_fd, b"x" * 4096)
    except BlockingIOError:
        os.set_blocking(write_fd, True)
    child = subprocess.Popen(
        ["/usr/bin/python3", "-I", "-c", runner],
        stdout=write_fd,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        # The bound only reports a cleanup that never returns. The result is the
        # exit code and a pipe that is still full, not how quickly the child finished.
        deadline = time.monotonic() + 20
        while child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert child.poll() is not None
        assert child.returncode == (3 if mode in ("callback", "agent") else 124)
        os.set_blocking(write_fd, False)
        with pytest.raises(BlockingIOError):
            os.write(write_fd, b"x")
        os.set_blocking(write_fd, True)
        assert reached.exists()
        assert output_started.exists()
        assert closed.read_text() == "closed"
        assert TurnList().entries() == []
        records: list[list[int]] = [
            json.loads(line) for line in owners.read_text().splitlines()
        ]
        assert (
            len(records) >= 4
        )  # signer, loader, transport and the separately owned relay
        for pid, start in records:
            entry = procs.stat(pid)
            assert entry is None or entry.start != start or entry.state == "Z"
        assert not list(settings.runtime_dir().glob("seat-*"))
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=2)
        os.close(read_fd)
        os.close(write_fd)
        if owners.exists():
            for line in owners.read_text().splitlines():
                pid, start = json.loads(line)
                entry = procs.stat(pid)
                if entry is not None and entry.start == start and entry.state != "Z":
                    os.killpg(pid, signal.SIGKILL)


def test_agent_death_during_hook_poll_remains_explicit_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import seat_supervisor

    policy = prepare_tools(tmp_path, monkeypatch)
    hooks = seat_supervisor.SeatHooks()
    transport = LocalTransport(30)
    supervisor = SeatSupervisor(transport, hooks)
    original_record = OwnedProcess.record
    recorded: list[OwnedProcess] = []

    def record(
        cls: type[OwnedProcess], process: subprocess.Popen[bytes]
    ) -> OwnedProcess:
        owned = original_record(process)
        if not recorded:
            hooks.context = PromptContext(
                policy.job_id,
                "b" * 32,
                process.pid,
                owned.start,
                policy.seat.name,
                policy.requester.name,
                "ntw",
                policy.destinations[0].host.name,
                policy.key.label,
                policy.description,
                policy.deadline,
                policy.signatures,
            )
        recorded.append(owned)
        return owned

    monkeypatch.setattr(OwnedProcess, "record", classmethod(record))
    injected = False

    def unlocked() -> bool:
        nonlocal injected
        if transport.process is not None and not injected:
            injected = True
            agent = recorded[0]
            agent.signal(signal.SIGKILL)
            until = time.monotonic() + 1
            while not agent.exited() and time.monotonic() < until:
                time.sleep(0.001)
            assert agent.exited()
        return True

    monkeypatch.setattr(seat_supervisor, "seat_unlocked", unlocked)
    with pytest.raises(RuntimeError, match="private seat agent exited"):
        supervisor.run(policy, ["true"])
    assert injected
    assert hooks.stopped
    assert transport.process is not None
    assert transport.process.returncode is not None
    assert transport.runtime is not None
    assert not transport.runtime.exists()
    for owner in recorded:
        assert owner.process.returncode is not None


def test_output_preserves_final_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    job = prepare_tools(tmp_path, monkeypatch)

    class OutputTransport(LocalTransport):
        @override
        def start(
            self,
            policy: seat_policy.JobPolicy,
            command: list[str],
            agent_socket: Path,
            runtime: Path,
            env: Mapping[str, str],
            cancelled: Callable[[], bool],
        ) -> subprocess.Popen[bytes]:
            return subprocess.Popen(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    "import os;os.write(1,b'abc'*100000+b'FINAL-BYTES')",
                ],
                stdout=subprocess.PIPE,
                start_new_session=True,
            )

    assert SeatSupervisor(OutputTransport(), AllowHooks()).run(job, ["true"]) == 0
    assert capfd.readouterr().out == "abc" * 100000 + "FINAL-BYTES"


def test_failed_diagnostic_relay_cancels_owned_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from diagnostics import DiagnosticRelay

    job = prepare_tools(tmp_path, monkeypatch)

    class RelayTransport(LocalTransport):
        def __init__(self) -> None:
            super().__init__(30)
            self.relay: DiagnosticRelay | None = None
            self.closed_after_job: bool = False

        @override
        def start(
            self,
            policy: seat_policy.JobPolicy,
            command: list[str],
            agent_socket: Path,
            runtime: Path,
            env: Mapping[str, str],
            cancelled: Callable[[], bool],
        ) -> subprocess.Popen[bytes]:
            process = super().start(
                policy, command, agent_socket, runtime, env, cancelled
            )
            self.relay = DiagnosticRelay()
            os.kill(self.relay.process.pid, signal.SIGKILL)
            return process

        @override
        def check(self) -> None:
            if self.relay is not None:
                self.relay.check()

        @override
        def close(self) -> None:
            assert self.process is not None
            self.closed_after_job = self.process.returncode is not None
            if self.relay is not None:
                self.relay.close()

    transport = RelayTransport()
    hooks = AllowHooks()
    began = time.monotonic()
    with pytest.raises(OSError, match="diagnostic relay failed"):
        SeatSupervisor(transport, hooks).run(job, ["true"])
    assert time.monotonic() - began < 1
    assert transport.closed_after_job
    assert transport.relay is not None
    assert procs.stat(transport.relay.process.pid) is None
    assert transport.process is not None
    assert procs.stat(transport.process.pid) is None
    assert transport.runtime is not None
    assert not transport.runtime.exists()
    assert hooks.released == [False]

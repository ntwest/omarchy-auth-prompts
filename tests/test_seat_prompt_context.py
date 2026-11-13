"""Delegated cards and queue ownership use pinned context and fake desktop tools only."""

from __future__ import annotations

import json
import os
import signal
import time
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import askpass
import procs
import pytest
import seat_supervisor
import turns
from seat_context import PromptContext

if TYPE_CHECKING:
    from conftest import FakeSystem


def context() -> PromptContext:
    process = procs.stat(os.getpid())
    assert process is not None
    return PromptContext(
        "a" * 32,
        "b" * 32,
        process.pid,
        process.start,
        "Main",
        "Laptop",
        "ntw",
        "Basement",
        "Owner key",
        "Copy files",
        time.monotonic() + 60,
        1,
    )


def unlocked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    status = tmp_path / "status"
    status.write_text(json.dumps(dict.fromkeys(seat_supervisor.LOCK_FLAGS, False)))
    tool = tmp_path / "shell"
    tool.write_text(
        f'#!/bin/sh\nif [ "$1 $2" = "ssh-askpass-seat status" ]; then echo \'{{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}}\'; exit; fi\n[ "$1 $2" = "lock status" ] || exit 1\ncat "{status}"\n'
    )
    tool.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tool))
    return status


@pytest.mark.parametrize(
    "flag", ["locked", "requested", "pending", "sessionLocked", "secure"]
)
def test_lock_flags_cancel(
    flag: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = unlocked(monkeypatch, tmp_path)
    assert seat_supervisor.seat_unlocked()
    data: dict[str, bool] = dict.fromkeys(seat_supervisor.LOCK_FLAGS, False)
    data[flag] = True
    status.write_text(json.dumps(data))
    assert not seat_supervisor.seat_unlocked()


@pytest.mark.parametrize("value", ["{}", '{"locked": false}', "null", "garbage"])
def test_unknown_lock_fails_closed(
    value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = unlocked(monkeypatch, tmp_path)
    status.write_text(value)
    assert not seat_supervisor.seat_unlocked()


def test_missing_lock_tool_refuses() -> None:
    assert not seat_supervisor.seat_unlocked()


def test_turn_compatible_and_held_until_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    ctx = context()
    assert hooks.phase(ctx, "prepare")
    live = turns.TurnList().live()
    assert len(live) == 1
    entry = live[0]
    assert entry["v"] == 1
    assert entry["kind"] == "ssh"
    assert entry["pid"] == ctx.agent_pid
    assert entry["pid_start"] == ctx.agent_start
    for word in ("Laptop", "ntw@Basement", "Owner key", "Main", ctx.job_id, "Expires"):
        assert word in entry["label"]
    old = dict(entry)
    old.pop("seat_context")
    old_path = tmp_path / "old.json"
    old_path.write_text(json.dumps(old))
    assert turns.read_entry(old_path) is not None
    assert turns.has_turn(entry)
    for phase in ("confirm", "touch", "pin", "touch", "finish"):
        assert hooks.phase(ctx, phase)
        assert turns.TurnList().live()
    hooks.terminal(ctx, True)
    assert not turns.TurnList().live()


def test_queue_omits_optional_remote_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    details = "x" * 4096
    ctx = replace(context(), remote_details=details)
    assert hooks.phase(ctx, "prepare")
    entry = turns.TurnList().live()[0]
    assert details not in entry.get("seat_context", "")
    hooks.cancel()


@pytest.mark.parametrize("phase", ["prepare", "confirm", "touch", "pin", "finish"])
def test_cancel_in_every_phase_retains_turn_until_cleanup(
    phase: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    ctx = context()
    if phase != "prepare":
        assert hooks.phase(ctx, "prepare")
    hooks.bind(lambda: True)
    assert not hooks.phase(ctx, phase)
    if phase != "prepare":
        assert turns.TurnList().live()
    hooks.cancel()
    assert not turns.TurnList().live()


def test_queue_cancellation_and_expiry_behind_polkit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    ctx = context()
    tl = turns.TurnList()
    first = tl.register_polkit(
        os.getpid(),
        "Authorize",
        "Desktop",
        agent=(ctx.agent_pid, ctx.agent_start),
        token="polkit",
        limit=10,
    )
    tl.update_polkit(first["seq"], state="turn")
    hooks = seat_supervisor.SeatHooks()
    start = time.monotonic()
    assert not hooks.phase(replace(ctx, deadline=start + 0.15), "prepare")
    assert time.monotonic() - start < 0.8
    assert all(e["state"] != "active" for e in tl.live())
    hooks.cancel()
    assert len(tl.live()) == 1


def test_two_destinations_do_not_bleed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    first = context()
    second = replace(
        first,
        request_id="c" * 32,
        job_id="d" * 32,
        destination="Main",
        requester="Basement",
    )
    assert hooks.phase(first, "prepare")
    hooks.terminal(first, False)
    assert hooks.phase(second, "prepare")
    entry = turns.TurnList().live()[0]
    assert "ntw@Main" in entry["label"]
    assert "ntw@Basement" not in entry["label"]
    hooks.cancel()


def test_stale_agent_identity_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    assert not hooks.phase(replace(context(), agent_start=1), "prepare")
    assert not turns.TurnList().live()


def test_agent_modes_and_labels() -> None:
    ctx = context()
    assert askpass.seat_mode("anything", "none") == "touch"
    assert askpass.seat_mode("anything", "confirm") == "confirm"
    assert (
        askpass.seat_mode(
            "Enter PIN and confirm user presence for ED25519-SK key SHA256:x: ", ""
        )
        == "pin"
    )
    assert askpass.seat_mode("unexpected", "") is None
    for mode in ("confirm", "pin", "touch"):
        payload = askpass.payload(mode, "", askpass.seat_context(ctx))
        for word in ("Laptop", "Basement", "Owner key", "Main", ctx.job_id, "Expires"):
            assert word in payload


def test_invalid_context_never_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_SEAT_REQUEST", "garbage")
    assert askpass.main(["Enter PIN for ED25519-SK key x: "]) == 1
    assert askpass.main(["anything"]) == 1


def test_outer_card_uses_own_identity(
    fake: FakeSystem, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.process(701, "ssh", ppid=1)
    fake.process(702, "askpass", ppid=701)
    monkeypatch.setattr(os, "getpid", lambda: 702)
    turns.TurnList().register(
        "ssh", 701, "ntw@Laptop", "terminal", requesting_machine="Main"
    )
    ctx = askpass.context()
    assert ctx["label"] == "ntw@Laptop"
    assert ctx.get("requestingMachine") == "Main"


def test_outer_turn_has_separate_context_and_no_onward_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import seat_policy
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    policy = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@basement"], label="Copy files"
    )
    ctx = context()
    outer = seat_supervisor.OuterTurn(policy, ctx.agent_pid, ctx.agent_start)
    assert outer.admit(lambda: False)
    entry = turns.TurnList().live()[0]
    assert "ntw@Laptop" in entry["label"]
    assert "ntw@Basement" not in entry["label"]
    assert "seat_context" not in entry
    assert "outer_context" in entry
    assert "request_id" not in entry.get("outer_context", "")
    assert outer.context.requester == "Main"
    assert outer.context.destination == "Laptop"
    outer.close()
    assert not turns.TurnList().live()


def test_outer_stale_process_and_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import seat_policy
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    policy = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@basement"], label="Copy files"
    )
    ctx = context()
    stale = seat_supervisor.OuterTurn(policy, ctx.agent_pid, 1)
    assert not stale.admit(lambda: False)
    outer = seat_supervisor.OuterTurn(policy, ctx.agent_pid, ctx.agent_start)
    assert outer.admit(lambda: False)
    assert outer.interrupted(lambda: True)
    assert turns.TurnList().live()
    outer.close()
    assert not turns.TurnList().live()


def test_agent_owner_and_descendants_recognized_by_older_keyuse(
    fake: FakeSystem,
) -> None:
    import keyuse

    fake.process(700, "omarchy-seat-ag", start_ticks=123)
    fake.process(701, "ssh-sk-helper", start_ticks=124, ppid=700)
    entry = turns.TurnList().register("ssh", 700, "test", "Laptop", seat_context="{}")
    assert turns.TurnList().is_alive(entry)
    assert keyuse.ours(procs.scan(), [entry]) == frozenset({700, 701})


@pytest.mark.parametrize("phase", ["confirm", "touch", "pin", "finish"])
def test_lock_during_each_phase_latches_cancellation(
    phase: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    ctx = context()
    assert hooks.phase(ctx, "prepare")
    status.write_text("{}")
    assert not hooks.phase(ctx, phase)
    status.write_text(json.dumps(dict.fromkeys(seat_supervisor.LOCK_FLAGS, False)))
    assert hooks.interrupted()
    assert turns.TurnList().live()
    hooks.cancel()
    assert not turns.TurnList().live()


def test_actual_private_lookup_client(tmp_path: Path) -> None:
    import socket
    import subprocess

    from seat_context import ContextStore

    endpoint = tmp_path / "context"
    child_script = tmp_path / "askpass"
    child_script.write_text(
        "#!/usr/bin/python3 -I\nimport sys,os\n"
        f"sys.path[:0]=[{str(Path(askpass.__file__).parent)!r}, {str(Path(askpass.__file__).parent.parent / 'polkit-dialog')!r}]\n"
        "from seat_context import lookup_context\n"
        'ctx=lookup_context(os.environ["SSH_SEAT_REQUEST"],sys.argv[1])\n'
        'open(sys.argv[2],"w").write("missing" if ctx is None else ctx.label())\n'
    )
    child_script.chmod(0o700)
    output = tmp_path / "output"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(endpoint))
        endpoint.chmod(0o600)
        listener.listen()
        listener.settimeout(2)
        agent = subprocess.Popen(
            [
                "/usr/bin/python3",
                "-I",
                "-c",
                "import subprocess,sys; subprocess.run(sys.argv[1:],check=True)",
                str(child_script),
                str(endpoint),
                str(output),
            ],
            env={**os.environ, "SSH_SEAT_REQUEST": "b" * 32},
            start_new_session=True,
        )
        owner = seat_supervisor.OwnedProcess.record(agent)
        store = ContextStore(child_script)
        ctx = replace(context(), agent_pid=agent.pid, agent_start=owner.start)
        store.set(ctx)
        try:
            connection, _ = listener.accept()
            with connection:
                store.serve(connection)
            assert agent.wait(timeout=2) == 0
            assert output.read_text() == ctx.label()
        finally:
            if agent.returncode is None:
                owner.stop()


def test_long_context_notifications_keep_all_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import events

    stub = tmp_path / "notify"
    log = tmp_path / "notification"
    stub.write_text(
        f'#!/usr/bin/python3 -I\nimport sys,json\nopen({str(log)!r},"w").write(json.dumps(sys.argv))\nprint(1)\n'
    )
    stub.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(stub))
    ctx = replace(
        context(),
        requester="R" * 120,
        destination="D" * 120,
        key="K" * 120,
        seat="S" * 120,
    )
    label = ctx.label()
    assert len(label) > 400
    assert events.send("Queued SSH", label, body_max=2400) == 1
    for value in (
        ctx.requester,
        ctx.destination,
        ctx.key,
        ctx.seat,
        ctx.job_id,
        "Expires",
        ctx.description,
    ):
        assert value in log.read_text()
    events.event(
        "ssh-seat-failed",
        "SSH signing failed",
        label,
        ctx.requester,
        wait=True,
        context_max=1800,
    )
    for value in (
        ctx.requester,
        ctx.destination,
        ctx.key,
        ctx.seat,
        ctx.job_id,
        "Expires",
        ctx.description,
    ):
        assert value in log.read_text()


@pytest.mark.parametrize(
    ("phase", "cause"),
    [
        (phase, cause)
        for phase in ("prepare", "confirm", "touch", "pin", "finish")
        for cause in ("lock", "cancel", "expiry", "disconnect")
    ]
    + [("prepare", "remote")],
)
def test_supervisor_cancels_blocking_phases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, cause: str
) -> None:
    import threading

    from test_seat_supervisor import LocalTransport, prepare_tools

    job = prepare_tools(tmp_path, monkeypatch)
    status = unlocked(monkeypatch, tmp_path)
    shell = tmp_path / "shell"
    shell.write_text(
        f'#!/usr/bin/python3 -I\nimport sys,os,json\nif sys.argv[1:]==["lock","status"]: print(open({str(status)!r}).read())\nelif sys.argv[1:]==["ssh-askpass-seat","status"]: print(\'{{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}}\')\nelse:\n p=json.loads(sys.argv[4])\n if p.get("mode")=="approve-pin" and {phase!r}!="confirm" and os.fork()==0:\n  fd=os.open(os.devnull,os.O_RDWR);os.dup2(fd,1);os.dup2(fd,2)\n  with open(p["reply"],"w") as fifo: fifo.write("OK:1234\\n")\n  os._exit(0)\n print("ok")\n'
    )
    shell.chmod(0o700)
    askpass_path = Path(askpass.__file__).parent.parent / "bin/omarchy-ssh-askpass"
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS", str(askpass_path))
    reached = tmp_path / "reached"
    waiting = tmp_path / "waiting"
    disconnected = tmp_path / "disconnect"
    agent = tmp_path / "agent-stub"
    phases = {
        "prepare": ["prepare"],
        "confirm": ["prepare", "confirm"],
        "touch": ["prepare", "confirm", "pin", "touch"],
        "pin": ["prepare", "confirm", "pin"],
        "finish": ["prepare", "confirm", "pin", "touch", "finish"],
    }[phase]
    agent.write_text(
        "#!/usr/bin/python3 -I\nimport os,socket,sys,time,json,struct,subprocess\n"
        's=socket.socket(socket.AF_UNIX);s.bind(sys.argv[sys.argv.index("-a")+1]);s.listen()\n'
        'channel=socket.socket(fileno=int(sys.argv[-1].split("=")[1]))\n'
        'start=open("/proc/self/stat").read().rsplit(")",1)[1].split()[19]\n'
        'def exact(n):\n data=b""\n while len(data)<n: data+=channel.recv(n-len(data))\n return data\n'
        f'context={{"user_hex":"6e7477","key":{job.key.fingerprint!r},"hosts":{[job.requester.fingerprint, job.destinations[0].host.fingerprint]!r}}}\n'
        f"for phase in {phases!r}:\n"
        f' if phase=={phase!r}: open({str(reached)!r},"w").write(str(os.getpid()))\n'
        ' raw=json.dumps({"v":1,"job":"'
        + "a" * 32
        + '","request":"'
        + "b" * 32
        + '","agent_pid":os.getpid(),"agent_start":start,"phase":phase,"context":context},separators=(",",":")).encode()\n'
        ' channel.sendall(struct.pack(">I",len(raw))+raw);exact(struct.unpack(">I",exact(4))[0])\n'
        f' if phase in ("confirm","pin") and phase!={phase!r}: subprocess.run([os.environ["SSH_ASKPASS"],"Enter PIN and confirm user presence for ED25519-SK key SHA256:abc: "],env={{**os.environ,"SSH_SEAT_REQUEST":{"b" * 32!r},"SSH_ASKPASS_PROMPT":"confirm" if phase=="confirm" else ""}},stdout=subprocess.DEVNULL)\n'
        + (
            f'subprocess.Popen([os.environ["SSH_ASKPASS"],"Enter PIN and confirm user presence for ED25519-SK key SHA256:abc: "],env={{**os.environ,"SSH_SEAT_REQUEST":{"b" * 32!r},"SSH_ASKPASS_PROMPT":{ ({"confirm": "confirm", "touch": "none", "pin": ""}.get(phase, ""))!r}}})\n'
            if phase in ("confirm", "touch", "pin")
            else ""
        )
        + f"while not os.path.exists({str(disconnected)!r}): time.sleep(0.01)\nchannel.close();time.sleep(30)\n"
    )
    hooks = seat_supervisor.SeatHooks()
    transport = LocalTransport(0.5 if cause == "remote" else 30)
    supervisor = seat_supervisor.SeatSupervisor(transport, hooks)
    tl = turns.TurnList()
    if phase == "prepare":
        me = context()
        first = tl.register_polkit(
            os.getpid(),
            "Authorize",
            "Desktop",
            agent=(me.agent_pid, me.agent_start),
            token="first",
            limit=20,
        )
        tl.update_polkit(first["seq"], state="turn")

    if phase == "prepare":
        import notices

        line = notices.gate_line

        def record_wait(label: str, verdict: turns.Verdict) -> str:
            waiting.touch()
            return line(label, verdict)

        monkeypatch.setattr(notices, "gate_line", record_wait)

    triggered_at: list[float] = []

    def trigger() -> None:
        target = waiting if phase == "prepare" else reached
        until = time.monotonic() + 3
        while not target.exists() and time.monotonic() < until:
            time.sleep(0.005)
        time.sleep(0.1)
        triggered_at.append(time.monotonic())
        if cause == "lock":
            status.write_text("{}")
        elif cause == "cancel":
            supervisor.cancel()
        elif cause == "disconnect":
            if phase == "prepare":
                # The agent is awaiting admission: close its callback from a signal handler.
                pid = int(reached.read_text())
                os.kill(pid, signal.SIGTERM)
            else:
                disconnected.touch()

    triggering = threading.Thread(target=trigger)
    triggering.start()
    began = time.monotonic()
    if cause == "expiry":
        # Fixture creation completes before this clock starts. The later expiry
        # still exercises cancellation while the selected hook phase is blocked.
        # Allow enough bounded time for the private agent and its helper to
        # reach that phase when the test host is busy.
        job = replace(job, deadline=began + 5)
    try:
        try:
            assert supervisor.run(job, ["true"]) == 124
        except RuntimeError:
            if cause != "disconnect":
                raise
    finally:
        triggering.join(timeout=4)
    assert reached.exists()
    assert not triggering.is_alive()
    assert len(triggered_at) == 1
    finished = time.monotonic()
    if cause == "expiry":
        # Expiry is the cancellation trigger. Completion cannot precede it, and
        # cleanup has the same two-second bound as the other cancellation paths.
        assert finished >= job.deadline
        assert finished - job.deadline < 2
    else:
        # Measure cancellation after its trigger, separately from agent startup.
        timing_start = (
            triggered_at[0] if cause in {"lock", "cancel", "disconnect"} else began
        )
        assert finished - timing_start < 2
    assert not [entry for entry in tl.live() if entry["kind"] == "ssh"]
    assert transport.runtime is not None
    assert not transport.runtime.exists()
    assert not list((tl.root / "ssh-askpass").glob("r.*"))


def test_cleanup_unlinks_only_own_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from seat_context import delegated_identity, reply_fifo

    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    ctx = context()
    assert hooks.phase(ctx, "prepare")
    own = reply_fifo(delegated_identity(ctx))
    other = reply_fifo("other request")
    own.parent.mkdir(mode=0o700)
    os.mkfifo(own, 0o600)
    os.mkfifo(other, 0o600)
    hooks.cancel()
    assert not own.exists()
    assert other.exists()


def test_hung_wait_notification_cannot_extend_job_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlocked(monkeypatch, tmp_path)
    notify = tmp_path / "notify"
    notify.write_text("#!/usr/bin/python3 -I\nimport time\ntime.sleep(30)\n")
    notify.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(notify))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.001")
    tl = turns.TurnList()
    ctx = context()
    first = tl.register_polkit(
        os.getpid(),
        "Authorize",
        "Desktop",
        agent=(ctx.agent_pid, ctx.agent_start),
        token="first",
        limit=20,
    )
    tl.update_polkit(first["seq"], state="turn")
    hooks = seat_supervisor.SeatHooks()
    started = time.monotonic()
    assert not hooks.phase(replace(ctx, deadline=started + 0.25), "prepare")
    hooks.cancel()
    assert time.monotonic() - started < 0.9


@pytest.mark.parametrize(
    "response",
    [
        "{}",
        "ok",
        '{"version":2,"completeContext":true,"requestCleanup":true}',
        '{"version":1,"completeContext":true,"requestCleanup":true}',
        '{"version":true,"completeContext":true,"requestCleanup":true}',
        '{"version":2,"completeContext":1,"requestCleanup":true}',
    ],
)
def test_old_or_unknown_prompt_ui_denies_before_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: str
) -> None:
    import seat_policy
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    shell = tmp_path / "shell"
    shell.write_text(
        f'#!/usr/bin/python3 -I\nimport sys\nprint({response!r} if sys.argv[1]=="ssh-askpass-seat" else \'{{"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}}\')\n'
    )
    hooks = seat_supervisor.SeatHooks()
    assert not hooks.phase(context(), "prepare")
    policy = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@main"], label="test"
    )
    ctx = context()
    assert not seat_supervisor.OuterTurn(policy, ctx.agent_pid, ctx.agent_start).admit(
        lambda: False
    )
    assert not turns.TurnList().live()


def test_duplicate_or_integer_lock_flags_refuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = unlocked(monkeypatch, tmp_path)
    status.write_text(
        '{"locked":true,"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}'
    )
    assert not seat_supervisor.seat_unlocked()
    status.write_text(
        '{"locked":0,"requested":false,"pending":false,"sessionLocked":false,"secure":false}'
    )
    assert not seat_supervisor.seat_unlocked()


def test_old_readers_retain_dead_agent_until_supervisor_cleanup(
    fake: FakeSystem,
) -> None:
    import keyuse

    fake.process(700, "omarchy-seat-ag", start_ticks=123)
    fake.process(701, "supervisor", start_ticks=124)
    tl = turns.TurnList()
    entry = tl.register(
        "ssh",
        700,
        "labelled request",
        "Laptop",
        seat_context="{}",
        cleanup_owner=(701, 124),
    )
    assert tl.update(entry["seq"], state="active")
    fake.process(700, "omarchy-seat-ag", start_ticks=123, state="Z")
    retained = tl.live()
    assert len(retained) == 1
    assert turns.has_turn(retained[0])
    assert 701 in keyuse.ours(procs.scan(), retained)
    tl.remove(entry["seq"])
    assert not tl.live()


@pytest.mark.parametrize("status", [0, 7])
def test_real_hooks_preserve_remote_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    from test_seat_supervisor import LocalTransport, prepare_tools

    policy = prepare_tools(tmp_path, monkeypatch)
    unlocked(monkeypatch, tmp_path)
    # Completion during the lock query must not be selected as external cancellation.
    shell = tmp_path / "shell"
    shell.write_text(shell.read_text().replace('cat "', 'sleep 0.12\ncat "'))
    transport = LocalTransport(0.05, exit_code=status)
    assert (
        seat_supervisor.SeatSupervisor(transport, seat_supervisor.SeatHooks()).run(
            policy, ["true"]
        )
        == status
    )
    assert not turns.TurnList().live()
    assert transport.process is not None
    assert transport.process.returncode == status


def test_pin_handoff_cancel_targets_only_exact_live_turn(fake: FakeSystem) -> None:
    fake.process(701, "seat-agent", start_ticks=111)
    fake.process(702, "seat-agent", start_ticks=222)
    ctx = PromptContext(
        "a" * 32,
        "b" * 32,
        701,
        111,
        "Main",
        "Laptop",
        "ntw",
        "Basement",
        "Owner key",
        "Copy files",
        time.monotonic() + 60,
        1,
    )
    tl = turns.TurnList()
    own = tl.register(
        "ssh", 701, ctx.label(), "Laptop", seat_context="{}", expected_start=111
    )
    other = tl.register(
        "ssh", 702, "other job", "Basement", seat_context="{}", expected_start=222
    )
    assert tl.update(own["seq"], state="active")
    payload = json.loads(askpass.payload("pin", "", askpass.seat_context(ctx)))
    assert payload["cancelSeq"] == str(own["seq"])
    assert payload["cancelStart"] == "111"
    assert not tl.request_cancel(own["seq"], 112)
    assert not tl.request_cancel(other["seq"], 111)
    assert not any(entry.get("cancel_requested") for entry in tl.live())
    assert tl.request_cancel(own["seq"], 111)
    remaining = tl.get(other["seq"])
    assert remaining is not None
    assert not remaining.get("cancel_requested")
    tl.remove(own["seq"])
    assert not tl.request_cancel(own["seq"], 111)
    assert [entry["seq"] for entry in tl.live()] == [other["seq"]]


@pytest.mark.parametrize("outer", [False, True])
@pytest.mark.parametrize("combined", [False, True])
@pytest.mark.parametrize("cause", ["cancel", "expiry"])
def test_full_status_sink_does_not_hold_queue(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    outer: bool,
    combined: bool,
    cause: str,
) -> None:
    import subprocess

    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    roster(tmp_path)
    me = context()
    queue = turns.TurnList()
    holder = queue.register_polkit(
        os.getpid(),
        "Authorize",
        "Desktop",
        agent=(me.agent_pid, me.agent_start),
        token="holder",
        limit=20,
    )
    assert queue.update_polkit(holder["seq"], state="turn")
    result = tmp_path / "result"
    status_attempt = tmp_path / "status-attempt"
    relay_pid = tmp_path / "relay-pid"
    expiry = tmp_path / "expiry"
    library = Path(seat_supervisor.__file__).parent
    runner = (
        "import os,sys,time,signal\n"
        f"sys.path[:0]={[str(library), str(library.parent / 'polkit-dialog')]!r}\n"
        "from pathlib import Path\nimport seat_supervisor,seat_policy,seat_context,procs,waiting\n"
        f"expiry=Path({str(expiry)!r})\nactual_monotonic=time.monotonic\ndef monotonic():\n return actual_monotonic() + (60 if expiry.exists() else 0)\ntime.monotonic=monotonic\n"
        "original=waiting.DiagnosticRelay\nclass RecordedRelay(original):\n def __init__(self):\n  super().__init__()\n"
        f"  Path({str(relay_pid)!r}).write_text(str(self.process.pid))\n"
        "waiting.DiagnosticRelay=RecordedRelay\nline=waiting.notices.gate_line\ndef status(*args):\n"
        f" Path({str(status_attempt)!r}).touch()\n return line(*args)\nwaiting.notices.gate_line=status\n"
        "cancelled=False\ndef cancel(*args):\n global cancelled\n cancelled=True\n"
        "signal.signal(signal.SIGTERM,cancel)\n"
        f"job=seat_policy.make_policy(seat_policy.load_roster(Path({str(tmp_path / 'roster.json')!r})),'laptop',['ntw@main'],label='blocked status',ttl='30s')\n"
        "me=procs.stat(os.getpid());assert me is not None\n"
        + (
            "owner=seat_supervisor.OuterTurn(job,me.pid,me.start)\nallowed=owner.admit(lambda:cancelled)\nowner.close()\n"
            if outer
            else "owner=seat_supervisor.SeatHooks();owner.bind(lambda:cancelled)\nctx=seat_context.PromptContext(job.job_id,'b'*32,me.pid,me.start,'Main','Laptop','ntw','Basement','Key','blocked status',job.deadline,1)\nallowed=owner.phase(ctx,'prepare')\nowner.cancel()\n"
        )
        + f"Path({str(result)!r}).write_text(str(allowed))\n"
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
        stderr=write_fd,
        stdout=write_fd if combined else subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        until = time.monotonic() + 1
        while not status_attempt.exists() and time.monotonic() < until:
            time.sleep(0.01)
        assert status_attempt.exists()
        assert len(queue.live()) == 2
        if cause == "cancel":
            child.terminate()
        else:
            expiry.touch()
        assert child.wait(timeout=2) == 0
        assert result.read_text() == "False"
        assert procs.stat(int(relay_pid.read_text())) is None
        assert os.get_blocking(write_fd)
        assert [entry["seq"] for entry in queue.live()] == [holder["seq"]]
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=2)
        os.close(read_fd)
        os.close(write_fd)


def test_two_live_jobs_keep_context_and_prompt_ownership_during_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import select
    import socket
    import subprocess
    import threading

    import notices
    import seat_policy
    from seat_context import ContextStore, delegated_identity, reply_fifo
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    policy1 = seat_policy.make_policy(
        roster(tmp_path), "laptop", ["ntw@basement"], label="first copy"
    )
    policy2 = seat_policy.make_policy(
        roster(tmp_path), "basement", ["ntw@main"], label="second copy"
    )
    ask = tmp_path / "owned-askpass"
    library = Path(seat_supervisor.__file__).parent
    ask.write_text(
        "#!/usr/bin/python3 -I\nimport os,sys\n"
        f"sys.path[:0]={[str(library), str(library.parent / 'polkit-dialog')]!r}\n"
        "from seat_context import lookup_context\n"
        'ctx=lookup_context(os.environ["SSH_SEAT_REQUEST"],sys.argv[1]);assert ctx is not None\n'
        "print(ctx.label(),flush=True)\n"
    )
    ask.chmod(0o700)
    # Each live agent starts its own direct askpass child; stores check SO_PEERCRED,
    # parent PID/start, executable and request ID through the real lookup protocol.
    agent_code = "import sys,subprocess\nfor line in sys.stdin:\n subprocess.run(sys.argv[1:],check=True)\n"
    agents: list[seat_supervisor.OwnedProcess] = []
    listeners: list[socket.socket] = []
    sessions: list[seat_supervisor.HookSession] = []
    contexts: list[PromptContext] = []
    worker: threading.Thread | None = None
    replies: list[bytes | None] = []
    queued = threading.Event()
    started = threading.Barrier(2)
    original_line = notices.gate_line
    cards = tmp_path / "cards"
    cards.write_text("{}")
    shell = tmp_path / "shell"
    shell.write_text(
        "#!/usr/bin/python3 -I\nimport sys,json\n"
        f"path={str(cards)!r}\n"
        'if sys.argv[1:]==["lock","status"]: print(json.dumps(dict(locked=False,requested=False,pending=False,sessionLocked=False,secure=False)))\n'
        'elif sys.argv[1:]==["ssh-askpass-seat","status"]: print(json.dumps(dict(version=3,completeContext=True,requestCleanup=True,combinedApproval=True),separators=(",",":")))\n'
        'else:\n payload=json.loads(sys.argv[-1]);cards=json.load(open(path));cards.pop(payload["requestKey"],None);open(path,"w").write(json.dumps(cards));print("ok")\n'
    )

    check = subprocess.run(
        [str(shell), "lock", "status"], capture_output=True, text=True, check=False
    )
    assert check.returncode == 0, check.stderr
    assert seat_supervisor.seat_unlocked()
    # This test verifies queue handoff and peer-credential ownership. It probes the
    # fake IPC once above, then keeps scheduler delay from consuming the real 0.2s
    # IPC deadline between each independent callback.
    monkeypatch.setattr(seat_supervisor, "seat_unlocked", lambda: True)
    monkeypatch.setattr(seat_supervisor, "prompt_ui_ready", lambda: True)

    def queued_line(label: str, verdict: turns.Verdict) -> str:
        if policy2.job_id in label:
            queued.set()
        return original_line(label, verdict)

    monkeypatch.setattr(notices, "gate_line", queued_line)
    try:
        for index, policy in enumerate((policy1, policy2)):
            request = ("b" if index == 0 else "c") * 32
            listener = socket.socket(socket.AF_UNIX)
            endpoint = tmp_path / f"context-{index}"
            listener.bind(str(endpoint))
            endpoint.chmod(0o600)
            listener.listen()
            listener.settimeout(2)
            listeners.append(listener)
            process = subprocess.Popen(
                ["/usr/bin/python3", "-I", "-c", agent_code, str(ask), str(endpoint)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={**os.environ, "SSH_SEAT_REQUEST": request},
                start_new_session=True,
            )
            owner = seat_supervisor.OwnedProcess.record(process)
            agents.append(owner)
            store = ContextStore(ask)
            hooks = seat_supervisor.SeatHooks()
            session = seat_supervisor.HookSession(
                policy, process.pid, owner.start, store, hooks
            )
            sessions.append(session)
            pin = policy.destinations[0]
            contexts.append(
                PromptContext(
                    policy.job_id,
                    request,
                    process.pid,
                    owner.start,
                    policy.seat.name,
                    policy.requester.name,
                    pin.user,
                    pin.host.name,
                    policy.key.label,
                    policy.description,
                    policy.deadline,
                    policy.signatures,
                )
            )

        def event(index: int, phase: str) -> bytes:
            ctx = contexts[index]
            job = (policy1, policy2)[index]
            return seat_supervisor.AgentEvent(
                "a" * 32,
                ctx.request_id,
                ctx.agent_pid,
                ctx.agent_start,
                phase,
                "6e7477",
                job.key.fingerprint,
                (job.requester.fingerprint, job.destinations[0].host.fingerprint),
            ).encode()

        assert b'"allow"' in (sessions[0].receive(event(0, "prepare")) or b"")
        assert b'"allow"' in (sessions[0].receive(event(0, "confirm")) or b"")
        first_fifo = reply_fifo(delegated_identity(contexts[0]))
        first_fifo.parent.mkdir(mode=0o700, exist_ok=True)
        os.mkfifo(first_fifo, 0o600)

        def prepare_second() -> None:
            started.wait(timeout=2)
            replies.append(sessions[1].receive(event(1, "prepare")))

        worker = threading.Thread(target=prepare_second)
        worker.start()
        started.wait(timeout=2)
        assert queued.wait(timeout=2), (
            "second job must reach the live queue wait callback"
        )
        assert worker.is_alive()
        assert replies == []
        entries = turns.TurnList().live()
        assert len(entries) == 2
        assert turns.has_turn(entries[0])
        assert not turns.has_turn(entries[1])
        for entry, ctx in zip(entries, contexts, strict=True):
            assert entry["label"] == ctx.label()
            assert entry["pid"] == ctx.agent_pid
            assert ctx.request_id in entry.get("seat_context", "")
        assert contexts[0].agent_pid != contexts[1].agent_pid
        assert contexts[0].job_id != contexts[1].job_id
        assert contexts[0].destination != contexts[1].destination

        def lookup(index: int) -> None:
            child = agents[index].process
            assert child.stdin is not None
            assert child.stdout is not None
            child.stdin.write(b"lookup\n")
            child.stdin.flush()
            connection, _ = listeners[index].accept()
            with connection:
                sessions[index].store.serve(connection)
            # Read the exact multi-line label, including its terminating newline.
            expected = (contexts[index].label() + "\n").encode()
            output = bytearray()
            deadline = time.monotonic() + 2
            while len(output) < len(expected):
                assert time.monotonic() < deadline, (
                    "owned askpass did not return its context"
                )
                if select.select([child.stdout], [], [], 0.02)[0]:
                    chunk = os.read(child.stdout.fileno(), len(expected) - len(output))
                    assert chunk, "owned askpass disconnected"
                    output.extend(chunk)
            assert output == expected

        lookup(0)
        lookup(1)
        survivor_entry = entries[1]
        card_ids = [
            reply_fifo(delegated_identity(ctx)).name.removeprefix("r.")
            for ctx in contexts
        ]
        cards.write_text(
            json.dumps(
                {
                    identity: ctx.label()
                    for identity, ctx in zip(card_ids, contexts, strict=True)
                }
            )
        )
        # The first prompt's owner is stopped before releasing its queued turn.
        agents[0].stop()
        sessions[0].close()
        worker.join(timeout=2)
        assert not worker.is_alive()
        assert len(replies) == 1
        assert b'"allow"' in (replies[0] or b"")
        assert not first_fifo.exists()
        assert json.loads(cards.read_text()) == {card_ids[1]: contexts[1].label()}
        remaining = turns.TurnList().live()
        assert len(remaining) == 1
        assert remaining[0]["seq"] == survivor_entry["seq"]
        assert remaining[0]["label"] == contexts[1].label()
        assert turns.has_turn(remaining[0])
        assert not agents[1].exited()
        lookup(1)
        assert b'"allow"' in (sessions[1].receive(event(1, "confirm")) or b"")
        second_fifo = reply_fifo(delegated_identity(contexts[1]))
        os.mkfifo(second_fifo, 0o600)
        sessions[0].close()
        assert second_fifo.exists()
        assert json.loads(cards.read_text()) == {card_ids[1]: contexts[1].label()}
        assert turns.TurnList().get(survivor_entry["seq"]) == remaining[0]
        lookup(1)
    finally:
        for owner in agents:
            if owner.process.returncode is None:
                owner.stop()
            for stream in (
                owner.process.stdin,
                owner.process.stdout,
                owner.process.stderr,
            ):
                if stream is not None:
                    stream.close()
        for session in sessions:
            session.close()
        if worker is not None:
            worker.join(timeout=2)
        for listener in listeners:
            listener.close()
    assert not turns.TurnList().live()

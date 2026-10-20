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
    return PromptContext("a" * 32, "b" * 32, process.pid, process.start, "Main", "Laptop", "ntw", "Basement", "Owner key", "Copy files", time.monotonic() + 60, 1)


def unlocked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    status = tmp_path / "status"
    status.write_text(json.dumps(dict.fromkeys(seat_supervisor.LOCK_FLAGS, False)))
    tool = tmp_path / "shell"
    tool.write_text(f'#!/bin/sh\nif [ "$1 $2" = "ssh-askpass-seat status" ]; then echo \'{{"version":2,"completeContext":true,"requestCleanup":true}}\'; exit; fi\n[ "$1 $2" = "lock status" ] || exit 1\ncat "{status}"\n')
    tool.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tool))
    return status


@pytest.mark.parametrize("flag", ["locked", "requested", "pending", "sessionLocked", "secure"])
def test_lock_flags_cancel(flag: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    status = unlocked(monkeypatch, tmp_path)
    assert seat_supervisor.seat_unlocked()
    data: dict[str, bool] = dict.fromkeys(seat_supervisor.LOCK_FLAGS, False)
    data[flag] = True
    status.write_text(json.dumps(data))
    assert not seat_supervisor.seat_unlocked()


@pytest.mark.parametrize("value", ['{}', '{"locked": false}', 'null', 'garbage'])
def test_unknown_lock_fails_closed(value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    status = unlocked(monkeypatch, tmp_path)
    status.write_text(value)
    assert not seat_supervisor.seat_unlocked()


def test_missing_lock_tool_refuses() -> None:
    assert not seat_supervisor.seat_unlocked()


def test_turn_compatible_and_held_until_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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


@pytest.mark.parametrize("phase", ["prepare", "confirm", "touch", "pin", "finish"])
def test_cancel_in_every_phase_retains_turn_until_cleanup(phase: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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


def test_queue_cancellation_and_expiry_behind_polkit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unlocked(monkeypatch, tmp_path)
    ctx = context()
    tl = turns.TurnList()
    first = tl.register_polkit(os.getpid(), "Authorize", "Desktop", agent=(ctx.agent_pid, ctx.agent_start), token="polkit", limit=10)
    tl.update_polkit(first["seq"], state="turn")
    hooks = seat_supervisor.SeatHooks()
    start = time.monotonic()
    assert not hooks.phase(replace(ctx, deadline=start + 0.15), "prepare")
    assert time.monotonic() - start < 0.8
    assert all(e["state"] != "active" for e in tl.live())
    hooks.cancel()
    assert len(tl.live()) == 1


def test_two_destinations_do_not_bleed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    first = context()
    second = replace(first, request_id="c" * 32, job_id="d" * 32, destination="Main", requester="Basement")
    assert hooks.phase(first, "prepare")
    hooks.terminal(first, False)
    assert hooks.phase(second, "prepare")
    entry = turns.TurnList().live()[0]
    assert "ntw@Main" in entry["label"]
    assert "ntw@Basement" not in entry["label"]
    hooks.cancel()


def test_stale_agent_identity_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    assert not hooks.phase(replace(context(), agent_start=1), "prepare")
    assert not turns.TurnList().live()


def test_agent_modes_and_labels() -> None:
    ctx = context()
    assert askpass.seat_mode("anything", "none") == "touch"
    assert askpass.seat_mode("anything", "confirm") == "confirm"
    assert askpass.seat_mode("Enter PIN and confirm user presence for ED25519-SK key SHA256:x: ", "") == "pin"
    assert askpass.seat_mode("unexpected", "") is None
    for mode in ("confirm", "pin", "touch"):
        payload = askpass.payload(mode, "", askpass.seat_context(ctx))
        for word in ("Laptop", "Basement", "Owner key", "Main", ctx.job_id, "Expires"):
            assert word in payload


def test_invalid_context_never_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_SEAT_REQUEST", "garbage")
    assert askpass.main(["Enter PIN for ED25519-SK key x: "]) == 1
    assert askpass.main(["anything"]) == 1


def test_outer_card_uses_own_identity(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    fake.process(701, "ssh", ppid=1)
    fake.process(702, "askpass", ppid=701)
    monkeypatch.setattr(os, "getpid", lambda: 702)
    turns.TurnList().register("ssh", 701, "ntw@Laptop", "terminal", requesting_machine="Main")
    ctx = askpass.context()
    assert ctx["label"] == "ntw@Laptop"
    assert ctx.get("requestingMachine") == "Main"


def test_outer_turn_has_separate_context_and_no_onward_label(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import seat_policy
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    policy = seat_policy.make_policy(roster(tmp_path), "laptop", ["ntw@basement"], label="Copy files")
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


def test_outer_stale_process_and_cancellation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import seat_policy
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    policy = seat_policy.make_policy(roster(tmp_path), "laptop", ["ntw@basement"], label="Copy files")
    ctx = context()
    stale = seat_supervisor.OuterTurn(policy, ctx.agent_pid, 1)
    assert not stale.admit(lambda: False)
    outer = seat_supervisor.OuterTurn(policy, ctx.agent_pid, ctx.agent_start)
    assert outer.admit(lambda: False)
    assert outer.interrupted(lambda: True)
    assert turns.TurnList().live()
    outer.close()
    assert not turns.TurnList().live()


def test_agent_owner_and_descendants_recognized_by_older_keyuse(fake: FakeSystem) -> None:
    import keyuse

    fake.process(700, "omarchy-seat-ag", start_ticks=123)
    fake.process(701, "ssh-sk-helper", start_ticks=124, ppid=700)
    entry = turns.TurnList().register("ssh", 700, "test", "Laptop", seat_context="{}")
    assert turns.TurnList().is_alive(entry)
    assert keyuse.ours(procs.scan(), [entry]) == frozenset({700, 701})


@pytest.mark.parametrize("phase", ["confirm", "touch", "pin", "finish"])
def test_lock_during_each_phase_latches_cancellation(phase: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    status = unlocked(monkeypatch, tmp_path)
    hooks = seat_supervisor.SeatHooks()
    ctx = context()
    assert hooks.phase(ctx, "prepare")
    status.write_text('{}')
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
        '#!/usr/bin/python3 -I\nimport sys,os\n'
        f'sys.path[:0]=[{str(Path(askpass.__file__).parent)!r}, {str(Path(askpass.__file__).parent.parent / "polkit-dialog")!r}]\n'
        'from seat_context import lookup_context\n'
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
        agent = subprocess.Popen(['/usr/bin/python3', '-I', '-c', 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True)', str(child_script), str(endpoint), str(output)], env={**os.environ, "SSH_SEAT_REQUEST": "b" * 32}, start_new_session=True)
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


def test_long_context_notifications_keep_all_fields(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import events

    stub = tmp_path / "notify"
    log = tmp_path / "notification"
    stub.write_text(f'#!/usr/bin/python3 -I\nimport sys,json\nopen({str(log)!r},"w").write(json.dumps(sys.argv))\nprint(1)\n')
    stub.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(stub))
    ctx = replace(context(), requester="R" * 120, destination="D" * 120, key="K" * 120, seat="S" * 120)
    label = ctx.label()
    assert len(label) > 400
    assert events.send("Queued SSH", label, body_max=2400) == 1
    for value in (ctx.requester, ctx.destination, ctx.key, ctx.seat, ctx.job_id, "Expires", ctx.description):
        assert value in log.read_text()
    events.event("ssh-seat-failed", "SSH signing failed", label, ctx.requester, wait=True, context_max=1800)
    for value in (ctx.requester, ctx.destination, ctx.key, ctx.seat, ctx.job_id, "Expires", ctx.description):
        assert value in log.read_text()


@pytest.mark.parametrize(("phase", "cause"), [
    (phase, cause)
    for phase in ("prepare", "confirm", "touch", "pin", "finish")
    for cause in ("lock", "cancel", "expiry", "disconnect")
] + [("prepare", "remote")])
def test_supervisor_cancels_blocking_phases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, cause: str) -> None:
    import threading

    from test_seat_supervisor import LocalTransport, prepare_tools

    job = prepare_tools(tmp_path, monkeypatch)
    if cause == "expiry":
        job = replace(job, deadline=time.monotonic() + 0.6)
    status = unlocked(monkeypatch, tmp_path)
    shell = tmp_path / "shell"
    shell.write_text(f'#!/usr/bin/python3 -I\nimport sys\nif sys.argv[1:]==["lock","status"]: print(open({str(status)!r}).read())\nelif sys.argv[1:]==["ssh-askpass-seat","status"]: print(\'{{"version":2,"completeContext":true,"requestCleanup":true}}\')\nelse: print("ok")\n')
    shell.chmod(0o700)
    askpass_path = Path(askpass.__file__).parent.parent / "bin/omarchy-ssh-askpass"
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_ASKPASS", str(askpass_path))
    reached = tmp_path / "reached"
    disconnected = tmp_path / "disconnect"
    agent = tmp_path / "agent-stub"
    phases = {"prepare": ["prepare"], "confirm": ["prepare", "confirm"], "touch": ["prepare", "confirm", "touch"], "pin": ["prepare", "confirm", "touch", "pin"], "finish": ["prepare", "confirm", "touch", "finish"]}[phase]
    agent.write_text(
        '#!/usr/bin/python3 -I\nimport os,socket,sys,time,json,struct,subprocess\n'
        's=socket.socket(socket.AF_UNIX);s.bind(sys.argv[sys.argv.index("-a")+1]);s.listen()\n'
        'channel=socket.socket(fileno=int(sys.argv[-1].split("=")[1]))\n'
        'start=open("/proc/self/stat").read().rsplit(")",1)[1].split()[19]\n'
        'def exact(n):\n data=b""\n while len(data)<n: data+=channel.recv(n-len(data))\n return data\n'
        f'context={{"user_hex":"6e7477","key":{job.key.fingerprint!r},"hosts":{[job.requester.fingerprint, job.destinations[0].host.fingerprint]!r}}}\n'
        f'for phase in {phases!r}:\n'
        f' if phase=={phase!r}: open({str(reached)!r},"w").write(str(os.getpid()))\n'
        ' raw=json.dumps({"v":1,"job":"' + 'a' * 32 + '","request":"' + 'b' * 32 + '","agent_pid":os.getpid(),"agent_start":start,"phase":phase,"context":context},separators=(",",":")).encode()\n'
        ' channel.sendall(struct.pack(">I",len(raw))+raw);exact(struct.unpack(">I",exact(4))[0])\n'
        + (f'subprocess.Popen([os.environ["SSH_ASKPASS"],"Enter PIN and confirm user presence for ED25519-SK key SHA256:abc: "],env={{**os.environ,"SSH_SEAT_REQUEST":{"b" * 32!r},"SSH_ASKPASS_PROMPT":{({"confirm": "confirm", "touch": "none", "pin": ""}.get(phase, ""))!r}}})\n' if phase in ("confirm", "touch", "pin") else '')
        + f'while not os.path.exists({str(disconnected)!r}): time.sleep(0.01)\nchannel.close();time.sleep(30)\n'
    )
    hooks = seat_supervisor.SeatHooks()
    transport = LocalTransport(0.5 if cause == "remote" else 30)
    supervisor = seat_supervisor.SeatSupervisor(transport, hooks)
    tl = turns.TurnList()
    if phase == "prepare":
        me = context()
        first = tl.register_polkit(os.getpid(), "Authorize", "Desktop", agent=(me.agent_pid, me.agent_start), token="first", limit=20)
        tl.update_polkit(first["seq"], state="turn")

    def trigger() -> None:
        until = time.monotonic() + 3
        while not reached.exists() and time.monotonic() < until:
            time.sleep(0.005)
        time.sleep(0.1)
        if cause == "lock":
            status.write_text('{}')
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
    try:
        try:
            assert supervisor.run(job, ["true"]) == 124
        except RuntimeError:
            if cause != "disconnect":
                raise
    finally:
        triggering.join(timeout=4)
    assert reached.exists()
    assert time.monotonic() - began < 2
    assert not [entry for entry in tl.live() if entry["kind"] == "ssh"]
    assert transport.runtime is not None
    assert not transport.runtime.exists()
    assert not list((tl.root / "ssh-askpass").glob("r.*"))


def test_cleanup_unlinks_only_own_fifo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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


def test_hung_wait_notification_cannot_extend_job_expiry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unlocked(monkeypatch, tmp_path)
    notify = tmp_path / "notify"
    notify.write_text('#!/usr/bin/python3 -I\nimport time\ntime.sleep(30)\n')
    notify.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(notify))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.001")
    tl = turns.TurnList()
    ctx = context()
    first = tl.register_polkit(os.getpid(), "Authorize", "Desktop", agent=(ctx.agent_pid, ctx.agent_start), token="first", limit=20)
    tl.update_polkit(first["seq"], state="turn")
    hooks = seat_supervisor.SeatHooks()
    started = time.monotonic()
    assert not hooks.phase(replace(ctx, deadline=started + 0.25), "prepare")
    hooks.cancel()
    assert time.monotonic() - started < 0.9


@pytest.mark.parametrize("response", ['{}', 'ok', '{"version":1,"completeContext":true,"requestCleanup":true}', '{"version":true,"completeContext":true,"requestCleanup":true}', '{"version":2,"completeContext":1,"requestCleanup":true}'])
def test_old_or_unknown_prompt_ui_denies_before_queue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: str) -> None:
    import seat_policy
    from test_seat_policy import roster

    unlocked(monkeypatch, tmp_path)
    shell = tmp_path / "shell"
    shell.write_text(f'#!/usr/bin/python3 -I\nimport sys\nprint({response!r} if sys.argv[1]=="ssh-askpass-seat" else \'{{"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}}\')\n')
    hooks = seat_supervisor.SeatHooks()
    assert not hooks.phase(context(), "prepare")
    policy = seat_policy.make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="test")
    ctx = context()
    assert not seat_supervisor.OuterTurn(policy, ctx.agent_pid, ctx.agent_start).admit(lambda: False)
    assert not turns.TurnList().live()


def test_duplicate_or_integer_lock_flags_refuse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    status = unlocked(monkeypatch, tmp_path)
    status.write_text('{"locked":true,"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false}')
    assert not seat_supervisor.seat_unlocked()
    status.write_text('{"locked":0,"requested":false,"pending":false,"sessionLocked":false,"secure":false}')
    assert not seat_supervisor.seat_unlocked()


def test_old_readers_retain_dead_agent_until_supervisor_cleanup(fake: FakeSystem) -> None:
    import keyuse

    fake.process(700, "omarchy-seat-ag", start_ticks=123)
    fake.process(701, "supervisor", start_ticks=124)
    tl = turns.TurnList()
    entry = tl.register("ssh", 700, "labelled request", "Laptop", seat_context="{}", cleanup_owner=(701, 124))
    assert tl.update(entry["seq"], state="active")
    fake.process(700, "omarchy-seat-ag", start_ticks=123, state="Z")
    retained = tl.live()
    assert len(retained) == 1
    assert turns.has_turn(retained[0])
    assert 701 in keyuse.ours(procs.scan(), retained)
    tl.remove(entry["seq"])
    assert not tl.live()


@pytest.mark.parametrize("status", [0, 7])
def test_real_hooks_preserve_remote_completion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    from test_seat_supervisor import LocalTransport, prepare_tools

    policy = prepare_tools(tmp_path, monkeypatch)
    unlocked(monkeypatch, tmp_path)
    # Completion during the lock query must not be selected as external cancellation.
    shell = tmp_path / "shell"
    shell.write_text(shell.read_text().replace('cat "', 'sleep 0.12\ncat "'))
    transport = LocalTransport(0.05, exit_code=status)
    assert seat_supervisor.SeatSupervisor(transport, seat_supervisor.SeatHooks()).run(policy, ["true"]) == status
    assert not turns.TurnList().live()
    assert transport.process is not None
    assert transport.process.returncode == status


def test_pin_handoff_cancel_targets_only_exact_live_turn(fake: FakeSystem) -> None:
    fake.process(701, "seat-agent", start_ticks=111)
    fake.process(702, "seat-agent", start_ticks=222)
    ctx = PromptContext("a" * 32, "b" * 32, 701, 111, "Main", "Laptop", "ntw", "Basement", "Owner key", "Copy files", time.monotonic() + 60, 1)
    tl = turns.TurnList()
    own = tl.register("ssh", 701, ctx.label(), "Laptop", seat_context="{}", expected_start=111)
    other = tl.register("ssh", 702, "other job", "Basement", seat_context="{}", expected_start=222)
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

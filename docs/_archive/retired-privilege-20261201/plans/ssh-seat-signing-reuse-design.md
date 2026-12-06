---
kind: spec
status: retired
last_verified: 2026-11-02
---

# One PIN entry and one touch for each delegated job

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Reuse a private, time-limited SSH connection to the requesting machine, with a separate constrained signer for each job. Once connected, each onward authentication needs one labelled PIN entry and one touch. The PIN card also approves the request. Opening the connection initially still needs its own PIN and touch.

This reviewed design extends the [approved design](ssh-seat-signing-design.md). The owner approved developing this approach after the live laptop-to-basement test returned `omarchy-basement` but required too many prompts. The [architecture](../architecture/seat-signing.md) records the completed session implementation and inactive release preparation. The release `33dd196` statement belongs to the original preparation checkpoint; it is not a current fleet inventory. Full physical acceptance remains in the [runbook](ssh-seat-signing-live-validation.md).

## Preserve authorization and separate job lifetimes

Only `ntw` jobs use reusable connections. Ordinary SSH keeps forwarding disabled by default. Root SSH remains a separate administration route. Basement root stays restricted to main's `100.64.0.10`, with its existing forwarding prohibitions.

Every job keeps its pinned requester and destinations, immutable key snapshot, finite expiry and signature budget. The default budget remains one issued signature; failed logins can consume it. Command descriptions remain advisory. The requester label identifies the machine, not a particular remote process. Processes sharing the remote account's privileges can access its sockets, as in the existing design.

Add session commands to open, inspect and close the connection. A session supervisor owns one SSH master and its private control socket. Session lifetime is configurable, finite and initially defaults to 600 seconds. Reusing it never extends that deadline.

```text
ssh-seat-session open --on laptop --ttl 600s
ssh-seat-session list
ssh-seat-session close --on laptop
ssh-seat-job --on laptop --to ntw@basement --label "Laptop to basement" --ttl 600s -- ssh-seat-remote basement hostname
```

A job may open a missing session after announcing the additional initial authentication. It must never reuse an ordinary ControlMaster or silently authenticate again after its master dies. Display the effective job expiry, bounded by the requested lifetime and remaining session lifetime.

Bind the session to the seat, requester, `ntw`, full host pin, key identity, protocol and compatible helper capability. Changed pins, keys or capabilities require a new session. Identify it through an owner-only control socket and process start identity. Reject stale records, symlinks, incorrect ownership and unsafe permissions.

Keep socket paths short and random under private runtime directories. Validate their encoded lengths against Linux's 107-byte pathname limit before starting SSH. Do not derive socket names from worktree paths or display labels.

Prepare the capture listener before launching the master. Set the master's `ForwardAgent` to that exact capture socket at startup. Keep its `IdentityAgent` pointed at the separate private empty agent so outer authentication uses the direct SK handle. A later multiplexed command cannot select or change the master's capture socket.

Startup uses the existing outer authentication gate. Assign a session-opening job ID and description before authentication, including when no onward job exists yet. Every opening PIN, touch, retry and queue card shows requester, destination user and host, seat, key, session-opening job ID, expiry and description. The description states that this opens a reusable session. The supervisor controls lifetime; ordinary ControlPersist does not.

After authentication, the supervisor opens a persistent bootstrap command channel over the master. That channel explicitly requests forwarding to the capture endpoint and runs the matching session helper. The helper connects to its forwarded socket to trigger the master's native requester binding. A bare `-N` master is insufficient. Keep the bootstrap channel owned and monitored for the session's lifetime; its exit cancels the session.

## Forward each job through a separate Unix socket

Stock SSH multiplexing cannot select a different agent for each command channel. The pinned client uses one `forward_agent_sock_path`; its server keeps one `auth_sock_name` per connection. Sharing that agent socket between job signers would lose job separation.

Use SSH's Unix-socket forwarding for job agents instead. Each job gets a remote private directory and a distinct forwarded socket. Its local target is a private relay connected only to that job's agent. The command receives this socket as `SSH_AUTH_SOCK`.

Destination constraints also require the authenticated requester binding normally supplied by SSH agent forwarding. Capture that binding once through the master's ordinary agent-forwarding callback. The local capture endpoint offers no identities and never signs. Accept only bounded initial-binding framing from the owned master's PID and start identity. Reject identity, sign, key-loading and unrelated extension requests.

Validate the captured binding before acknowledging session readiness. Use a temporary private, keyless OpenSSH agent to verify the signed session binding. Load no identities and open no key device. Also check the full pinned requester key and the forwarded flag, then stop the validator. Session opening fails unless the local supervisor and remote bootstrap helper acknowledge the exact verified binding and session. Never publish a reusable-session record earlier.

Before relaying a job's requests, replay the verified binding to that job's constrained agent. Require its own successful validation against the pinned requester and forwarded-hop rules. Preserve the destination client's subsequent binding and every existing destination check. Never replace a signed binding with a hostname or fabricated proof.

The remote helper must remove the connection-wide capture socket from the job environment. That capture endpoint must never route requests to a job signer.

Each job follows these steps:

1. Admit the job and find a compatible, unlocked, unexpired session.
2. Open a command channel with fresh authentication disabled. A missing master must fail without another key prompt.
3. Verify helper capability and obtain a new private remote job directory. Keep the command behind the readiness barrier.
4. Create the local relay and register its distinct remote Unix-socket forward through the master. Reject ambiguous or existing paths and registration failure.
5. Require remote acknowledgement of the socket and exact job. Release the command only after readiness and local queue checks finish.
6. Run the requester's own SSH with the private profile and job socket. File payload still travels directly from requester to destination.
7. Stop the owned command, cancel that exact forward, close relays and remove job files and its turn. Preserve other jobs and forwards.

The server must already permit stream-local forwarding for `ntw`. If it refuses, stop clearly. Do not widen server authorization or use root as a workaround.

## Make the PIN card approve the signing request

Replace the separate agent confirmation and provider PIN prompt with one labelled PIN-and-approval card for the supported verify-required keys. Keep the labelled touch card and post-PIN Escape behavior. No separate confirmation click should appear on the successful path.

Show requester, destination user and host, seat, key, job, expiry and submitted description. The submit action must clearly approve this exact signing request.

Pass the submitted PIN through a private request-owned channel to its matching provider PIN request. Bind the handoff to the immutable job/request identity, queue sequence and process start identity. Allow one reader and one consumption. Never put a PIN in arguments, environment, JSON context, persistent files, diagnostics or logs.

Expire an unconsumed handoff within five seconds. Cancel, lock, disconnect, expiry, agent failure or an unexpected phase destroys it immediately. Remove it after consumption or completion. No PIN is reused for another request, signature or job. A wrong-PIN retry needs fresh labelled input.

Combined approval requires both presence and verification flags and the tested provider handoff. Unsupported modes refuse before signing. They must not silently approve or bypass confirmation. Increase the prompt capability version and require an explicit combined-approval capability. Old plugins refuse this mode.

## Cancel the right jobs and keep cleanup bounded

Seat lock, unknown lock state, session expiry, master exit or supervisor failure cancels all affected jobs. Stop owned processes, remove their forwards and close cards before releasing their turns. Stop the session master and remove its sockets and records. Unlocking never resumes it.

Cancelling one job preserves other jobs and a valid session. Explicit session closure cancels its active jobs. Full output pipes and diagnostic sinks must not delay cleanup; retain an independent real-time watchdog.

Cancellation prevents future signatures and stops the owned connection and managed processes within the supervisor's control. It cannot revoke an already authenticated onward SSH session or guarantee termination of a detached command at the destination. This limit also applies when the onward session originated from a managed job. Test owned-process cleanup separately from signature refusal; do not report one as proof of the other.

## Prove compatibility before building the session service

First run a disposable localhost proof with the pinned client and sshd, fake HOME/runtime, proof agent and dummy provider. Exclude the production agent and real keys. Demonstrate two simultaneous jobs over one authenticated connection, separate Unix-socket forwards and replay of the genuine requester binding.

Require the constrained agent to accept the correct requester-to-destination path. It must reject altered or missing requester bindings, wrong destinations, root and stale job sockets. Count actual outer authentications. If this fails, revise the design instead of weakening constraints.

Plain shared-agent multiplexing is rejected because it merges job access. Routing requests through a connection-wide broker using job tokens would add a new signing interface. Separate Unix-socket forwards retain the agent protocol and keep local endpoints under their job supervisors. Fresh transports remain the rollback behavior, but cannot meet the reduced-prompt goal.

## Test prompt counts and deploy a separate release

Count authentications and user submissions directly. Cover concurrent jobs, stale sockets, lost masters, changed capabilities, wrong destinations, budget exhaustion and both lifetimes. Check cleanup during blocked output, PIN handoff and touch. Test old-plugin refusal and handoff timeout without recording secrets.

The PIN-handoff tests must cover stale, expired and cancelled requests, plus two simultaneous jobs. Attempt to consume one job's PIN from another job or provider request. Require that mismatched or inactive readers receive no PIN and consume no other request's handoff. Race cancellation and expiry against claiming, reading and completing a handoff. Neither may return a signature after terminal admission is withdrawn. Reject an already invalid request before its next device operation; cancellation cannot undo a device operation that already began. Use dummy-provider counters and nonsecret markers to prove these results without logging PINs.

Physical acceptance requires every route below. For each seat, record its announced session-opening PIN and touch. Run at least two successive jobs to each destination through that session.

| Seat and key | Requester running its own SSH | Onward destination |
|---|---|---|
| Main / 0407 | laptop | `ntw@main` |
| Main / 0407 | laptop | `ntw@basement` |
| Laptop / 0406 | main | `ntw@laptop` |
| Laptop / 0406 | main | `ntw@basement` |

Each onward authentication must show exactly one PIN-and-approval card and one touch phase with every required label. Require no new outer authentication, extra confirmation click or PIN reuse. Separately test a cold start with its additional announced session-opening authentication. The reverse-seat cases must prove that PIN and touch occur on laptop with 0406 while main runs the onward SSH.

Repeat filename, checksum and endpoint transfer checks from the [live validation runbook](ssh-seat-signing-live-validation.md). Record direct laptop-to-main and laptop-to-basement baselines separately; both physical checks remain pending. The earlier delegated success does not establish them.

Build a new release from reviewed, tested source. Retain `33dd196` and rollback data through acceptance. Install through the existing installer without changing ordinary SSH configuration, authorized keys or sshd policy. Check the queue and pending pkexec processes before restarting any changed desktop plugin. Announce every physical key operation.

## Source references

Implemented behavior: [reusable seat-session architecture](../architecture/seat-signing.md). Remaining acceptance: [live-validation runbook](ssh-seat-signing-live-validation.md).

- Current transport: `lib/seat_remote.py`, `SeatTransport.start` and `_connection`.
- Lifecycle and admission: `lib/seat_supervisor.py`, `SeatSupervisor`, `SeatHooks` and `OuterTurn`.
- Prompt ownership and labels: `lib/seat_context.py` and `lib/askpass.py`.
- Pinned OpenSSH 10.6p1: `clientloop.c`, `client_request_agent`; `mux.c`, `mux_session_confirm`; `session.c`, `auth_input_request_forwarding`.
- Existing constraints: `ssh/seat-agent/context.patch` and `tests/test_seat_agent_*.py`.

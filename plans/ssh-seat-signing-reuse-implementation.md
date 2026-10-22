---
kind: plan
status: draft
---

# Reusable seat sessions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** After one session-opening authentication, each delegated login needs one labelled PIN approval and one touch.

**Architecture:** One supervised SSH master carries a persistent bootstrap channel and separate Unix-socket forwards for job agents. Capture and validate its signed requester binding, then replay it into each constrained job agent. Combine confirmation and PIN entry through a private, single-use request channel.

**Tech Stack:** System Python 3.14 or newer, standard library only; pinned OpenSSH 10.6p1, existing patched agent and dummy provider; QML and JavaScript.

**Spec:** [Reviewed reusable-session design](ssh-seat-signing-reuse-design.md), fixed in commit `6d94f02`. The owner requested the build after both subagent rechecks passed.

## Global Constraints

- Session lifetime is configurable, finite and initially defaults to 600 seconds. Reusing it never extends that deadline.
- Effective job expiry is bounded by both job and session expiry. The default budget remains one issued signature; failed logins can consume it.
- Expire an unconsumed PIN handoff within five seconds. Never reuse a PIN for another request, signature or job.
- Only `ntw` jobs use reusable connections. Basement root stays restricted to main's `100.64.0.10`, with its existing forwarding prohibitions.
- Ordinary SSH keeps forwarding disabled by default. Never reuse its masters, including herdr's long-lived shared connections.
- Keep authentication on the separate empty IdentityAgent. Configure the capture ForwardAgent on the master before launch.
- Socket paths must fit Linux's 107-byte pathname limit. Reject unsafe ownership, permissions, symlinks and stale PID/start identities.
- Preserve the existing seat-global auth-turn from signing admission through terminal cleanup. Keep all destination checks and the private onward SSH profile.
- Unknown lock state cancels. Cancellation cannot revoke an authenticated onward session or guarantee termination of a detached destination command.
- Announce each physical key operation and check the queue and pkexec first. No real keys, live SSH configuration, desktop restart or installation during source implementation and staging.
- Use the retained isolated worktree. Preserve unrelated edits in the main checkout. Full suites and agent builds run in one lane.
- Scratch directories get `.nobackup` when created. Source changes require `make gate` and scoped tests; run the full suite once for integration.

## Review Focus

- Concurrent cold starts must share one session opening instead of creating duplicate masters and prompts: Task 3 tests this.
- A bootstrap channel can die while its master remains alive; jobs must still cancel: Task 3 tests this.
- A Unicode socket path can fit a character limit but exceed 107 encoded bytes: Task 2 tests this.
- Cancellation can race a PIN already claimed by a reader; no later signature may escape final admission: Task 5 tests this.
- A mixed release or older plugin must refuse before key use, rather than fall back to extra prompts: Task 6 tests this.

---

### Task 1: Prove the reusable transport without hardware

**Files:** Create `tests/seat_session_lab.py` and `tests/test_seat_session_proof.py`; extend `tests/seat_agent_lab.py` only where shared disposable servers or distinct agent job IDs are required.

**Interfaces:** Produce `@contextmanager create_session_lab(path: Path) -> Iterator[SessionLab]`. `SessionLab` exposes `outer_authentications: int`, `login(job: str, destination: str = "d", user: str | None = None) -> CompletedProcess[str]`, `provider_calls(job: str) -> int`, `messages(job: str) -> list[dict[str, Json]]`, and `close_job(job: str) -> None`. All credentials, host keys, sockets and processes belong to the fixture. Later production code must not import test helpers.

- [ ] Write `test_two_job_agents_share_one_authenticated_master`: start one master with an empty IdentityAgent and its capture ForwardAgent already configured; open an owned `-A` bootstrap channel; capture the real binding; validate it with a private keyless agent. Register two distinct Unix-socket forwards and replay that binding into separate constrained proof agents. Assert both logins succeed, `outer_authentications == 1`, and their immutable job/request contexts stay distinct.
- [ ] Write parameterized `test_session_relay_denies_invalid_paths` for missing/altered requester bindings, wrong destination, root and an extra hop. Use validated bound agent requests through the relay, with a matching positive control, so server-side login refusal cannot masquerade as an agent-level refusal. Reuse `bound_sign` framing where suitable. Assert failure before `prepare` and no increase in dummy-provider calls. Write `test_closed_job_socket_cannot_sign_again` and verify closing one job preserves the other. Assert all owned processes and sockets disappear on fixture exit.
- [ ] Run `OMARCHY_SEAT_AGENT_LAB=1 OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_session_proof.py` and preserve the initial failing result. Implement only the disposable proof, using existing `seat_agent_lab` framing and the pinned OpenSSH source as references.
- [ ] Run that exact command to green, then `make gate`. Save nonsecret counters and result summaries under `.seat-agent-build/session-proof/`. If the mechanism fails, stop and revise the design; do not weaken constraints or start Task 2.
- [ ] Commit only the proof and its reusable test fixtures.

### Task 2: Implement verified binding capture and per-job relays

**Files:** Create `lib/seat_agent_wire.py` and `tests/test_seat_agent_wire.py`.

**Interfaces:** Produce frozen `RequesterBinding(packet: bytes, requester_fingerprint: str)`; `CaptureEndpoint(path: Path, requester: HostPin)` with `bind_master(pid: int, start: int) -> None`, `wait(deadline: float, cancelled: Callable[[], bool]) -> RequesterBinding`, and `close() -> None`; `JobAgentRelay(path: Path, target: Path, binding: RequesterBinding, master_pid: int, master_start: int, deadline: float)` with `close() -> None`. Construction starts private listeners only. `CaptureEndpoint.wait` verifies the packet through a temporary keyless stock agent before returning it. Use a 262144-byte maximum agent frame and the stricter existing session-binding bounds.

- [ ] Write failing tests for wrong peer UID/PID/start, wrong host key or forwarded flag, malformed/oversize frames, partial reads, validator failure and cancellation. In `test_relay_requires_verified_binding`, assert `target_requests == []` after a rejected binding. Capture endpoints must expose no identities or signing operation. Add `test_socket_limit_counts_encoded_bytes` from Review Focus.
- [ ] Write relay tests requiring a successful binding replay before any job request, refusal after expiry, isolation of two relays, unchanged byte framing, and bounded close with a stalled reader. Assert the validator loads no identity and that no test can start a production provider.
- [ ] Implement the interfaces with kernel peer credentials, cancellable framed I/O and owned-process cleanup. Keep the empty authentication agent separate from capture and validation. Never forward a failed validation response as success.
- [ ] Run `make gate` and `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_wire.py`. Reuse the Task 1 fixture to test the production relay against the compiled proof agent.
- [ ] Commit the production wire module and tests after the scoped checks pass.

### Task 3: Own reusable sessions and expose their lifecycle

**Files:** Create `lib/seat_session.py`, `lib/seat_session_cli.py`, `lib/seat_session_protocol.py`, `bin/ssh-seat-session` and `tests/test_seat_session.py`; modify `lib/seat_remote.py` only for its capability wrapper, plus `lib/settings.py` and `pyproject.toml` for the new launcher and test override.

**Interfaces:** Produce frozen `SessionLease(session_id: str, control_path: Path, mux_path: Path, master_pid: int, master_start: int, deadline: float, identity_digest: str, binding: RequesterBinding)`. The identity digest covers seat/requester pins, user `ntw`, selected public key and helper protocol/capability. Produce `SessionManager.open(roster: SeatRoster, on: str, ttl: str, cancelled: Callable[[], bool]) -> SessionLease`, `find(roster: SeatRoster, on: str) -> SessionLease | None`, `list() -> tuple[SessionLease, ...]`, and `close(session_id: str) -> None`. The CLI provides `main(argv: list[str]) -> int` and public `open --on HOST --ttl 600s`, `list`, and `close --on HOST` commands. Resolve `close --on` against the current roster; refuse ambiguity. Internal daemon startup uses a private spec file and readiness FD, never a PIN argument.

- [ ] Write failing tests for the complete session-opening label before the first authentication, finite 600-second default, no deadline renewal, full identity matching, unsafe records and stale processes. In `test_concurrent_cold_open_authenticates_once`, two concurrent `open` calls must yield `results[0].session_id == results[1].session_id`, `master_starts == 1` and `auth_attempts == 1`.
- [ ] Test bootstrap death with a live master, master death, lock, unknown lock IPC, controller death, expiry and full diagnostics. Add `test_bootstrap_requests_agent_forwarding`: require the owned bootstrap attachment to pass `-A` and capture a genuine binding before readiness. Require an independent parent-death watchdog and PID-safe bounded cleanup of only owned groups. Do not publish a session record until binding validation and mutual bootstrap readiness succeed.
- [ ] Implement a supervisor-owned `-M -N` master with the explicit capture ForwardAgent, empty IdentityAgent, direct immutable SK handle and private host pins. Register its outer auth-turn and immutable opening job ID/description before releasing its exec barrier. Start and monitor the persistent bootstrap channel through an owned `-A` mux attachment; the master's ForwardAgent setting alone cannot request forwarding for that channel. Use Task 2 capture/validation; no session owns a loaded signing identity.
- [ ] Put shared remote-protocol constants and `capability() -> str` in `seat_session_protocol.py`, with no imports from transport or supervisor modules. Keep `seat_remote.capability()` as a compatibility wrapper. This prevents a session/transport/supervisor import cycle; do not hash files before their task creates them.
- [ ] Add `--seat-session` handling to `ssh-seat-remote` in Task 4; for this task use the fixture's exact equivalent helper and test capabilities. Keep the daemon and client RPC bounded and owner-only. Do not inspect or close ordinary/herdr masters.
- [ ] Run `make gate` and `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_session.py`. Include a disposable software-key integration test proving no automatic fresh-authentication fallback.
- [ ] Commit the lifecycle implementation and tests.

### Task 4: Run jobs through their session and distinct forwards

**Files:** Modify `lib/seat_remote.py`, `lib/seat_cli.py`, `lib/seat_supervisor.py`, `lib/seat_session.py`, `lib/seat_session_cli.py`, `lib/seat_session_protocol.py`, `tests/test_seat_remote.py`, `tests/test_seat_supervisor.py`, and the Task 1 integration tests. Create `tests/test_seat_session_jobs.py`.

**Interfaces:** Extend `SessionManager` with `register_job(lease: SessionLease, policy: JobPolicy, agent_socket: Path, owner_pid: int, owner_start: int) -> str` and `cancel_job(lease: SessionLease, job_id: str) -> None`. The registration ID authorizes only that job's relay/forward. Preserve the existing `Transport.start(...) -> Popen[bytes]`, `check()` and `close()` interface so `SeatSupervisor` still owns the command channel and output cleanup. `SeatTransport` now acquires a session and uses its private mux channel; it never silently falls back to the old fresh transport.

- [ ] Write `test_warm_jobs_authenticate_onward_only` and `test_parallel_jobs_keep_distinct_signers` for two successive and two concurrent jobs. Assert `lab.outer_authentications == 1`, separate agent sockets, contexts, budgets and remote directories. Expiring or cancelling one job must preserve another and a valid session. Killing a job owner must cancel its forward and child even if the master stays alive.
- [ ] Test effective job deadline `min(requested_deadline, lease.deadline)`, missing/stale masters without key prompts, capability mismatch, forwarding registration failure, unavailable stream-local forwarding and full output. Failed readiness must never release the command barrier.
- [ ] Implement remote `--seat-session` bootstrap and a versioned per-job bootstrap. Bump the remote protocol to `ssh-seat-remote/2`; include the session, wire and protocol modules in its shared capability digest. The requester creates a private runtime directory, acknowledges its exact job/socket, and keeps stdin for disconnect detection while command stdin remains `/dev/null`.
- [ ] Preserve `RemoteProfile`'s `ForwardAgent no`, `ClearAllForwardings yes`, disabled multiplexing/proxies and pinned destinations. Replace inherited capture `SSH_AUTH_SOCK` with the exact job socket. Register/cancel each remote Unix forward through the owned master; control-only channels disable every authentication fallback. Tie registration lifetime to the job owner PID/start and effective deadline.
- [ ] Make `ssh-seat-job` find or announce/open a missing compatible session before starting its signer. Display effective expiry and the unchanged signature budget warning. Keep the signing auth-turn separate from the already completed session-opening turn, and hold it through terminal cleanup.
- [ ] Run `make gate`, affected Python tests and the compiled Task 1 integration scope. Commit only after process, socket and queue cleanup assertions pass.

### Task 5: Combine PIN entry with approval without reusing secrets

**Files:** Create `lib/seat_pin.py` and `tests/test_seat_pin.py`; modify `lib/seat_context.py`, `lib/seat_supervisor.py`, `lib/seat_session_protocol.py`, `lib/askpass.py`, `lib/seat_policy.py`, `ssh-askpass/plugin/shell.qml`, `ssh-askpass/plugin/AskpassModel.js`, their model tests, `ssh/seat-agent/context.patch`, `ssh/seat-agent/hook-protocol.json`, and affected prompt/agent tests.

**Interfaces:** Produce `PinHandoff(context: PromptContext, seq: int)` with `offer(pin: bytearray, peer_pid: int, peer_start: int) -> None`, `claim(peer_pid: int, peer_start: int) -> bytearray`, `delivered() -> None`, `cancel() -> None`, and `admitted() -> bool`. States are `EMPTY`, `READY`, `CLAIMED`, `CONSUMED`, `CANCELLED`, `EXPIRED`. The bank belongs to one supervised request; it never becomes a session PIN cache. The PIN consumer is the native agent's direct askpass child, checked through kernel credentials, configured executable, ancestry and request identity.

- [ ] Write failing tests for one labelled PIN-and-approval submission and one touch phase, with no extra confirmation click or provider PIN card. Require both presence and verification flags before loading a key in combined mode. Unsupported modes refuse; ordinary non-seat prompts keep their existing flow.
- [ ] Add compiled `test_combined_pin_precedes_first_provider_attempt`: after the combined confirmation succeeds, require PIN handoff consumption before the first touch callback, notifier or provider call. Assert exactly one touch phase and one provider attempt on success. Empty, missing, cancelled or expired handoffs must produce zero provider calls.
- [ ] Test one reader/consumption, five-second expiry, missing/dead/wrong provider, stale job/request/sequence/start identity and two parallel jobs. In `test_foreign_reader_preserves_correct_handoff`, assert `foreign_deliveries == 0` and then `authorized_deliveries == 1`. In `test_cancelled_claim_cannot_return_signature`, assert `returned_signatures == 0`; test cancellation both before claiming and after delivery. Use explicit claim/read/delivery/finish barriers, with no new device call after invalid admission. Never log the secret in assertions or artifacts.
- [ ] Implement raw bounded PIN frames on the existing private context channel, with typed JSON operation metadata only. Extend `ContextStore` phase/admission tracking; authenticate before accepting an offer or allowing a claim. Limit PIN frames to 1024 bytes and reject empty or NUL-containing values. Wipe owned buffers after delivery, cancellation, timeout and terminal cleanup. Do not place secret bytes in JSON, environment, process arguments or persistent files.
- [ ] Make the canonical confirmation askpass show the PIN-and-approval card, publish its one-use handoff, then return only confirmation success to the agent. For supported verify-required SK requests, change native sequencing immediately after confirmation: run the PIN callback and canonical PIN askpass to consume the handoff, reject an empty result, then enter touch/notifier/provider handling. Do not make a PIN-less provider attempt or emit a pre-PIN touch for this mode. The PIN askpass opens no second input card. Keep request-owned post-PIN touch and Escape targeting. Final and terminal signing admission must require `CONSUMED` and a still-valid request; an unconsumed PIN cannot authorize a signature. Include the PIN module in the capability digest now that it exists.
- [ ] Bound native callback expiry by the handoff deadline until consumption. After consumption, use the admitted request deadline and check native monotonic expiry immediately before the provider call, including any retained retry label. A delayed notifier must not reach the next device call after admission expires. Preserve checks after signing and terminal cleanup. A failed provider attempt cannot reuse the handoff; a user-requested retry needs a fresh approval request.
- [ ] Require exact UI capability `{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}`. Update fixtures to this contract while retaining explicit version-2 refusal tests. Keep agent callback protocol version 1; document the new handoff semantics without changing its context fields.
- [ ] Run `make gate`, scoped Python and both JS model suites. Rebuild the proof bundle from authenticated upstream inputs in one lane, then run affected compiled-agent tests with dummy-provider counters. Verify no provider call after invalid admission and no secret reuse across signatures. Commit after these checks pass.

### Task 6: Package, review and stage the complete feature

**Files:** Modify `install.py`, `tests/test_install.py`, `README.md`, `plans/ssh-seat-signing-live-validation.md`, and this plan's progress checkboxes. Add focused installer tests to the existing installer test file that owns seat bundles. Do not edit machine state to claim an unperformed rollout.

**Interfaces:** Feature releases include `ssh-seat-session` and all new runtime modules. Ordinary releases include none of the optional feature launchers. Preserve exact `RELEASE.json` verification, pinned production bundle validation and rollback to `33dd196`.

- [x] Add `test_session_launcher_is_feature_only` and assert `"ssh-seat-session" in feature_spec.launchers` but `"ssh-seat-session" not in ordinary_spec.launchers`. Test mixed old/new remote capabilities, version-2 plugins, modified caches and bundle mismatch. Local UI or bundle mismatches must refuse before any key operation. A remote helper mismatch is learned after outer authentication, so require refusal before any onward signing/provider operation and count that opening authentication separately. Rollback must remove the new launcher and restore the previous feature's recorded files without changing ordinary SSH configuration.
- [x] Run `make gate`; one full `PYTEST_XDIST_AUTO_NUM_WORKERS=4 make test`; and one explicit compiled suite including `test_seat_session_proof.py`, existing agent tests and transfer tests. Do not run competing full suites or builds. Recheck the touched scope on the main checkout's Python 3.15 environment if still distinct from the system runtime.
- [ ] Request a fresh whole-change review with protocol, lifecycle, compatibility and secret-handling lenses. Fix accepted findings, rerun their exact gates and obtain focused rechecks. Review and readability-check durable runbook changes. Verify no new docgraph dangling links against the existing baseline of 19 issues.
- [ ] Commit the clean verified source. Build a new production bundle with `ssh/seat-agent/build.sh --mode production --source "$PWD/.seat-agent-build/upstream/openssh-10.6p1" --output "$PWD/.seat-agent-build/reuse-production"`. Build an inactive release under a new private fake HOME through `install.py build --seat-agent-bundle ...`. Validate every manifest entry and record commit, artifact hashes, capability and test counts without starting the production signer.
- [ ] Report source and inactive-artifact completion separately from deployment. Retain installed `33dd196`, its rollback data and all ordinary/herdr SSH settings. Live installation, plugin restart and physical acceptance remain a supervised rollout stage, not part of an inactive build.

## Physical acceptance after the build

Use the spec's complete four-route matrix and at least two successive jobs per destination. Record actual labels and input counts for cold opening and warm onward authentication separately. Keep pending direct laptop-to-main and laptop-to-basement baseline results separate from delegated success. Repeat transfer names/checksums, root and extra-hop refusals, lock, expiry, disconnect, budget, Escape and backpressure cleanup. Never intentionally enter a wrong PIN.

## Deferred herdr connection opener

The owner supplied context that herdr background sessions use BatchMode and interactive recovery disables askpass. Its ordinary main-to-basement/laptop ControlMasters now use `ControlPersist yes`, and herdr shares them without managing SSH configuration. Leave those settings alone during this build. After the popup feature is complete, handle the requested hotkey or login opener as a separate desktop change; do not make this feature reuse or take ownership of those ordinary masters.

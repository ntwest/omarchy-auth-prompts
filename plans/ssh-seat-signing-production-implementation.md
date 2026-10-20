---
kind: plan
status: draft
---

# SSH seat job implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a remote machine's own onward SSH while the owner approves fully labelled PIN and touch at their seated machine.

**Architecture:** A local job supervisor owns the proven agent hook, job policy, auth-turn and prompt context. A remote helper runs stock SSH with a private per-invocation profile and the forwarded job socket. A keyless temporary authentication agent separates the outer connection's direct key use from its explicitly forwarded signer.

**Tech Stack:** Python 3.14 stdlib, existing auth-turn and askpass/QML, pinned OpenSSH agent patch, shell launchers, pytest and existing repo gates.

**Spec:** [Approved design](ssh-seat-signing-design.md); [feasibility evidence](ssh-seat-signing-feasibility.md); `ssh/seat-agent/hook-protocol.json`. The owner authorized implementation on 2026-10-20. Authorized implementation is complete. Whole-branch code review and substantive document review have passed. Rollout approval and real-machine acceptance remain pending. Installation and live SSH changes remain outside this preparation phase.

## Global Constraints

- Agent forwarding stays off by default. Each delegated job explicitly names R and allowed user@D pairs, expiry and a finite signature budget.
- Default expiry is 600 seconds, configurable per job; reject zero, negative, non-finite and overflowing durations. Show the chosen expiry before launch. Never renew automatically.
- Default budget is one issued signature. A failed login can consume it. Explicit larger budgets must be positive finite integers.
- Permit `ntw` only in the initial release. Reject root in both CLI admission and agent validation. Preserve basement root's `from="100.64.0.10"` and forwarding prohibitions.
- Host names shown in prompts come from locally pinned host-key mappings. User and destination come from the verified authentication request. Command descriptions are advisory submitted context.
- Every confirmation, PIN, touch, retry and queue card names requesting machine, destination user/host, key, seat, job and expiry. Missing context denies before key access.
- PINs never travel through the supervisor, remote transport, logs, argv or persistent records. Preserve the existing private FIFO answer path.
- Hold the seat's shared auth-turn across admission, PIN, touch and cleanup. Fail closed on queue, peer or context errors.
- Cancel on seat lock, job exit, disconnect, explicit cancel and expiry. Removing a signer does not revoke a previously authenticated shell.
- Use the existing isolated worktree and release installer. Tests use fake hardware and private profiles until separately announced physical-key tests are approved and scheduled.
- No YubiKey operation while pkexec may be waiting. Announce every such operation. No new credentials are required; key creation would require one plugged-in key.

## Review Focus

- Reusing the same key for the outer and onward login must never route outer authentication through the delegated agent.
- Partial callback failure after queue admission must release the turn and preserve the correct labels for the next job.
- Public-key handles, empty agents and explicit profiles must prevent fallback to an unattended machine's physical key or other agents.
- Seat lock, disconnect and expiry during an active prompt must cancel it without returning a signature.
- Host aliases, renamed hosts and return-to-seat routes must display pinned machine identities rather than an inherited label.

## Task 1: Complete the hook lifecycle and outer-authentication separation

**Files:** Modify `ssh/seat-agent/context.patch`, `ssh/seat-agent/build.sh`, `ssh/seat-agent/hook-protocol.json`, `tests/seat_agent_lab.py`, `tests/test_seat_agent_context.py`, `tests/test_seat_agent_bindings.py`.

**Interfaces:** Extend protocol v1 with a terminal failure event carrying the same immutable request identity. The supervisor must release resources on that event or agent death. Add a production build mode that excludes `test-provider.patch` and the dummy library, restores the required internal FIDO provider support, and records artifact/source/patch hashes. Keep the proof build mode explicit.

- [ ] Write and run failing tests `test_failed_request_releases_turn_owner`, `test_expired_request_terminal_cleanup`, `test_production_artifact_excludes_dummy_provider`, `test_outer_same_identity_bypasses_delegated_signer`, `test_bound_root_request_rejected`, and `test_bound_wrong_user_request_rejected`. The last two must send a validated bound signing request to the agent, rather than rely on sshd to reject an account.
- [ ] In the localhost lab, start a stock, private, keyless `ssh-agent -D` for outer authentication. Select it with `IdentityAgent`; select the constrained signer separately with `ForwardAgent`. Use the same disposable signing identity on the direct outer path. Assert no outer signature reaches the delegated hook and the onward signature still does.
- [ ] Implement terminal failure notification and bounded cleanup without replacing upstream verification. Ensure no callback waits can extend an expired job or deadlock cancellation. Reject production startup if the installed OpenSSH version is incompatible with the pinned source.
- [ ] Run `make test-seat-agent`, `make gate` and `make test`, inspect the patch, complete language review and commit. If client separation fails, stop for a design revision before real-key tests.

## Task 2: Implement job policy and the supervised agent channel

**Files:** Create `bin/ssh-seat-job`, `lib/seat_cli.py`, `lib/seat_policy.py`, `lib/seat_supervisor.py`, `lib/seat_context.py`, `tests/test_seat_policy.py`, `tests/test_seat_supervisor.py`. Modify `pyproject.toml` entry-point lint coverage.

**Interfaces:** `ssh-seat-job --on HOST --to ntw@HOST [--ttl DURATION] [--signatures N] --label DESCRIPTION -- COMMAND...` runs one remote job. Durations accept a positive integer followed by `s`, `m` or `h`; omission means `600s`. Repeated `--to` options declare allowed destinations. `--label` is required, bounded and sanitized. COMMAND is an argv vector, quoted once for SSH transport. It is never used as authoritative destination context.

`JobPolicy` is an immutable typed record containing job ID, requester pin, allowed user/destination pins, key fingerprint, submitted description, monotonic deadline and signature budget. `SeatSupervisor.run(policy: JobPolicy, command: list[str]) -> int` owns the job processes and the hook socketpair. `ContextStore.lookup(peer_pid: int, peer_start: int, request_id: str) -> PromptContext | None` returns immutable display context only for a live, matched askpass child of the recorded agent.

- [ ] Write and run failing tests for invalid durations/budgets, root, unknown pins, wrong PID/start, mismatched job/request IDs, replayed callbacks, hostile labels and executable arguments with spaces or shell characters.
- [ ] Implement strict full-frame validation and deadline/budget enforcement. Reject embedded NULs, noncanonical decimal forms and trailing bytes; compare every received frame against the complete canonical encoding. Pin the agent identity at spawn, associate its random token with the submitted job, and match every later event. Use private runtime directories and an authenticated local lookup socket with `SO_PEERCRED`.
- [ ] Implement process-group cancellation and cleanup on job exit, channel loss, explicit cancel and expiry. Never kill unrelated sessions. Keep descriptions and logs free of secrets; never persist raw command arguments by default.
- [ ] Run focused tests, `make gate` and `make test`; complete language review and commit.

## Task 3: Integrate the seat queue and all prompt phases

**Files:** Modify `lib/turns.py`, `lib/waiting.py`, `lib/askpass.py`, `lib/gate.py`, `ssh-askpass/plugin/AskpassModel.js`, `ssh-askpass/plugin/shell.qml`, `lib/seat_supervisor.py`, `lib/seat_context.py`; extend their existing tests and add `tests/test_seat_prompt_context.py`.

**Interfaces:** Add a typed queue entry for delegated signing, with agent PID/start liveness, immutable job/request context and explicit terminal cleanup. Extend every queue consumer's version handling so no installed component ignores a live new entry. `PromptContext` supplies requester, destination user/host, key, seat, job ID, expiry and advisory description to both queue and askpass payloads.

- [ ] Write and run failing tests for queue admission behind polkit, cancellation at every phase, absent context, stale parent identity, agent-confirm handling and two concurrent jobs with different destinations.
- [ ] Admit the turn before any hardware probe. Identify the private agent's askpass through the lookup channel and opaque request ID. Enable confirmation only for that verified path; keep generic agent confirmations refused.
- [ ] Carry the same structured context into confirmation, PIN, touch, wrong-PIN handling and queue cards. Add requesting-machine fields to both ordinary outer S → R connections, preserving their own PID/start identity. Never borrow the onward job's destination for an outer prompt.
- [ ] Implement seat-lock detection using the installed desktop's verified lock signal. If the signal cannot be verified, refuse to activate the feature rather than silently omit lock cancellation. Test that cancellation closes prompts, ends queued work and prevents a late signature.
- [ ] Run Python, JavaScript model and shell tests plus `make gate`, `make test`, and `make test-seat-agent`; complete language review and commit.

## Task 4: Implement remote profiles and direct transfer

**Files:** Create `bin/ssh-seat-remote`, `lib/seat_remote.py`, `lib/seat_profiles.py`, `tests/test_seat_remote.py`, `tests/test_seat_profiles.py`, `tests/test_seat_transfer.py`. Modify `lib/seat_supervisor.py`.

**Interfaces:** `ssh-seat-remote DESTINATION [SSH-ARGUMENTS...]` executes the remote machine's `/usr/bin/ssh` using a private job profile, public identity file and its forwarded socket. The profile explicitly sets pinned hosts, user, no onward forwarding, no multiplexing, no other identity files, `IdentitiesOnly yes`, and noninteractive failure. It never includes the remote user's ordinary config or runs `yk-has-cred`.

- [ ] Write and run failing tests for a missing/dead socket, unauthorized host/user, alias mismatch, existing masters, unexpected user config and a remote key-probe sentinel. Assert no fallback key probe or remote PIN dialog occurs.
- [ ] Implement capability preflight and remote job setup through the first direct S → R connection. The second, fresh connection runs the job with only its selected socket. Transfer profile data through stdin, not interpolated shell snippets; retain strict argv quoting.
- [ ] Add a localhost fixture transfer with `rsync -e ssh-seat-remote` from R to D. Verify checksum and connection endpoints, and ensure S carries command output rather than file contents. Repeat both directions and return-to-seat routing with declared pins.
- [ ] Run focused tests, all repo gates and explicit agent proof; complete language review and commit.

## Task 5: Package a reviewable release and document real-machine validation

**Files:** Modify `install.py`, `tests/test_install.py`, `Makefile`, `ssh-askpass/README.md`; create `plans/ssh-seat-signing-live-validation.md`; update the approved design's progress and relevant machine notes only with observed evidence.

**Interfaces:** Release manifests include the production agent artifact, pinned-source metadata, all new launchers and modules. Building a release in a fake HOME must not activate it. Rollback removes only feature-specific installed files and restores the previous release. No default SSH forwarding config is generated.

- [x] Write and run failing tests for a missing/mismatched agent artifact, changed source pin, incompatible OpenSSH, build-only release staging, manifest hashes, rollback and unchanged ordinary forwarding defaults.
- [x] Implement packaging and artifact checks through the existing release installer. Keep installer activation separate. Verify rollback in fake HOME/runtime directories and preserve unrelated SSH configuration.
- [x] Write the live-validation runbook. Include both untested direct laptop logins, main → laptop → main/basement with 0407, laptop → main → laptop/basement with 0406, and direct transfer/checksum checks. Each physical operation must be announced, with no pending pkexec. Use isolated test profiles so existing masters cannot hide authentication and never close the owner's existing sessions.
- [ ] Include negative tests for root, extra hops, missing labels, expiry, disconnect, lock and budget exhaustion. Record exactly which PIN/touch card the owner saw for every phase. Treat any “unknown” or unverified context as a failure and stop.
- [ ] Run `make gate`, `make test`, `make test-seat-agent`, required branch review and durable-document checks. Produce the versioned release and runbook for owner review. Do not install, activate, restart the shell, modify live SSH/sshd or run physical-key tests until the owner approves that rollout stage.

## Verification and handoff

Task 5 packaging has fake-HOME tests and the [draft live-validation runbook](ssh-seat-signing-live-validation.md).
The physical negative tests and observed-card record above remain pending. Independent branch
review and substantive document review passed. The controller completes final readability and
inactive release staging before presenting the candidate for owner review.

Each task uses failing tests before implementation and commits only after its gates pass. Review the full branch once at the end. The final report must distinguish simulated checks from hardware tests and name every skipped or unexecuted acceptance test.

This plan covers implementation and release preparation. It leaves installation and the real-machine validation runbook behind the owner's explicit rollout approval. The existing working connections and basement root policy remain the recovery path.

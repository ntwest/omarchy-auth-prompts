---
kind: architecture
status: retired
owner: ntw
created: 2026-11-02
last_verified: 2026-11-14
---

# Delegated SSH signing and reusable seat sessions

> **Retired 2026-12-01.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Delegated SSH signing has implemented job and session runtimes, reviewed source, and simulated acceptance. The complete physical seat/key/target matrix remains open in the [live-validation runbook](../../../../plans/ssh-seat-signing-live-validation.md).

The session and one job are drawn in [the handoff pictures](../../../diagrams/README.md).

## Each job owns a constrained signer

Find the shared session, then follow one job to its own signer. The job carries its own destinations, key snapshot, and signing budget.

[![Reusable seat session and a constrained signer for each job](../../../diagrams/seat-signing/container-seat-signing.svg)](../diagrams/seat-signing/container-seat-signing.svg)

[![PNG of the seat-signing container](../../../diagrams/seat-signing/container-seat-signing.png)](../diagrams/seat-signing/container-seat-signing.png)

A local supervisor owns a separate destination-constrained signing agent, pinned requester and destinations, immutable key snapshot, finite expiry, signature budget, prompt context, and authentication turn. The remote helper runs its own onward SSH through the job's explicitly forwarded socket. General forwarding remains disabled.

The outer connection uses a separate keyless authentication-agent path. Its direct identity file authenticates that login, while a different socket forwards the constrained signer. Missing verified requester or destination context refuses signing. Version one supports `ntw` destinations and refuses delegated root.

The default job lifetime is 600 seconds and the default budget is one issued signature. A failed login can consume that signature. An explicit larger budget must remain positive and finite. Lock, expiry, disconnect, and cancellation end future signing; they cannot revoke an already authenticated SSH session or guarantee termination of a detached destination command.

## Signing context comes from verified SSH data, not remote claims

The seat signs only for the declared first hop and the listed `ntw@destination` edges. The private agent uses OpenSSH's own destination restriction and session-binding checks against pinned host keys. It refuses root, any user other than `ntw`, missing bindings, unlisted hosts and extra hops before the approval hook or key call. Basement root stays restricted to main's address, and this feature changes no authorized key or server setting.

Every card shows the requester machine, destination user and host, seat, key, job, expiry and the submitted description. An unknown requester, destination or user refuses before any PIN field or device access. The description is advisory: SSH authentication does not sign the later command, so the description cannot restrict what runs.

The requester label names a machine, not a process. Any process running as the same user on that machine, or root there, can reach the job's forwarded socket while it lives. Short lifetimes, the signature budget and per-request approval limit that exposure; they do not isolate programs that share an account.

## Each job gets its own forwarded signer over the shared session

Read from job creation to the helper’s SSH call through the forwarded socket. The job owns that socket while the session stays available for later jobs.

[![One signing job over a reusable seat session](../../../diagrams/seat-signing/sequence-seat-signing.svg)](../diagrams/seat-signing/sequence-seat-signing.svg)

[![PNG of that signing job](../../../diagrams/seat-signing/sequence-seat-signing.png)](../diagrams/seat-signing/sequence-seat-signing.png)

Stock SSH multiplexing cannot give each command channel a different agent. The session therefore captures the master's requester binding once. The master's `ForwardAgent` points at a private capture socket that offers no identities and never signs. A temporary keyless agent validates that binding before the session is published.

Each job then gets its own remote private directory and a separate Unix-socket forward to a local relay for that job's agent. The relay replays the verified binding to the job's constrained agent, which checks it again. The remote helper removes the session's capture socket from the job's environment. The server must already allow stream-local forwarding for `ntw`; if it does not, the job stops before its command runs.

## Lock state and UI version are checked before key use

The seat counts as unlocked only when `omarchy-shell lock status` returns `locked`, `requested`, `pending`, `sessionLocked` and `secure` all as JSON `false`, within 200 ms. Any other answer, a duplicate field, invalid JSON, a failed command or a timeout counts as locked. Lock cancels affected jobs, and unlocking never resumes them.

The desktop plugin must report exactly `{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}`. An older or different plugin refuses before key use.

## Sessions reuse transport while jobs stay separate

The session supervisor owns one private SSH master and control socket. Session lifetime defaults to 600 seconds. Reuse never extends its deadline, adopts an ordinary master, or silently authenticates after master death.

Each job has a private forwarded endpoint and its own signer. Effective job expiry is bounded by both its requested lifetime and remaining session lifetime. Opening a missing session requires a separately announced initial authentication.

The combined PIN card approves one verified request. Its private one-use PIN handoff expires within five seconds or the earlier job deadline. Consumption, cancellation, lock, disconnect, and expiry prevent reuse. Cold transport authentication remains separate from warm onward signing.

Ordinary herdr masters and their SSH settings remain outside this feature's ownership. A requested desktop connection opener remains separate work in the [intent map](../../../context/intent-map.md).

## Release identity includes the pinned OpenSSH build

The feature uses a narrow OpenSSH agent patch and a pinned 10.6p1 source build. The agent leaves upstream host/session binding and destination checks in place. Production bundles and dummy-provider proof bundles are distinct; the installer rejects proof bundles as production inputs.

Source completion, inactive artifact preparation, installation, and hardware acceptance are separate results. Optional feature releases include `ssh-seat-session`, `ssh-seat-job`, and `ssh-seat-remote`. Ordinary releases do not require a seat bundle. Release manifests bind runtime files, caches, build inputs, and helper capability.

An OpenSSH update requires reviewed compatibility work and renewed compiled proof. The old private agent must not silently continue against an incompatible installed version. The [feasibility report](../../../../plans/ssh-seat-signing-feasibility.md) retains exact source/signature hashes, measured test results, and historical proof limitations.

## Recorded live observations have narrow scope

The [laptop machine record](../../../../machines/omarchy-legion-laptop.md) and [October 29 privilege handoff](../../handoff/2026-10-29-085836-reusable-connection-live-verified.md) supersede blanket claims that no later feature was ever installed. They establish only their named operations. A remote privilege command approval does not establish delegated SSH-signing acceptance.

Keep direct laptop baselines separate from delegated results. The remaining runbook requires all four delegated routes, at least two successive jobs per destination, observed labels and input counts, transfer routing and hashes, and isolated refusal/cleanup cases. It also requires rollback evidence. No new installation, shell restart, or key use occurred during this documentation migration.

## Evidence

- Code: [job runtime](../../lib/seat_job_runtime.py), [session](../../lib/seat_session.py), [session runtime](../../lib/seat_session_runtime.py), and [PIN handoff](../../../../lib/seat_pin.py).
- Build: [agent inputs and builder](../../ssh/seat-agent/build.sh); [installer](../../../../install.py).
- Tests: [PIN handoff](../../../../tests/test_seat_pin.py), [session runtime](../../tests/test_seat_session.py), [job isolation](../../tests/test_seat_session_jobs.py), and [compiled session proof](../../tests/test_seat_session_proof.py).
- Context, binding and lock code: [agent patch](../../ssh/seat-agent/context.patch), [lock check](../../lib/seat_supervisor.py), [UI capability check](../../../../lib/seat_context.py), [binding capture and relay](../../lib/seat_agent_wire.py) and [policy](../../../../lib/seat_policy.py). Tests include `test_record_requires_binding_and_mutual_readiness`, `test_version_two_ui_refuses_before_outer_authentication`, `test_parallel_jobs_keep_distinct_signers`, `test_unavailable_streamlocal_forwarding_fails_command_barrier` and `test_real_session_helper_requires_empty_identity_trigger`.
- Verified 2026-11-14 by source inspection for the context, binding and lock sections, promoted from the seat-signing design and reuse design.
- Artifacts: the completed reuse build recorded an authenticated production bundle and inactive release. Those historical artifacts are not a newly staged candidate or deployment approval.
- Verified: 2026-11-02 through read-only source, completed-plan, machine-record, and handoff inspection. No new runtime or physical acceptance ran.

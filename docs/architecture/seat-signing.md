---
kind: architecture
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Delegated SSH signing and reusable seat sessions

Delegated SSH signing has implemented job and session runtimes, reviewed source, and simulated acceptance. The complete physical seat/key/target matrix remains open in the [live-validation runbook](../../plans/ssh-seat-signing-live-validation.md).

## Each job owns a constrained signer

A local supervisor owns a separate destination-constrained signing agent, pinned requester and destinations, immutable key snapshot, finite expiry, signature budget, prompt context, and authentication turn. The remote helper runs its own onward SSH through the job's explicitly forwarded socket. General forwarding remains disabled.

The outer connection uses a separate keyless authentication-agent path. Its direct identity file authenticates that login, while a different socket forwards the constrained signer. Missing verified requester or destination context refuses signing. Version one supports `ntw` destinations and refuses delegated root.

The default job lifetime is 600 seconds and the default budget is one issued signature. A failed login can consume that signature. An explicit larger budget must remain positive and finite. Lock, expiry, disconnect, and cancellation end future signing; they cannot revoke an already authenticated SSH session or guarantee termination of a detached destination command.

## Sessions reuse transport while jobs stay separate

The session supervisor owns one private SSH master and control socket. Session lifetime defaults to 600 seconds. Reuse never extends its deadline, adopts an ordinary master, or silently authenticates after master death.

Each job has a private forwarded endpoint and its own signer. Effective job expiry is bounded by both its requested lifetime and remaining session lifetime. Opening a missing session requires a separately announced initial authentication.

The combined PIN card approves one verified request. Its private one-use PIN handoff expires within five seconds or the earlier job deadline. Consumption, cancellation, lock, disconnect, and expiry prevent reuse. Cold transport authentication remains separate from warm onward signing.

Ordinary herdr masters and their SSH settings remain outside this feature's ownership. A requested desktop connection opener remains separate work in the [intent map](../context/intent-map.md).

## Release identity includes the pinned OpenSSH build

The feature uses a narrow OpenSSH agent patch and a pinned 10.6p1 source build. The agent leaves upstream host/session binding and destination checks in place. Production bundles and dummy-provider proof bundles are distinct; the installer rejects proof bundles as production inputs.

Source completion, inactive artifact preparation, installation, and hardware acceptance are separate results. Optional feature releases include `ssh-seat-session`, `ssh-seat-job`, and `ssh-seat-remote`. Ordinary releases do not require a seat bundle. Release manifests bind runtime files, caches, build inputs, and helper capability.

An OpenSSH update requires reviewed compatibility work and renewed compiled proof. The old private agent must not silently continue against an incompatible installed version. The [feasibility report](../../plans/ssh-seat-signing-feasibility.md) retains exact source/signature hashes, measured test results, and historical proof limitations.

## Recorded live observations have narrow scope

The [laptop machine record](../../machines/omarchy-legion-laptop.md) and [October 29 privilege handoff](../_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md) supersede blanket claims that no later feature was ever installed. They establish only their named operations. A remote privilege command approval does not establish delegated SSH-signing acceptance.

Keep direct laptop baselines separate from delegated results. The remaining runbook requires all four delegated routes, at least two successive jobs per destination, observed labels and input counts, transfer routing and hashes, and isolated refusal/cleanup cases. It also requires rollback evidence. No new installation, shell restart, or key use occurred during this documentation migration.

## Evidence

- Code: [job runtime](../../lib/seat_job_runtime.py), [session](../../lib/seat_session.py), [session runtime](../../lib/seat_session_runtime.py), and [PIN handoff](../../lib/seat_pin.py).
- Build: [agent inputs and builder](../../ssh/seat-agent/build.sh); [installer](../../install.py).
- Tests: [PIN handoff](../../tests/test_seat_pin.py), [session runtime](../../tests/test_seat_session.py), [job isolation](../../tests/test_seat_session_jobs.py), and [compiled session proof](../../tests/test_seat_session_proof.py).
- Artifacts: the completed reuse build recorded an authenticated production bundle and inactive release. Those historical artifacts are not a newly staged candidate or deployment approval.
- Verified: 2026-11-02 through read-only source, completed-plan, machine-record, and handoff inspection. No new runtime or physical acceptance ran.

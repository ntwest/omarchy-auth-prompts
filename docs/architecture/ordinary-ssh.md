---
kind: architecture
status: active
owner: ntw
created: 2026-11-07
last_verified: 2026-11-07
---

# Ordinary SSH uses a separate scope for each root request

Supported enrolled SSH sessions can request root approval at the source seat without manual route opening. The ordinary login shell keeps its normal lifetime. Each root request still requires existing broker policy and fresh approval.

## The launcher supplies routing context without granting authority

The release-installed launcher handles ordinary enrolled `ntw` calls, including supported terminal and port options. Unsupported forms, unrelated hosts and other users pass to `/usr/bin/ssh`.

The source selects its root-enrolled seat and configured enrolled key. It uses the identity path selected from enrollment for its independent carrier, even when ordinary SSH configuration skips identity selection because a master already exists.

A private reverse Unix socket carries bounded acquisition and completion records. It carries no commands, credentials, approval signatures or program output. A private session hint nominates the route; root enrollment and native checks establish authority. The target validates enrollment and socket/session bindings before creating a transient scope.

The seat and target can have different policy generations. The session hint correlates the source control exchange; it does not set the target's policy generation. Native inbox setup uses the target generation from the exact root-owned route, key and broker mapping. It leaves the seat's local authorization policy unchanged.

The normal shell remains outside that scope. Only the individual hinted `pkexec-queued` invocation enters the existing command-approval path. The original requester keeps its output and exit status. A successful SSH authentication grants no root permission.

## Selection and cleanup preserve uncertain outcomes

Existing remote scopes retain their broker path. A local classification with a hint selects the on-demand adapter. Once selected, malformed context or unavailable routing refuses; it cannot silently fall back to local Polkit or another seat. A request without a hint keeps the existing local authentication path.

Completion observations do not replace verified native status. Uncertain commands are never replayed. Cleanup can close a fresh owned route on abort before target readiness, or an owned route after validated completion. Once readiness may have reached the target, unresolved work retains its bounded status and cleanup path.

When requester and target are the same machine, completion recovery uses that broker's live native requester proof. That proof verifies the target's current policy and durable submission. The target's signed challenge and answer retain the same exact generation. The seat's separate counter is not substituted for it. Routes with a different requester retain explicit generation constraints.

The existing blocking cold connection/key dialog has no cancellation handle. It can continue to completion or timeout after carrier disconnect. A cancelled cold open that later succeeds attempts to close only its fresh route; failed cleanup remains unresolved.

The source listener now owns a non-daemon server worker. Teardown shuts down its accepted sockets, then waits for in-flight acquisition and cleanup before removing the listener. A cold open can therefore delay teardown for its existing bound of up to 240 seconds. This prevents abandoned cleanup; it does not make the dialog immediately cancellable.

Coordinator state transitions claim each route close once. Runtime and native-status calls stay outside that state lock. An unfinished or failed close cannot acknowledge release or permit reuse.

A typed refusal before any route open can leave the same listener available for a fresh request. A generic transport failure or unsuccessful open does not prove absence. It retains unresolved state and blocks reuse. Neither case replays a command.

## Recorded installation covers one ordinary SSH root case

Release `20261107-ordinary-ssh-a754a36` was verified on all four machines. Main-to-Legion `pkexec-queued /usr/bin/true` returned exit zero without manual route opening. The temporary route closed and the queue emptied. This is bounded acceptance, not the full physical matrix. The [deployment architecture](remote-privilege-deployment.md) records the later repaired versions and main's generation-three restoration.

Two further main-to-Legion requests completed in one surviving shell on November 7. A later cancelled card returned status 69, followed by the owner's report of a missing approval popup on a subsequent request. The [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) preserves terminal results and their limits.

The repaired generation-three main seat later cancelled a Legion request after PIN submission, returned status 69 without interruption, and approved a fresh distinct request in the same shell. Main's route list and authentication queue emptied after each. This accepts that cancellation-and-reuse path with key 0407. Concurrent physical queue progression, expiry, disconnect and locked-seat acceptance remain open. The [roadmap](../../plans/README.md) keeps those cases separate from Asus-target, other-seat, second-key and recovery checks. The [deployment architecture](remote-privilege-deployment.md) retains exact release hashes, rollback history and test counts.

## Evidence

- Code: [source coordination](../../lib/privilege_ssh_session.py), [control client](../../lib/privilege_ssh_client.py), [target entry](../../lib/privilege_ssh_entry.py), [wrapper](../../bin/pkexec-queued), and [packaging](../../install.py).
- Tests: [source session](../../tests/test_privilege_ssh_session.py), [control client](../../tests/test_privilege_ssh_client.py), [target entry](../../tests/test_privilege_ssh_entry.py), and [repeated-request and teardown composition](../../tests/test_privilege_ssh_acceptance.py).
- Requirements: [ordinary SSH design](../specs/2026-11-06-ordinary-ssh-root-approval-design.md) and [partially accepted implementation plan](../plans/2026-11-06-ordinary-ssh-entry-implementation.md).
- Source: `679c7a2` implements entry; `a754a36` fixes carrier identity selection; `e8b9c37` records live acceptance.
- Verified: 2026-11-07 through read-only source and committed deployment-record review. No new physical acceptance ran during this migration.

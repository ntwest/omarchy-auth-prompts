---
kind: research
status: retired
owner: ntw
created: 2026-11-03
last_verified: 2026-11-03
---

# Remote privilege work review after the owner stopped implementation

> **Retired 2026-12-01.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

I turned an installation request into an in-place migration project and a large test environment. The user-facing feature still lacks complete end-to-end acceptance. Neither machine received the new feature during this installation attempt.

The owner has stopped implementation and installation. This report records the existing work and reviews it. It does not authorize further code changes, deployment, or execution of the older upgrade plan.

## What the feature is supposed to do

The intended feature lets the owner approve a specific privileged command on another machine. The prompt should show the requester, target, command, selected key, and expiry. Approval requires the selected security key's PIN and touch. The original caller should receive the real output and exit status.

The system separates three responsibilities:

| Component | Purpose |
| --- | --- |
| User CLI and checked SSH connection | Carry a request between enrolled machines without silently opening another connection. SSH transport alone grants no root authority. |
| Seat controller and Quickshell prompt | Present verified request details and obtain approval from the selected key. A live controller must be verified before approval can proceed. |
| Native root Broker, Launcher, and outcome store | Enforce root-owned policy, execute the approved command, retain output ownership, and record whether execution actually started and how it ended. |

The durable command record matters because losing a window or connection must not turn a running command into a claim that nothing happened. The generation counter and measured polkit policy prevent stale approval state from authorizing a different runtime.

Delegated SSH signing is a separate feature in the same repository. It gives an onward SSH job a constrained signer. It is not the same operation as approving a root command. Sharing keys, prompts, and transport helpers made these boundaries harder to explain, but does not make their acceptance results interchangeable.

Sources: [remote privilege architecture](../architecture/remote-privilege.md), [seat-signing architecture](../architecture/seat-signing.md), [CLI runtime](../../lib/privilege_cli_runtime.py), and [native Broker](../../privilege/native/broker_server.cpp).

## What I added beyond that feature

I built an in-place root upgrader because initial enrollment refuses to overwrite an existing installation. The owner had selected building and testing that upgrade path before installation. That authorization explains the initial direction. It does not excuse letting it dominate the work or failing to revisit reinstall as the simpler alternative.

The upgrader preserves service identities, routes, grants, key handles, command outcomes, and generation counters while replacing privileged code. Its Python coordinator plans the transaction, records backups and progress, and controls resume or rollback. Native code supplies evidence that old services, authentication processes, namespaces, and command ownership have reached a state where replacement is allowed.

That led to compatibility inventories, native receipts, process and namespace handles, historical policy records, publication locks, crash recovery, and coordinated participant generations. These mechanisms have a reason within an in-place migration. They are not all prerequisites for a deliberate fresh reinstall.

I also built a test environment. It contains desktop package installation, a real Wayland session, Quickshell, a software FIDO token, two connected guests, release copying, SSH setup, and planned active-job and generation-mismatch tests. Much of the recent work fixed this environment rather than the feature: journal parsing, ISO ownership, directory and file modes, disk resizing, and SSH startup ordering.

A filename-based inventory at review time contains 15 upgrade production files, 19 upgrade lab files, and 23 upgrade test files. Together they contain 38,059 physical lines. This counts current files selected by upgrade-related names. It is not a count of newly added code or the complete feature.

Sources: upgrade design and plan (retired 2026-11-07, removed 2026-11-14; in Git at `ce94c33`), [coordinator](../../privilege/packaging/upgrade.py), [native upgrade guard](../../privilege/native/upgrade_guard.cpp), and [paired guest setup](../../privilege/lab/upgrade-pair-guest.sh).

## Why this took so long

I treated preserving every piece of the existing root installation as a migration requirement before establishing whether that was worth the cost. I should have explained the reinstall alternative before investing in the upgrader.

I inspected the actual installed state too late. Main was disabled at epoch 6. The guest cases initially exercised other states. Adding the disabled case then exposed two production assumptions: an owned authority record might be absent, and the lifecycle epoch could exceed the installed policy generation. Both fixes are now tested, but the late discovery caused repeated candidate builds and guest runs.

I coupled upgrade verification to a growing desktop test environment before the normal user path had worked end to end. Each environment failure led to another fix, review, source snapshot, and boot. Parallel workers accelerated individual pieces but did not shorten that dependency chain.

I also communicated test counts and local progress more clearly than the central fact: the requested installation was still not delivered. This was a failure of scope control and sequencing, not a lack of owner approval.

## What the evidence actually establishes

| Area | Established result | Limit |
| --- | --- | --- |
| Earlier direct command path | Five accepted isolated software-seat guests covered a bounded command path. | They do not establish the complete current CLI, desktop, and physical-key product. |
| Latest native upgrade code | Format, strict build/lint, and all 92 native tests passed. | This is not a live installation result. |
| Fixed upgrade candidate | All 13 root upgrade and recovery cases completed with guest exit 0. | Collections retain `accepted:false`; paired approval, active-job conservation, and generation-mismatch acceptance remain separate. |
| Laptop public runtime | Its captured 37-role inventory passed an isolated upgrade using synthetic main topology. | This does not establish the laptop's actual root configuration or route acceptance. |
| User release | All 130 candidate user artifacts match existing full-feature release `fb2b2dd`. | The release was not activated by this attempt. |
| Project tests | A serial checkpoint passed 4,366 tests, with 171 skips. | The final lab file-mode edit happened during that run; it has a separate 32-test pass. This is not a byte-identical final frozen-source gate. |
| Current paired desktop path | Guest setup and software-token enrollment have partial evidence. | No completed paired PAP2 approval or real privileged job was demonstrated. |
| Live machines | Main was inspected read-only: disabled, epoch 6, old Broker active. Laptop inspection requests were dismissed. | Neither machine received the new root or user activation. |

The fixed root candidate is `8422cc2a0cf54eb60d66cd97b25559e06628e802e4376b0259ae4be279590e8d`, built from controlled source `99aae45b67dd518d737bb6d61324e3f0e2a0e3b1`. Its source-manifest SHA256 is `9551905b2bbdc8c8e97365f347406328580802a02c2b72188bbfdbb8311346fb`.

Evidence remains in `.privilege-build/root-upgrade-disabled-policy-binding-20261103/matrix-results.json`, its `user-release-compatibility.json`, `.privilege-build/root-upgrade-integrated-final-20261103/checkpoint.json`, and the [earlier accepted proof](../../../proof/2026-11-01-direct-queued-software-seat-proof.md). Failed attempts remain failed. No software-token result is physical-key acceptance.

## Review findings that matter

1. **The installer has no completed reinstall path.** Initial enrollment uses exclusive creation and rejects existing destinations. Running it again is not a reinstall. A deliberate teardown and fresh enrollment procedure is needed; another general migration engine is not. See `privilege/packaging/install-root.py:379` and `:936`.
2. **Staging can retain a stale publication lock after a crash.** The lock is an exclusively created file, removed only during normal cleanup. A process crash can leave future staging blocked. This needs a defined recovery procedure or a kernel-released lock before relying on unattended staging. See `privilege/packaging/install-root.py:1519`.
3. **Route close can leave partial state.** It closes the local inbox, remote route, and local route in sequence. A failure partway through has no coordinated reconciliation in this method. Its recovery behavior needs explicit verification. See `lib/privilege_cli_runtime.py:305`.
4. **The stopped lab tree contains an unfinished diagnostic risk.** A review flagged SSH stderr capture while opaque key-handle data is supplied on stdin. A peer could echo that data into the retained diagnostic. No leak was observed. The code was left unchanged after the stop; it is not a release-ready lab change. See `privilege/lab/upgrade-pair-enrollment.py:348`.

The independent native review found no additional actionable defect in its assigned scope. It withdrew a proposed finding about maintenance advancing the epoch with committed jobs. Maintenance intentionally preserves jobs. The upgrade coordinator separately blocks replacement for positive job counts. Changing maintenance to require zero would conflate those operations. See `tests/test_privilege_lifecycle_executor.py:750` and `privilege/packaging/upgrade.py:1471`.

This was a cross-component source and evidence review, not an exhaustive proof of every existing helper or a successful runtime acceptance test. No code was fixed during the review.

## What a smaller reinstall would involve

My recommendation is to set the in-place upgrader aside and use a bounded, supervised reinstall. That means accounting for live feature-owned work, backing up the existing feature state, restoring local authentication, removing the old feature-owned installation, and enrolling the current feature on both machines. The procedure should preserve the owner's ordinary SSH keys and connections.

A genuinely fresh enrollment may create new service identities and archive old feature history. Preserving the old service identities, outcome store, and generation domain instead is migration work. That distinction must be explicit; deleting a counter while retaining the old authority is not a clean reinstall.

After reinstall, verification should follow the actual user path: load the correct UI, approve one real command on the existing route, check output and exit status, then check close and disconnect behavior. The software-token lab is not the product and should not become an open-ended prerequisite for this supervised route.

These are recommendations only. The owner's latest instruction is to stop and review. All installation, implementation, and test execution remain stopped.

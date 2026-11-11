---
kind: archive
status: retired
created_at: "2026-10-29T19:02:36Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "c6ec99c6d24a802392cc5640c5807bd3a5ae8cdf"
supersedes: "2026-10-29-085836-reusable-connection-live-verified.md"
handoff_reason: "user_requested"
host: "codex"
created: "2026-10-29"
last_verified: "2026-10-31"
---

> **Retired — superseded by `docs/handoff/2026-10-31-203512-activation-prerequisites-integrated.md`.**


# Parallel privilege build paused with committed components

The owner requested a pause, commits, and cleanup. Reviewed components are committed; the ordinary-SSH approval flow remains incomplete. Nothing was installed or changed in live services during this build session. All root execution was confined to disposable VMs. No host-root commands, production SSH authentication, or physical FIDO tests ran.

## Agent Index

- Goal: Use an ordinary SSH login and a fresh Main-local approval scope, borrowing a checked ordinary-user SSH connection while approving each privileged command separately.
- State: Paused by the owner. The coordinator and worker branches hold committed components; production composition and acceptance remain unfinished.
- Next: Resolve the recorded native lint findings, then stage production lifecycle inputs for the real-root activation-handoff VM proof.
- Safety: Do not resume work or authentication until requested. Never replay completed live requests from the predecessor handoff.

## Goal

The accepted user path is an ordinary SSH login to Main, followed by `privilege-seat enter --seat laptop --key 0407 -- /bin/bash -l`. Laptop first opens a checked, persistent approval controller and control passenger. Every privileged command needs a fresh approval. The ordinary terminal remains the user's terminal.

The current build is source work. Installed baseline `df471d8` is unchanged. The predecessor archive records its completed live requests and connection cleanup; do not repeat them.

## Done

- Integrated the parallel entry/runtime, fresh PTY and S2 scope, status adapter, prepared-output, recovery, and UI components. The UI source moves Job ID into Diagnostics and uses eight consistent phases. This UI has not been deployed here.
- Integrated prepared-authority closed startup, the pending-transaction helper, bounded closed-broker proof, matching-acknowledgement seat gates, durable authentication records, outcome settlement scanning, and initialized-ledger/history handling. A profile-prepare lock deadlock was fixed by releasing the parent lock before invoking the helper that takes the same lock.
- Integrated queued original-owner POR, retained kernel peers, one-use proof reservation, cancellation/query handling, and direct PRAQ/PTXQ/PIPB/PIPV prepare/output components. Direct binding retains the actual held job and original stdout/stderr writers; it keeps stdin closed. The complete direct wire chain still needs a real VM positive proof.
- Integrated PIC Python codecs and the held-scope inbox client, including matching PICV before inbox-enabled release. Python does not grant native controller authority.
- Reviewed and documented the direct output-binding wire contract in the native integration plan.
- Isolated crypto proof passed eleven required checks, including SIC and SRC software signature domains. These are codecs and verification data, not a completed controller/grant issuer.
- Isolated queued-POR VM proof passed sixteen checks: exact original owner, cancellation, scope closure, cgroup drift, and real borrowed-scope expiry with the original process alive. Both the parent lease and child deadline expire in that expiry case; it does not prove an independent ten-minute child cap.

## Not done

1. Final native strict lint still has findings. They include direct optional-access guards, unnecessary moves of `OwnedJob`, missing direct includes, const/initializer fixes, and small function-complexity refactors. The full diagnostic log is retained. Do not suppress checks or weaken thresholds.
2. Actual PAHT activation-handoff VM success is unproved. The closed worker branch has committed PAHT/helper, reply-failure recovery, and a lab prepare adapter. The lab still lacks staging of production root-policy/public-enrollment producers and the real lifecycle prepare/publish path. Existing authority fixtures call active-only setup. Do not fabricate those root sources and call that production lifecycle acceptance.
3. Launcher authentication-ledger hooks remain unwired. Write prepared evidence after the durable prepared outcome and before challenge exposure; persist authenticating before polkit parent registration; mark settled only after native proof. Unknown execution is never NotStarted. Historical authentication retirement still needs pairing with terminal outcome proof.
4. Native PIC registration/held-PILA dispatch, root-supervised Laptop controller, checked persistent passenger, Main relay, SIC issuance, and role-loss handling remain missing. PIC is currently codec/client work.
5. Native PIF mailbox/freshness sessions, the bounded freshness-target adapter, controller/entry composition, and general wrapper dispatch remain missing. The CLI still defaults to `UnsupportedTransport`.
6. Onward Main → Laptop → Basement needs actual SRC grant issuance, the native mediator and four passengers, and PIOA/PIOR output barriers. SRC codecs alone grant no authority. Never add Main → Basement SSH.
7. Root-policy generation restaging, real epoch transitions, restart/reboot/crash coverage, complete candidate pins, and final acceptance matrices remain unfinished. Preserve exact common-generation equality; never reset epochs or widen guards to pass.

## Failed approaches

- A generated VM broker key initially differed from the enrolled policy pin. Binding policy to the generated guest public blob fixed software signing.
- The closed-status fixture exited after replying, creating a POLLHUP refusal race. An explicit stop pipe keeps it alive through the real bounded proof; repeated checks passed.
- The expiry fixture initially serialized a two-minute policy lifetime despite requesting four seconds, and its control wait was too short. The final fixture serializes the actual lifetime and extends only the expiry control wait.
- User namespaces do not prove the required root Unix peer. Keep the real root-peer check and use the isolated VM.
- Generic relay capability belongs to a fixed launched relay, not the ordinary wrapper. Direct preparation uses a separate private context and the real retained original peer.
- Default clang-format from the repository root uses the wrong style for external native test paths. Use the explicit `privilege/native/.clang-format` as the project gate does.

## Decisions

The original scoped wrapper remains requester and output recipient. Main's local F controller is a separate kernel identity outside S2. No copied ticket, signed tuple, Python object, or relay identity replaces the original owner.

Commands borrow their existing SSH lease without renewal or closure. Interactive scopes are bounded to ten minutes; each command gets a fresh two-minute approval. A failed or missing controller refuses before hardware. Committed jobs retain their outcome and are never retried or killed to simplify lifecycle cleanup.

## Current state

Coordinator branch: `ssh-seat-signing-design`; source checkpoint before this handoff: `c6ec99c6d24a802392cc5640c5807bd3a5ae8cdf`. All worker changes are committed. The pre-existing untracked `privilege/native/build/` remains untouched. Generated proof evidence is intentionally retained.

Worker branches and clean worktrees are preserved for resume:

- `privilege-command-inbox` at `85d5ab4`, in `/home/ntw/.codex/worktrees/cmdinbox/omarchy-auth-prompts`; direct source is integrated into the coordinator.
- `privilege-parallel-scope-vm` at `89f5b7b`, in `/home/ntw/.codex/worktrees/318e/omarchy-auth-prompts`; the sixteen-check fixture is integrated.
- `privilege-inbox-python` at `05c5284`, in `/home/ntw/.codex/worktrees/inboxpy/omarchy-auth-prompts`; reviewed Python work is integrated.
- `privilege-closed-runtime` at `cf51f79`, in `/home/ntw/.codex/worktrees/closed/omarchy-auth-prompts`. Its foundations and prepare-lock fix are integrated. PAHT commits `a85c039`, `0e12a45`, and lab adapter `cf51f79` are not integrated. Restore their handoff-only CMake/gate registrations when adding the helper files; the coordinator removed premature references to absent files.

Docgraph MCP transport closed during this session. Local CLI checks use the explicit coordinator path. The existing baseline has nineteen known issues and no new issues. No context bootstrap or unrelated documentation cleanup was performed.

## Verification

The integrated native build and seventy-one CTest tests passed. The final full native gate found outstanding strict lint; its log is authoritative and completion is not claimed.

The final Python gate passed. Final repository tests passed: 3,097 Python tests, 171 skips, and five existing fork deprecation warnings; JavaScript and shell tests also passed. The native build and all 71 CTest tests passed. Native strict lint remains failing as recorded above.

The sixteen-check VM evidence is in the worker evidence directory. It proves that frozen component tree, not the coordinator's newer direct prepare or lifecycle composition. The eleven-check crypto proof also predates later source-closure edits; refresh it for final candidate acceptance.

## Pointers

- `docs/plans/2026-10-29-remote-privilege-parallel-delivery.md`
- `docs/plans/2026-10-29-privilege-native-integration.md`
- `docs/plans/2026-10-29-privilege-native-lifecycle.md`
- `docs/plans/2026-10-29-privilege-lifecycle-recovery.md`
- `.superpowers/sdd/2026-10-29-remote-privilege-parallel-delivery/progress.md` — detailed commit, review, and failure record.
- `.privilege-build/pause-native-final.log` — final strict native diagnostics.
- `.privilege-build/pause-native-tests.log` — native functional checks.
- `.privilege-build/pause-python-gate.log` — Python lint/type checks.
- `.privilege-build/pause-full-tests.log` — final Python, JavaScript, and shell checks.
- `/home/ntw/.codex/worktrees/318e/omarchy-auth-prompts/.privilege-build/evidence/queued-por-expiry-green-20261029-184829/` — sixteen-check report, serial, and frozen manifests.
- `docs/_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md` — installed baseline and completed live request history.

## Resume steps

1. Confirm the owner wants to resume. Read this handoff and inspect coordinator/worker status. Preserve the existing native build directory and user SSH sessions.
2. Fix the final native lint findings without weakening checks. Run the project-specific native gate from `privilege/native`, then the Python gate and repository tests.
3. Stage the production lifecycle policy/enrollment producers in an isolated real-root handoff VM. Prove pending → acknowledged → reply-success → open admission, reply-write failure without epoch mutation, competing handoffs, and witness drift.
4. Wire the launcher ledger hooks and prove the real direct PRAQ → PIRO → PTXQ → PIPB chain. Keep the exact original owner, held job, four target facts, output barrier, and closed stdin.
5. Finish native PIC/PIF/controller and CLI composition before onward role/mediator work. Follow the frozen plan; do not add generic relay authority or local-auth fallback.
6. Refresh candidate pins and source-frozen evidence, complete the full matrix, and prepare a concrete reviewed release before any installation or physical authentication.

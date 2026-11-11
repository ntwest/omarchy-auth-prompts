---
kind: archive
status: retired
created_at: "2026-10-31T20:35:12Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "eef71f723cb88e182f18b322aca2424bc180b2f8"
supersedes: "2026-10-29-190237-parallel-build-paused.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-10-31"
last_verified: "2026-11-01"
---

> **Retired — superseded by `docs/handoff/2026-11-01-031846-launcher-proof-needs-broker-output.md`.**


# Activation prerequisites integrated; ordinary SSH delivery remains unfinished

The coordinator now includes reviewed activation-handoff integration and the production repairs exposed by disposable VM testing. The owner resumed source work with subagents on October 31. No live installation or authentication service changed during this work.

## Agent Index

- Goal: Complete ordinary-SSH remote command approval while retaining the original requester and a separate checked seat controller.
- State: Reviewed source checkpoint; ordinary-SSH composition and full acceptance remain unfinished.
- Next: Read the final source/evidence checkpoint, then continue Task F wiring and the remaining acceptance matrix.
- Safety: No host-root, physical FIDO, live SSH authentication, shell restart or rollout ran. Never replay completed requests or replace unknown outcomes with retries.

## Goal

Follow the existing parallel delivery and native integration plans. The ordinary terminal remains the original requester and stdout/stderr recipient. Main's controller is a separate kernel identity outside S2. A checked SSH transport does not approve a command.

## Done

- Ported the missing PAHT helper, wire and lab adapter while preserving the coordinator's later recovery and scope work. Registered the required `native_admission_handoff` payload and fixed root installer destination.
- Repaired strict native lint without suppressions. Native post-ack recovery enters maintenance without advancing the epoch, preserves permitted mode metadata, and settles authentication and retained outcomes. It covers the reviewed reread, witness, encode and send failure paths.
- Repaired lifecycle locking so safe root-owned ancestors can be 0755. The fixed private leaf stays 0700; the lock remains root-owned 0600, single-link and opened without following symlinks.
- Added production broker readiness before unchanged witness checks. After the service-start command succeeds, readiness has a ten-second grace period. Each query uses at most one second or the remaining time; polling waits between attempts. Unsafe, malformed or open status refuses immediately.
- Repaired queued `POLLIN` plus `POLLHUP` handling in both native reply clients. Packets still undergo existing validation. HUP alone and failed write/connect paths refuse. Each client has deterministic old-behavior failures in ten runs and corrected-behavior passes in ten runs.
- Added the missing fresh authority-record byte comparison before acknowledgement. The authority-owned reader verifies the current enabled record against the loaded active instance and the published raw digest under the existing lifecycle lock. Actual positive activation and authority-drift refusal now pass with that fix.
- Preserved master's `363c859` cleanup correction without dropping the coordinator's newer tests. Connection notices were already represented by `748c542` and were not applied twice.
- Built exact-byte observer-log transport after journald stripped a trailing space from a negative-case log. Canonical base64 framing, original SHA, bounds, sequence and trusted-sender checks precede output. Substantive guest attestation remains with the trusted parent process.
- Updated the roadmap and architecture, preserved the primary checkout's unrelated edits, and audited 88 local branches and 88 worktrees. Dirty alternatives and proof artifacts remain intact.

## Not Done

- The ordinary CLI still defaults to `UnsupportedTransport`. Native controller/inbox/freshness composition, authentication-ledger hooks and the real original-owner direct output chain remain incomplete.
- Onward role, grant, mediator and output work remains separate. Do not introduce a Main-to-Basement SSH shortcut.
- Sequential duplicate refusal does not prove concurrent handoff serialization or dispatch ordering through successful reply. Crash/reboot cases, other fault boundaries, live committed jobs, source-generation restaging and the full physical seat/key/target matrix remain acceptance work.
- The VM prerequisite stages the approved recovery-policy artifact before capture; real enrollment republishes identical bytes. Fresh production onboarding must still automate that ordering.
- No release was prepared for unattended activation. The installed marker was last checked as `df471d8`; this is not a full fleet drift audit.
- M4 still has no boot implementation in the reviewed integration trees. Its separate USB-first/PIN proposals need reconciliation before boot work.

## Failed approaches

The earlier fixture-only startup wait was diagnostic and excluded from acceptance. Production readiness now owns waiting. Exact-byte integrity failures remain failed reports. The rejected root-drift log was never normalized, reconstructed or relabelled as passed.

Earlier capture drift, the `/run` ancestor-mode defect and both reply/HUP races are recorded in the ledger and archived attempts. Do not reset epochs, restore pending records, fabricate authority inputs or weaken guards to reuse an acknowledged fixture.

## Decisions

Committed jobs keep their outcomes. They are not killed or replayed to simplify cleanup. Native post-ack recovery preserves the epoch. Outer lifecycle cleanup is a separate explicit transition and must not be confused with that boundary.

The older `remote-auth-bridge` worktree is a separate overlapping implementation. Preserve it and reconcile requirements selectively. Companion packaging and screen/boot UX drafts are planning inputs, not completed runtime work.

## Current state

Worktree: `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design`; branch: `ssh-seat-signing-design`. The checkpoint contains the reviewed source prerequisites. Consult the ledger for commit and merge state.

The primary master checkout contains user edits plus the requested staged roadmap/architecture updates. Do not sweep those files into coordinator commits. The pre-existing untracked `privilege/native/build/` remains untouched.

On the owner's later cleanup request, the guarded tool removed the four master-merged worktrees and branches `c1-ssh-turns`, `c2-key-busy-turns`, `c2-live-fixes` and `m4-boot-unlock`. No live herdr pane used those paths. C1/C2 authored ignored records were preserved first in verified archives committed at `7d48cb4`, under `docs/_archive/worktree-records/`. The repository now has 84 branches and 84 worktrees. All 11 known dirty worktrees remain; no dirty or unmerged worktree was removed.

## Verification

The native gate passed strict lint across 155 files and all 74 CTest tests. The final Python gate passed Ruff and basedpyright with no errors, warnings or notes. After the final source freeze and VM aggregate, the full serial repository refresh passed 3,207 Python tests with 171 skips; JavaScript and shell tests also passed. The earlier failed run exposed a formatting-sensitive authority contract test. Its regex now tolerates whitespace while retaining the exact two accepted paths and empty case arm. Independent review found no actionable issue in that correction.

The dynamically loaded packaging lifecycle module retains 19 pre-existing standalone typing diagnostics. A baseline comparison found no new diagnostics from the startup change. The authoritative project gate and explicit observer, codec and test checks passed.

The codec workset passed 421 focused tests with five skips, including 84 fixture/codec cases under authenticated Bash 5.2. Scoped C++, Python and Bash reviews, plus the production integration review, have no unresolved findings.

The aggregate at runtime closure `50e6829adab7b1e0a215efeffd71108da92dc1cfbe87aae66376eea81d6fc1b9` exposed the missing fresh authority-record digest comparison. Its failed report remains intact. The repair passed the native gate and independent review.

The next aggregate, at runtime closure `4a8247e50b96602927436a8ac26a9e07c358504ec0241164f14a4c21cdfb0dea`, passed activation and all three drift variants. It stopped at the send-failure outcome-store comparison. That observer counted the native store's new `outcomes.lock` as a record and did not retain the exact inventory and trace before the assertion. Its failed report remains intact.

The corrected observer excludes only that exact infrastructure lock from record conservation and separately validates its metadata and empty content. Every other file remains compared. It passed one isolated send-failure guest, then the complete five-fresh-guest aggregate passed at runtime closure `001b200be6e988821da8af26833905c3a50b963493c62664125777bcc9742e14` and candidate `0d29c5f27c3f5003078c24e063b0a4ddb2842eed6407c3a9d02dd0e87f905b9c`. All five reports and every required trusted check are true; aggregate exit is zero.

The final retained trace independently shows broker PID 942 sending `PAHA` and receiving `EPIPE`. The native epoch and acknowledgement remain intact, and classification stays closed. Full inventories show only the validated empty lock was added. No committed job existed. Every case's raw-log hash and evidence inventory verified, and post-run source/native checks passed. No QEMU remains active.

Older positives remain evidence only for their exact source and candidate. Prose edits do not change the enforced runtime closure; the all-tracked supplement is separately labelled.

## Pointers

- `docs/plans/2026-10-29-remote-privilege-parallel-delivery.md`
- `docs/plans/2026-10-29-privilege-native-integration.md`
- `plans/README.md`
- `docs/architecture.md`
- `.superpowers/sdd/2026-10-29-remote-privilege-parallel-delivery/progress.md`
- `.privilege-build/resume-20261031/activation-vm-report.txt`
- `.privilege-build/resume-20261031/activation-final-five/case-summary.json`
- `.privilege-build/resume-20261031/activation-final-five/native-boundary-summary.json`
- `.privilege-build/resume-20261031/admission-reply-native-gate-final.log`
- `.privilege-build/resume-20261031/final-repository-gate-4.log`
- `.privilege-build/resume-20261031/final-repository-tests-3.log`
- `.privilege-build/resume-20261031/auth-worktree-audit-20261031.txt`
- `.privilege-build/resume-20261031/auth-dirty-worktree-supplement-20261031.txt`
- `.privilege-build/resume-20261031/auth-cleanup-ignored-artifacts-20261031.txt`
- `.privilege-build/resume-20261031/worktree-salvage/archives.sha256`

## Resume steps

1. Read this handoff and the ledger. Inspect the current branch, staged changes and exact frozen manifests. Do not redo accepted component work because old task checkboxes remain unchecked.
2. Read the actual final repository and VM reports. Keep every limit attached to its exact source and candidate. File names alone do not prove passed checks.
3. Complete remaining lifecycle acceptance, ledger/direct output and controller/CLI composition in dependency order. Continue the existing plan's unfinished Task F.
4. Preserve dirty alternative work, signed inputs and worker proof artifacts. Refresh guarded cleanup status and check ownership before any removal.
5. Prepare a separately reviewed release and supervised acceptance before installation or physical authentication.

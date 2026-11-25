---
kind: archive
status: retired
created_at: "2026-11-22T23:16:22Z"
owner: "ntw"
branch: "master"
scope: "touch-only-rollout"
worktree: "/mnt/work/projects/omarchy-auth-prompts"
base_commit: "7e352b03e07b2ee038cc45ec362bece319df5283"
handoff_reason: "agent_switch"
host: "codex"
created: "2026-11-22"
last_verified: "2026-11-25"
---

# All four hosts are updated. Two live approval paths still fail.

> **Retired — superseded by `docs/handoff/2026-11-25-151734-seat-key-service-live-rollout-on-main.md`.**

## Goal

Give Claude the evidence needed to diagnose the touch approval failure and the borrowed SSH refusal. Complete live acceptance only after the relevant path is understood and the owner is ready for each prompt.

## Done

- Local master merged the rollout work and the previously uncommitted notice and UI work at `7e352b0`. The four hosts run that root and user release. Nothing was pushed.
- Root payload and loaded service hashes matched. User file drift was empty. All four brokers reported open admission and zero committed jobs. Six approval keys remain on each of the 12 routes. Generations remain Main 4, Asus 2, Legion 3, Basement 2. Main alone uses touch approval. Basement is target-only.
- Reloaded the desktop on all four hosts, including Legion after unlock. Main, Asus and Legion reported their approval seats ready. Rollback backups are present under `/var/lib/omarchy-privilege-staging/manual-rollout-7e352b0/` on each host.
- The merged release passed lint and type checks, 4,920 Python tests, 21 QML tests, and the shell and JavaScript suites. There were 210 Python skips. The identical native source and native tests passed all 94 native tests. Earlier synthetic guest work proved successful borrowed touch approval with a signed exit. Physical acceptance remains open.
- Before deployment, authenticated offline recovery archived the prior stuck request `28cc7506ee822d38c4412c0381320d99` and preserved its durable `signaled` outcome. An exited zombie under the old broker had blocked the idle check. Commit `4fb1ca3` lets that check accept only a verified exited zombie with the expected parent. Main reactivated at generation 4 without replay.

## Not yet done

Establish why the Asus seat’s touch signer failed and why the card displayed PIN wording during that attempt. Determine where the source-side acquisition failed for the borrowed Main-to-Asus request. The legacy PIN signer was never reached. The checked connection lifetime case, genuine PIN fallback, and remaining physical key and route cases still need live proof.

## Failed approaches

**Asus → Main direct approval with 0408.** Ran the installed `privilege-test-remote --on main --key 0408` for its fixed `/usr/bin/true` in a transient Asus user service. SSH login completed. The owner then saw **“Seat approval security-key PIN.”** The Asus seat logged `approval_signing_started`, helper stage 7 error `-43`, stage 12 error `2`, and `approval_signing_failed`. There was no logged PIN claim and no signed approval. The helper exited 2 at `stage=signing` without a final signed result.

Request `eda056b91287a92e0442d8f809dd291e` has a durable `cancelled` outcome and a `settled` authentication record on Main. The Asus service exited and its auth queue cleared. A read-only Main broker query answered with open admission and zero committed jobs. The card label is owner evidence. The verified card starts in the `approval` phase. The UI model supplies that PIN label for every v4 phase and shows an input in the initial phase. This can display a PIN field while touch signing runs. The signer trace shows a failed touch attempt, with no evidence that PIN fallback began. The installed source treats only stage 7 error `-4` as a wrong-handle diagnostic for the fallback decision. The pinned OpenSSH source names `-43` as `SSH_ERR_KEY_WRONG_PASSPHRASE`. That name does not explain which device or helper condition produced it.

**Main → Asus legacy PIN approval with 0407.** Used the installed ordinary SSH launcher to request `pkexec-queued /usr/bin/id -u` over the existing logged-in master. The target wrapper returned 69 at `stage=borrowed-control` before any approval card. OpenSSH reported the same master PID, 590575, before and after. Its socket was owned by the user and mode 0600. The wrapper failed inside the acquisition boundary before target command entry. That boundary covers opening the control stream, its handshake, and source-side route readiness. The stage does not identify which operation failed.

## Key decisions

- Keep card presentation, signer behavior, and durable command settlement separate in findings. Capture which screen displayed each prompt.
- Treat a signed terminal outcome or an authenticated durable read as evidence of settlement. Never replay an unknown request.
- Keep ordinary SSH login, borrowed route approval, and checked private SSH as distinct tests. Preserve the existing login credentials, approval keys, route generations, and root SSH policy.

## Current state

All four machines are on `7e352b0`. Neither failed live test is running. The latest check found Main’s broker open, the direct request cancelled and settled, and the borrowed attempt refused before target entry. The owner last reported being at Main. Confirm location and key availability when resuming.

The external evidence directory is `/mnt/scratch/omarchy-auth-prompts/release-7e352b0/`. Start with `runtime-SHA256SUMS`, `desktop-SHA256SUMS`, `live-asus-main-0408-direct-01.sha256`, and `live-main-asus-0407-legacy-01.sha256`.

## Pointers

- Fix plan and live matrix: `docs/plans/2026-11-21-touch-only-rollout-fixes.md`.
- Touch signing and fallback: `privilege/native/root_seat_admission_controller.cpp`, `privilege/native/seat_hardware_signer.cpp`. Card wording and phase: `ssh-askpass/plugin/PrivilegeModel.js`, `ssh-askpass/plugin/PrivilegeCard.qml`, `lib/privilege_popup_verifier_entry.py`, `lib/privilege_popup.py`.
- Borrowed scope acquisition: `lib/privilege_ssh_entry.py`, `lib/privilege_ssh_session.py`, `lib/privilege_ssh_client.py`, `lib/privilege_borrowed_ssh.py`. Flow description: `docs/architecture/ordinary-ssh.md`.

## Resume steps

1. Verify the checksums and read the exact seat and outcome logs. Trace the initial v4 card phase separately from the decision to claim a PIN. Verify the helper’s stage 7 error against its pinned source before naming a cause.
2. Trace the borrowed control acquire on both ends. Work out which steps can share that refusal stage. Reproduce and distinguish the possible failures with hardware-free fixtures before another live attempt.
3. With the owner, test a fresh touch approval through one signed target exit. Then verify a legacy PIN plus touch approval and the checked connection lifetime. Continue the remaining live matrix only after each request settles and its owned resources clear.

## Setup & warnings

Use the repo security-keys workflow. Check queues before each hardware operation, keep one active request at a time, and announce which screen and prompt the owner should see. Keep live configuration and enrollment intact during diagnosis.

The old `3a3940f` broker-control command sent quiesce when it was called as status. That mistake closed admission during recovery and was corrected with a lifecycle restart before deployment. The installed `7e352b0` command has separate status and quiesce requests. Verify the running release before using it on any host restored to older bytes.

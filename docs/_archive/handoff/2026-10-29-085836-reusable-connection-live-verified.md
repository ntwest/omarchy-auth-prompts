---
kind: archive
status: retired
created_at: "2026-10-29T09:01:44Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "df471d881955beba06d213ede86c2f5518f36530"
supersedes: "2026-10-28-194922-reusable-connection-built.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-10-29"
last_verified: "2026-10-29"
---

> **Retired — superseded by `docs/handoff/2026-10-29-190237-parallel-build-paused.md`.**


# Reusable connection installed and live acceptance verified

Release `df471d8` is installed on main without drift. Two separately approved commands reused one checked SSH connection. A Disconnect cleanup bug was fixed and verified with a fresh connection.

## Agent Index

- Goal: Reuse an ordinary-user SSH transport while approving every remote privileged command separately.
- State: Rollout and live acceptance complete for the direct laptop true path with key 0407; final managed connection disconnected.
- Next: Integrate normal remote command entry, including requests made from an ordinary SSH session. General UI consistency remains pending.
- Safety: Never replay completed request IDs. Inspect authoritative outcomes before retrying any request that reached approval.

## Goal

The owner authorized installation and physical testing after the inactive build. This session completes that rollout. It does not complete normal remote wrapper dispatch.

## Done

- Installed `7e47086` and opened one checked connection as ntw to the laptop with key 0407.
- Ran two separately approved true commands through master PID 746696, start 75939567. Both signed results and root-owned target outcomes confirmed EXITED 0. Both hosts returned empty route lists after each command.
- Fixed Disconnect treating an exited process awaiting collection as still running. Unknown process inspection now refuses cleanup and reconnect; only absence or an exited zombie counts as stopped.
- Passed review and checks, then committed and installed fix `df471d8`. Recovered the original stopped connection's runtime without authentication.
- Opened a fresh five-minute connection, PID 833299, start 76008672. Disconnect succeeded; its pidfd confirmed exit, runtime files and record were removed, and Status reported disconnected without authentication.

## Not done

Normal remote dispatch through `privilege-seat` and `pkexec-queued` remains unfinished. The working direct test uses the managed checked transport. `privilege-connection` opens, checks and closes that transport; it does not execute privileged commands itself.

The owner asked whether this requires a special connection instead of ordinary SSH. The next integration should support the normal remote command entry point while keeping the checked approval transport underneath. This session does not establish that behavior.

General graphical UI consistency, Job ID presentation, broader key/seat/target/onward acceptance and permanent root maintenance recovery remain unfinished.

## Decisions and failed approaches

The first Disconnect reported failure after SSH had already exited. Its process entry remained briefly until collection. Tests reproduced that state without hardware; the fixed inspector treats it as stopped.

Review caught an important distinction: unreadable or malformed process data is unknown, not proof of exit. Such errors now preserve records and runtime files, refuse signals to an unverified master, and prevent a new login. Independent focused recheck returned no actionable findings.

## Current state

Main runs user release `df471d8` with no drift. Root artifacts, policy, enrollment and machine generations were unchanged. Nothing was installed on the laptop. No managed connection or approval route remains from these tests.

Command acceptance ran on `7e47086`; the cleanup correction and fresh connect/disconnect acceptance ran on `df471d8`. The two completed request IDs are `536b5b7cd4b9c024b4b4a8a084a65d12` and `13f488b7399e9adf466f759ac68913e2`. Do not replay either.

The pre-existing untracked `privilege/native/build/` remains untouched. Prior root pins and recovery limits remain in the machine notes and predecessor archives.

## Verification

- Final `make gate`: Ruff passed; basedpyright reported zero errors, warnings or notes.
- Final `make test`: 2787 passed, 169 skipped and five existing fork deprecation warnings. JavaScript and shell checks passed.
- Focused parallel tests: 71 passed. Independent Python review and focused recheck passed.
- Installed version and installer status confirmed `df471d8`, without drift. Live evidence confirms shared transport, separate approvals, signed and root-confirmed results, empty routes, and successful cleanup.

## Pointers

- `.privilege-build/reusable-connection-live-evidence.json` — exact live identities, request results and cleanup evidence.
- `.privilege-build/reusable-connection-live-first.log` and `.privilege-build/reusable-connection-live-second.log` — signed launcher results; matching outcome and route-list logs retain independent checks.
- `.privilege-build/reusable-connection-zombie-final-gate.log` and `.privilege-build/reusable-connection-zombie-final-tests.log` — final full checks.
- `.privilege-build/reusable-connection-zombie-focused-pytest.log` — focused test count.
- `machines/omarchy-main.md` and `machines/omarchy-legion-laptop.md` — dated installed-state snapshots.
- `docs/superpowers/plans/2026-10-28-reusable-privilege-connection.md` — completed connection plan.
- `docs/_archive/handoff/2026-10-28-194922-reusable-connection-built.md` — prior build boundary and retained history.

## Resume steps

1. Check source and installed drift. Preserve the unrelated native build directory. Do not repeat completed live requests.
2. Plan normal remote command entry and ordinary SSH session integration before activating general wrappers. Keep per-command signatures and finite root routes.
3. Before further physical tests, read the security-key skill, check the authentication queue and pkexec processes, and announce each PIN/touch phase. Inspect outcomes and route closure before any retry.

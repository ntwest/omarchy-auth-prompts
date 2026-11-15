---
kind: archive
status: retired
created_at: "2026-11-15T00:54:44Z"
owner: "ntw"
branch: "feat/seat-key-choice"
scope: "seat-key-choice"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice"
base_commit: "713c7ce"
handoff_reason: "user_requested"
host: "claude-code"
created: "2026-11-15"
last_verified: "2026-11-15"
---

# Key choice phase 1: tasks 1–13 built and reviewed; task 14 left

> **Retired — superseded by `docs/handoff/2026-11-15-133526-seat-key-choice-live-rejected-restored.md`.**

## Goal

Phase 1 of the vendor-neutral key identification design: approval requests (protocol v4) carry the route's enrolled keys, the seat tries each listed key on the one plugged key, and the target accepts an approval from any listed key. Built behind a per-route root policy flag `seat_key_choice`, which is off everywhere. Phase 2 (touch to choose with two keys) and phase 3 (vendor-neutral login probe, serial removal) come later.

## Done

- Tasks 1–13 are complete and passed task review (task 13 is the docs, `713c7ce`). Commits `5f5dbe3..713c7ce` on `feat/seat-key-choice`, on top of master `ad1733a`.
- Every task's review, fix rounds and rulings are in the ledger. No review found a way for a key outside the route's enrolled set to approve.
- `make test` passed fully on task 7, 8 and 9 commits. Later runs fail only in load-sensitive seat and sshd timing tests while the machine runs at load 50–177 from other projects.
- `/tmp` was cleaned. Evidence logs moved to `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/` (with `SHA256SUMS`); docs point there.

## Not done

- Task 13 minors (SKILL.md reflow, a long v4 paragraph, "census" undefined at first use) are deferred in the ledger.
- Task 14: whole-branch gates on a quiet machine (`make gate`, `make test`, `privilege/native/gate.sh all`, crypto proof tests), the final whole-branch review on the most capable model, then the rollout checklist. The rollout stops for the owner.
- Nothing is merged, pushed or installed. `seat_key_choice` is off on every host.

## Failed approaches

- Running the full suite under heavy load: seat timing tests fail even alone. Wait for a quiet machine rather than relabel failures.
- Deleting the subagents' working files in the session scratchpad mid-run: harmless here, but clean scratch only after agents finish.

## Decisions

- Pre-flight rulings F1–F18, and per-task rulings, are in the ledger. Notable: one claimed PIN serves all handle tries and is wiped once (F6); `used_key` lives in the signed `PAP 0x04` record, not `StatusOutcome` (F18); the flag stays off until the whole branch is installed on seats then targets.
- Third owner key: a YubiKey 5 Nano (USB-A) kept in omarchy-asus-l203m, to work like 0406 and 0407.

## Current state

- Branch `feat/seat-key-choice`, clean at `713c7ce` plus this handoff. Native build in `.privilege-build/native` (gate-built); reviewed crypto helpers rebuilt in this worktree's `.privilege-build/crypto` (hashes are path-dependent: rebuild at the rollout path and confirm the lock).
- Installed today (master work, not this branch): root `9122e4b` on main, Legion and basement; Asus root `cf2c66b`; user `74efb15` on main and Legion, `fb7fe4a` on basement and Asus. Key 0406 passed on Legion→basement, main→basement and main→Legion.

## Open items for the final review

- Nothing in `lib/` constructs `ChallengeV2Enrollment` with `allowed_keys`; confirm which seat path production uses (ledger, task 10 carry).
- End-to-end v4 commit, `authority_before_verify` refusal and flag-lowered settlement are untested without root; they need a lab case or physical P-cases.
- `gate.sh` does not lint the seat signer and controller files (8 old findings).
- Limits to keep visible: non-USB FIDO keys block v4; two FIDO nodes means only the hint is tried; a missed touch or wrong guess costs one extra touch; the card cannot change text mid-request.
- Other minors deferred per task in the ledger.

## Pointers

- `docs/plans/2026-11-14-key-choice-phase-1.md` (the plan; task 14 is the last task)
- `docs/specs/2026-11-14-vendor-neutral-key-identification-design.md` (the spec; open questions and deviations)
- `.superpowers/sdd/2026-11-14-key-choice-phase-1/progress.md` (the ledger: every task, ruling, carry and deferred minor)
- `.superpowers/sdd/2026-11-14-key-choice-phase-1/implementer-contract.md`, `.superpowers/sdd/2026-11-14-key-choice-phase-1/reviewer-contract.md`, `.superpowers/sdd/2026-11-14-key-choice-phase-1/re-reviewer-contract.md`, `.superpowers/sdd/2026-11-14-key-choice-phase-1/global-constraints.md` (dispatch contracts)
- `.privilege-build/rollout-templates/` (cf2c66b rollout scripts, `.privilege-build/rollout-templates/gen_rollout.py`, main's seat-service override)
- `docs/proof/2026-11-13-unified-ssh-touch-rollout.md` (how the 9122e4b rollout was built and installed)
- `docs/handoff/2026-11-14-042039-unified-ssh-card-diagnostics.md` (older scope `unified-ssh-touch`, other worktree; its work is finished)

## Resume steps

1. Use `docgraph:pickup-handoff` for scope `seat-key-choice`. Read the ledger, then start task 14.
2. Continue `superpowers:subagent-driven-development` with task 14. Run the gates when `uptime` shows low load; one clean full `make test` and `privilege/native/gate.sh all` are required before merge.
3. Run the final whole-branch review per the skill's `references/final-review.md`, pointing it at the ledger's carries and deferred minors.
4. Prepare the rollout checklist from task 14 but do not install. Ask the owner before any root install; seats first, then targets, flag last per route.
5. Clean up `/tmp` and the session scratchpad after each build or test step (owner rule).

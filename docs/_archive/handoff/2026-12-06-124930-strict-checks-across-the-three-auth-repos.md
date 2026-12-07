---
kind: archive
status: retired
created_at: "2026-12-06T12:49:32Z"
owner: "agent:claude"
branch: "master"
scope: "auth-repos-strict-checks"
worktree: "/mnt/work/projects/omarchy-auth-prompts"
base_commit: "9212774"
handoff_reason: "user_requested"
host: "claude-code"
created: "2026-12-06T12:49:32Z"
last_verified: "2026-12-07"
---

# Strict checks across the three authentication repositories

> **Retired — superseded by `docs/handoff/docs/context/current-state.md`.**

## Goal

Give omarchy-auth-prompts, remote-approval and auth-cards a real local gate. `just ci` in
each repo runs every required check for each file type and fails on error. The owner asked for
this after the 2026-12-05 review found that most checks were missing.

## Done

- Rolled out 323aa3d to all four machines. Each reports `323aa3d-card-6057deb3dc02`, empty
  drift and 0 FAIL. Shared fact: `auth-prompts-release-323aa3d-20261205`.
- Migrated docs into architecture pages with diagrams in all three repos. The commits are on
  local master:
  - omarchy-auth-prompts 9212774
  - remote-approval 445798d
  - auth-cards 7175ad4
- Raised the auth-cards tests sprawl budget to 675 lines with the owner's agreement (e1e1ad8).
- Ran a read-only checks review of each repo.
- Three Codex sessions (ac-checks, ra-checks, oap-checks) then did the work on branch
  `checks-20261205` in each repo. None merged or pushed.

| Repo | Branch head | Commits | `just ci` |
| --- | --- | --- | --- |
| auth-cards | b73ca6d | 13 | passes from a fresh checkout |
| remote-approval | ef7a73d | 5 | passes, 482 tests; `just deny` is separate and fails |
| omarchy-auth-prompts | 6a961bc | 20 | fails: 1 pytest, 4 shell assertions |

## Not yet done

- Review and merge each `checks-20261205` branch, then rerun `just ci` on master. Nothing was
  pushed. Before the checks work, local master was ahead of origin by:
  - 3 commits in auth-cards
  - 1 in remote-approval
  - 1 in omarchy-auth-prompts
- omarchy-auth-prompts test failures. The briefs put TMPDIR on `/mnt/scratch`, which is Btrfs.
  There, `stat` and `/proc/locks` report different device numbers for the same inode, so the
  lock reader cannot see the lock. This causes:
  - `tests/test_turns.py::test_locked_pkexec_entry_needs_a_holder`
  - the shell assertions `waiting message shown` and `timeout logged in the test state dir`
  The fix needs either fixtures on a filesystem where the two device numbers match, or the
  owner's approval to change the runtime lock reader. Two cancellation assertions fail
  intermittently, cause unknown.
- 15 omarchy-auth-prompts tests call `ssh` or `ssh -G` and were excluded from the branch
  verification. Run the full suite once before merging.
- Owner decisions:
  - the 48 pending sprawl edges in omarchy-auth-prompts
  - the remote-approval tests module at 10,880 lines against a budget of 10,691
  - RUSTSEC-2026-0620 (curve25519-dalek) and the three unmaintained zbus/zvariant advisories
    that fail `just deny`
  - switching Sprawl to blocking in each repo
- Install the worktree hook in each owner clone with `just install-worktree-hook`. The agents
  added the recipe but did not run it.
- omarchy-auth-prompts docs index grew from 23 to 42 documents. Strict check passes with
  5 legacy-unverified advisories, 1 orphan and 11 stale warnings that still need lifecycle
  review.
- Older items, not requested now:
  - locked-host live checks
  - local card checks on Legion and Asus
  - the stale 25 October screen and boot draft

## Failed approaches

- `just agent-practice-sprawl check` fails: the recipe takes no subcommand. On the checks
  branches, sprawl defaults to `--no-update`.
- Running the docs launcher from a scratch clone fails, because its namespace exposes
  `/mnt/work` but not `/mnt/scratch`.
- oap-checks ran `ssh -G` (config resolution only, no login) once before excluding SSH tests.

## Key decisions

- Sprawl stays in observe mode wherever failures need the owner. `just ci` runs it with
  `--no-update --strict` so the gate never rewrites the baseline.
- Markdown prose was not rewrapped: MD013 is off for prose and archives are excluded.
- No dependency upgrades and no advisory suppression in remote-approval.
- Make targets in omarchy-auth-prompts are now thin aliases of the just recipes. Docs name
  `just ci`.

## Current state

All three main checkouts are clean on master. The checks branches live in worktrees, with
their review and results reports in scratch. The herdr tabs for the checks sessions were closed
after each session wrote its own handoff on its branch.

## Pointers

- Review reports: `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/<repo>.md`
- Results reports: `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/results/<repo>.md`
- Agent briefs: `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/briefs/`
- Worktrees: `/mnt/work/worktrees/<repo>/checks-20261205`
- Logs: `/mnt/scratch/auth-cards-checks/`, `/mnt/scratch/remote-approval-checks/`,
  `/mnt/scratch/authchecks/`

## Resume steps

1. Read the three results reports.
2. In each worktree, run `just ci` and inspect `git log master..checks-20261205`.
3. Decide the omarchy-auth-prompts lock-device failure with the owner, then fix it.
4. Merge each branch into master once its `just ci` passes. Ask before pushing.
5. Bring the owner decisions listed above to the owner.

## Setup & warnings

- Load the `security-keys` skill first. Never run libfido2 tools, pkexec or installs during
  verification.
- Runtime Python is `/usr/bin/python3`. Never call helpers through a bare `python3`.
- Never hand-edit a sprawl baseline. Budget raises and edge acceptance need the owner.
- Commit or push only when the owner asks.

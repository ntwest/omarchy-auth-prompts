---
kind: archive
status: retired
created_at: "2026-12-06T12:49:42Z"
owner: "agent:codex"
branch: "checks-20261205"
scope: "checks-20261205"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/checks-20261205"
base_commit: "6a961bcc7a3bcc0bffe01ab5713e438ad46bbbb7"
handoff_reason: "user_requested"
host: "codex"
created: "2026-12-06T12:49:42Z"
last_verified: "2026-12-07"
---

# Checks gate remains incomplete

> **Retired — superseded by `docs/handoff/docs/context/current-state.md`.**

## Goal

Give this repository a passing local `just ci` gate under the checks briefs. Keep work on
`checks-20261205`; do not merge or push. This handoff records unfinished verification.

## Done

- Fixed the two installer failures by isolating the fixture PATH. Both focused tests pass.
- Pinned Python checkers, formatted 84 files in a separate commit, and added Ruff format checks.
- Added shell, QML, JavaScript, Just, TOML, YAML and Markdown checks. Static checks pass.
- Made `just ci` compose the gate, strict docs, advisory sprawl and every test suite.
  Tests continue to JS and shell after pytest fails. Make aliases and gate documentation agree.
- Expanded docs indexing, repaired exposed links, and passed strict docs checks.
- Added the scratch environment copy script and worktree-hook recipe. Isolated hook tests pass;
  no hook was installed in the owner's clone.
- Refreshed generated import-rule descriptions. Sprawl stays in observe mode; its baseline is
  unchanged and both recipes use `--no-update`.
- Wrote the requested results report and evidence checksums. Code and report reviews completed;
  the final focused reviews found no actionable findings.

## Not yet done

- A passing `just ci` remains unproved. Final safe verification had 1 failed and 1199 passed
  Python tests, plus four shell assertion failures. All three JavaScript suites passed.
- The Python failure is `tests/test_turns.py::test_locked_pkexec_entry_needs_a_holder`.
  Two recurring shell failures are `waiting message shown` and
  `timeout logged in the test state dir`.
- The final shell run also failed `a cancelled wait exits 130` and
  `a cancelled wait never runs pkexec`. The fake command ran and returned 0. Earlier runs passed
  those assertions; the intermittent cause is unresolved.
- Fifteen SSH-calling tests were excluded: 12 in `tests/test_integration_sshd.py` and three
  `ssh -G` tests. The report names every excluded test and the exact safe invocation.
- Owner decisions remain for 48 sprawl edges, six formatter-induced module-budget overruns,
  two complexity increases and two unused `frame` helpers. Full sprawl reports 64 fail and
  30 warn findings but exits 0 in observe mode. The report gives recommendations.

## Failed approaches

- Moving host-filesystem fixtures from `/tmp` to required scratch storage exposed a Btrfs lock
  identity mismatch. For the same inode, `stat` reported device `0:57` while `/proc/locks`
  reported `0:53`. The runtime reader compares those identities and misses the lock.
- The first fresh-clone docs check could not see `/mnt/scratch` through the installed launcher.
  Direct use of the same installed docs executable on PATH allowed verification to proceed.
- The initial installer reproduction invoked two `ssh -G` tests before I found those calls.
  This violated the brief's no-SSH limit. Later runs excluded all known SSH callers. No SSH
  login was initiated by those calls. Preserve this disclosure.

## Key decisions

Keep authentication behavior unchanged. Do not weaken tests to obtain a passing gate. Resolving
scratch lock failures needs compatible scratch storage or separate authorization to change the
runtime lock reader. Investigate the intermittent cancellation failures separately.

Do not raise sprawl budgets, accept pending edges, edit the baseline, or enable enforcement.
Historical docs warnings remain visible rather than being marked verified without evidence.

## Current state

Before this handoff, the branch was clean at `6a961bcc7a3bcc0bffe01ab5713e438ad46bbbb7`, based on
master `9212774`. All implementation changes are committed locally. Nothing was merged, pushed,
installed on the live system, or restarted. Runtime executable Python ASTs match master after
excluding docstrings; formatting changed shipped file bytes.

A verification-only clone exists at `/mnt/scratch/authchecks/fresh`. Its local master reference
matches origin/master so sprawl uses the right comparison base. The final fresh-head CI log
records exit 1. The results report covers the implementation commit above; this handoff adds
only session continuity.

## Pointers

- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/briefs/common.md`
- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/briefs/omarchy-auth-prompts.md`
- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/omarchy-auth-prompts.md`
- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/results/omarchy-auth-prompts.md`
- `/mnt/scratch/authchecks/ci-fresh-head.log`
- `/mnt/scratch/authchecks/lock-diagnostic.json`
- `/mnt/scratch/authchecks/sprawl-full-final.log`
- `/mnt/scratch/authchecks/SHA256SUMS`
- `justfile`
- `tests/conftest.py`
- `tests/test-pkexec-queued.sh`
- `authprompts/turns/turns.py`
- `skills/security-keys/SKILL.md`

## Resume steps

1. Read both briefs, the security-key skill and the results report before running commands.
2. Confirm branch/worktree state and preserve any newer changes. Reuse the report's SSH test
   exclusions; a plain unrestricted `just ci` violates the current limits.
3. Check the lock diagnostic and identify an authorized way to test on scratch storage without
   changing authentication behavior. Do not move tests back to `/tmp` under the existing brief.
4. Investigate the intermittent cancellation assertions without starting real authentication.
5. Run scoped checks after any authorized fix, then fresh-checkout verification. Record every
   suite's exit status and update the results report. Do not merge or push.

## Setup & warnings

Runtime helpers use `/usr/bin/python3`, never a bare interpreter. Development tools use the
locked or exact versions in the gate. Environment names relevant to verification are
`PATH`, `TMPDIR`, `BUILD_SCRATCH_ROOT`, `PYTEST_ADDOPTS` and `QMLLINT`; the report holds the
required invocation details.

The briefs forbid root/authentication commands, real SSH, security-key tools, installations,
system-package installs and shell restarts. Fake-home installer tests and fake-command shell
tests are the existing test harnesses. The docs launcher only exposes the project filesystem;
the report explains the direct executable used for the scratch verification clone.

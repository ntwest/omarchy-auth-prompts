---
kind: archive
status: retired
created_at: "2026-11-15T23:10:52Z"
owner: "ntw"
branch: "fix/seat-approval-cancellation-20261115"
scope: "seat-key-choice"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice"
base_commit: "c81eee174bda486935326c6dd4fa03a1952313f6"
supersedes: "2026-11-15-193431-seat-key-choice-all-hosts-installed.md"
handoff_reason: "user_requested"
host: "codex"
created: "2026-11-15"
last_verified: "2026-11-25"
---

# Five-second admission change awaits test resolution and installation

> **Retired — superseded by `docs/handoff/2026-11-25-151734-seat-key-service-live-rollout-on-main.md`.**

## Goal

Continue with gx-yolo in this same worktree. The owner requested a five-second
admission window because Asus is slow. The source change is ready for further
verification; nothing from this change is installed or merged.

## Done

- Retried main-to-Asus with a fresh harmless command at 22:47 UTC. Its target probe
  took 2,267 ms; main retired the pending begin at 2,042 ms. No card opened.
  Request `ecb68fc341bbf282cfeaa0374dd54378` returned unknown, exit 69. It was not
  replayed. The transient caller finished and became inactive.
- Found two independent two-second checks: pending-begin pruning in the root seat
  controller and begin-to-probe age validation in the authenticated target exchange.
- Changed both to one shared five-second constant. Both refuse at the exact
  deadline. Added tests accepting 2,300 and 4,999 ms and refusing 5,000 and 5,001 ms.
  Updated the direct verifier's stale-proof test to the five-second boundary.
- Observed the new test fail under the old two-second limit, then pass with the
  change. Format, strict native build and all 93 native tests passed.
- Full native tidy covered 205 inputs. It found two issues in the new test:
  a missing trailing comma and an optional access the checker could not prove safe.
  Both were fixed. The affected tidy input, format and strict build passed again.
- `make gate` passed Ruff and basedpyright with no errors or warnings.
- Ordinary code and rollout-script review completed. The reviewer requested that
  the installer allow only main. That fix passed Bash syntax, ShellCheck, shfmt
  and focused review, which returned no actionable findings.

## Not done

The full `make test PYTEST_WORKERS=1` run failed: 4,859 passed, 192 skipped,
five existing fork warnings and these two failures:

- `tests/test_seat_supervisor.py::test_full_output_sink_does_not_block_owned_cleanup[True-callback]`
- `tests/test_seat_supervisor.py::test_full_output_sink_does_not_block_owned_cleanup[True-agent]`

Both returned 124 where the test expected 3. Their legacy Python implementation
and tests were not edited. The cause is unproved; do not call them unrelated flakes
without checking. No isolated rerun or second full run has happened. The failed
Python target prevented Make's JavaScript, shell and Qt targets from running.

No source commit, candidate build, installation or new five-second live check has
happened. Five source files remain dirty and must stay in this worktree for pickup.
All four hosts still run root and user release `1343a9f`; key choice remains off.
The earlier post-card cancellation and Asus-as-approval-seat acceptance remain unproved.

## Failed approaches

- The first targeted build used a nonexistent `omarchy_`-prefixed test target.
  The correct target is `privilege_root_seat_admission_controller_test`.
- Increasing only the controller limit would leave the verifier's two-second
  check in place. The shared constant fixes both checks.
- The full application suite used one worker while native tidy was running.
  Whether concurrent load contributed to its two failures is unknown.

## Decisions

Five seconds means elapsed monotonic time from begin to verified target proof.
It is a cutoff, not an intentional sleep, and is currently a compile-time constant.
It does not change the time allowed for the owner to enter a PIN or touch the key.

The probe confirms that the target's exact request remains active before a card opens.
Its measured duration is known; the slow substage has not been isolated.

The planned first installation updates main's root runtime, because main opens
the Asus approval card. User files and the other hosts are outside that prepared
installation. The owner confirmed presence at main for its installation dialog.
Announce the dialog immediately before running it; recheck presence if it is uncertain.

## Current state

The branch remains based on `c81eee1`. Only the five source files listed below
were edited. Their binary diff is saved as `source.patch` in the evidence directory.
Keep those source edits out of the documentation-only handoff commit.

Evidence: `/mnt/scratch/omarchy-auth-prompts/five-second-window-20261115/`.
Key files are `red-test.log`, `red.exit`, `green-test.log`, `green.exit`,
`native-gate.log`, `native-gate.exit`, `native-test.log`, `native-corrected.exit`,
`python-gate.log`, `python-gate.exit`, `full-test.log` and `full-test.exit`.
The initial full native gate exited 1; its corrected scoped check exited 0.
The corrected build and tidy output was returned in the session, not saved in a log.

Prepared `rollout/install.sh` and `rollout/rollback.sh` use the new stage
`/var/lib/omarchy-privilege-staging/manual-rollout-five-second-20261115`.
The install script permits only main, preserves enrollment and disabled flags,
quiesces lifecycle and native committed jobs, and checks installed and loaded hashes.
No capsule or candidate exists yet. Baselines were copied from the prior main
`1343a9f` capsule; all 42 current root artifact hashes matched before handoff.
Enrollment still needs privileged verification during installation.

The retry evidence is separately sealed under
`/mnt/scratch/omarchy-auth-prompts/asus-retry-20261115/`.
Main's existing ordinary Asus ControlMaster answered the latest check. No root
ControlMaster was found locally during this session. No authentication is pending.

## Pointers

- `privilege/native/root_seat_admission_controller.cpp`
- `privilege/native/seat_popup_request_verifier.cpp`
- `privilege/native/seat_popup_request_verifier.hpp`
- `tests/native/privilege/root_seat_admission_controller_test.cpp`
- `tests/native/privilege/seat_popup_request_verifier_test.cpp`
- `tests/test_seat_supervisor.py`
- `skills/security-keys/SKILL.md`
- `docs/context/current-state.md`
- `docs/_archive/handoff/2026-11-15-193431-seat-key-choice-all-hosts-installed.md`

## Resume steps

1. Use this exact worktree. Read the dirty diff and evidence before changing code.
   The previous handoff records the installed baseline and rollback history.
2. Diagnose the two cleanup-test failures. Run their exact cases in isolation,
   then resolve required full application verification. Do not weaken tests or
   change unrelated authentication behavior merely to get a pass.
3. Complete checks and review for any further source changes, then commit the five
   source files. Build the candidate from that clean committed source using the
   repository builder. Do not publish or push source without authorization.
4. Build and verify a main capsule using the prepared baselines and reviewed scripts.
   The prior reusable builder is
   `/mnt/scratch/omarchy-auth-prompts/seat-detailed-logging-20261115/prepare_capsules.py`;
   it still names old paths, so do not invoke it unchanged.
5. Check `auth-turn list` and pending key users. Announce main's installation dialog
   and use `pkexec-queued` through its desktop user manager. Preserve keys, enrollment,
   generation 4, disabled flags and rollback. Verify loaded service hashes.
6. Run a distinct harmless main-to-Asus command with a fresh APPROVE label through
   the installed SSH wrapper. Never replay any unknown request. Check whether the
   card now opens and whether approval completes. Keep pre-card expiry separate
   from the earlier unexplained post-card cancellation.
7. Record actual runtime and acceptance results in the machine/context docs and
   shared knowledge. Preserve main checkout's three unrelated SSH edits if merging.
   No reboot, enrollment changes or key-choice enablement is authorized.

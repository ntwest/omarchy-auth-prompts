---
kind: archive
status: retired
created_at: "2026-11-19T03:06:38Z"
owner: "ntw"
branch: "plan/approval-verification"
scope: "touch-only-root-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/approval-verification"
base_commit: "63132b6a0b83bd1b9b0f123c50da6c003192152f"
supersedes: "2026-11-18-171822-touch-only-root-approval.md"
handoff_reason: "agent_switch"
host: "grok"
created: "2026-11-19"
last_verified: "2026-11-25"
---

# Touch approval proof is committed and awaits one gate

> **Retired — superseded by `docs/handoff/2026-11-25-151734-seat-key-service-live-rollout-on-main.md`.**

## Goal

Continue with cx-yolo in this worktree. The owner asked for a Codex `--yolo`
session to finish the approval-verification proof. The source and tests are
committed on `plan/approval-verification` as `63132b6`. Finish means one full
native gate, `make gate`, and the docgraph postflight. Then stop.

Do not reimplement the four plan tasks. The checkboxes in the plan are still
unchecked. The code is the status.

## Done

- The target reads `[privilege] approval` from
  `/home/ntw/.config/omarchy/shell.toml`. The exact string `touch` selects
  touch. A missing file, malformed TOML, and any other value stay PIN plus
  touch. The helper does not read the file. The target process reads it and
  passes the mode.
- Touch mode asks the helper for user presence and sends no PIN. A signature
  that also has user verification still counts. PIN mode still requires both
  flags. The old five-argument verify command stays PIN mode.
- Touch mode issues an unflagged v4 challenge that names every enrolled key,
  including when the lease was narrowed to one key. `seat_key_choice` stays
  off. PIN mode with the flag off still issues the one-key v2 challenge.
- The seat tries touch-class keys first on that unflagged v4 challenge. A
  touch success closes the already-open card without a PIN. Helper stage 7
  error -4 falls back to one PIN claim on that same card and then tries the
  PIN-class keys. Any other touch failure cancels the card and does not ask
  for a PIN. A missing handle file does not fall back.
- Enrollment is the key list. The compiled-in labels `0406`, `0407`, and
  `0408` are gone. The displayed cap is 8. Class is the JSON field
  `approval`, with values `pin` and `touch`. A missing field means pin.
- On approval, touch mode accepts the used key when it is listed on the
  retained challenge and on the current route, even with the flag off. Pin
  mode still refuses that unflagged v4 receipt.
- The C++ shell reader matches the Python reader on the tested shapes. A
  reopened table, a dotted key that defines a table and is followed by that
  header, and mixing `[name]` with `[[name]]` make the whole file PIN. A
  subtable header such as `[privilege.extra]` followed by `[privilege]` stays
  touch. The bare root key `privilege.approval = "touch"` selects touch. A
  quoted `"privilege.approval"` stays PIN.
- Review of the branch found two defects. Both are fixed. The last recheck
  returned no actionable findings.
- `ctest --preset gate` passed 94 of 94 in 11.56 seconds after those fixes,
  and the suite passed again after the quoted-key fix. Python `make gate`
  was clean. The shell-reader test passed 31 cases.
- Commit `63132b6` contains the proof, the spec, and the plan. Nothing from
  this commit is installed. The installed user release is still `1343a9f`.

## Not yet done

Run `privilege/native/gate.sh all` once from this worktree, then `make gate`.
The full-tree tidy was not repeated after the review fixes. Touched-file tidy
was clean. Stop if either command fails and fix only that failure.

Then run the docgraph postflight for this proof. Update the context docs if
the curator finds a durable change. Run `docgraph check --strict`. Do not
retire `docs/superpowers/specs/2026-11-18-approval-verification-design.md`.
Do not claim that a release is installed.

Do not merge this branch into `master`. The master checkout at
`/mnt/work/projects/omarchy-auth-prompts` has unrelated dirty files. Do not
stage or revert them:

- `docs/architecture.md`
- `docs/architecture/local-authentication.md`
- `docs/architecture/ordinary-ssh.md`
- `docs/architecture/remote-privilege.md`
- `docs/architecture/seat-signing.md`
- `plans/README.md`
- `docs/diagrams/`
- `plans/2026-11-18-leftover-tracks.md`
- `ssh/touch-only/omarchy-basement/authorized_keys`
- `ssh/touch-only/omarchy-legion-laptop/config`
- `ssh/touch-only/omarchy-main/config`

The same spec and plan paths are also untracked in that master checkout.
Leave those copies. This branch holds the committed copies.

Do not push. Do not install. Do not enroll a key. Do not edit
`/home/ntw/.config/omarchy/shell.toml`. Do not reload sshd. Do not open root
SSH. Do not delete this worktree.

Two other active handoffs stay active: `unified-ssh-touch` and
`seat-key-choice`.

## Failed approaches

Reusing the login `ssh:ntw-touch` credentials would fail the approval
verifier. Touch approval needs a new resident credential per key, application
`ssh:ntw`, touch required, and no `verify-required`. Those files are not
created yet. Example names, for a later enrollment the owner has not asked
for, are `~/.ssh/id_ed25519_sk_ntw_approval_touch_0406` and the same pattern
for `0407` and `0408`. They are not SSH login identities and they do not
belong in `authorized_keys`.

Flipping `verify-required` off on the current approval credential cannot
work. That credential is credProtect level 3.

`[polkit] security-key-pin` is the local PAM switch. It is not this setting.

A flag-only change on the current PIN credential cannot satisfy touch mode.
The live shell file has no `[privilege]` table, and its values are unquoted,
so both readers return PIN today. Do not quote that live file in this session.

Setting `touch` before the new seat and the new verifier are installed
together is outside this proof. An old seat would see a v4 challenge it does
not understand.

## Key decisions

The machine that runs the command decides. Unset stays PIN plus touch. A PIN
signature still counts when the target asked for touch. A touch-only
signature against a PIN target fails.

The seat does not read the shell file. An unflagged v4 challenge is the
signal to try touch first. The enrolled `approval` field supplies the class.
A touch success calls `cancel` on the existing popup endpoint. A missed touch
calls `claim_pin` on that same endpoint. `seat_popup_service.cpp` stays
unchanged.

The broker reads the shell file again when the approval arrives. If the file
changed from touch to PIN between issue and approval, the used key is refused.

The C++ reader is a line subset. A backslash, a multiline string, an inline
table, an inline array, a numeric exponent, or a mixed key such as
`privilege."approval"` fails the file closed to PIN.

## Current state

Worktree `/mnt/work/worktrees/omarchy-auth-prompts/approval-verification`,
branch `plan/approval-verification`, commit `63132b6`. The tree was clean
after that commit. The gitignored ledger is
`.superpowers/sdd/2026-11-18-approval-verification/progress.md`.

The crypto proof helper was rebuilt on 2026-11-19. Tests that need it must
set `OMARCHY_PRIVILEGE_CRYPTO_PROOF` to
`.privilege-build/crypto/proof-red` under this worktree. Do not point those
tests at `/usr/libexec/omarchy-privilege/privilege-verify`. The OpenSSH
tarball under `/tmp/openssh-fetch/` was not signature-checked.

The live shell file was not edited. No machine has a touch approval
credential. Key choice stays off. Legion was offline when this scope started
and was not checked again. Unknown remote approvals stay retired. Do not
replay them.

## Pointers

- `docs/superpowers/specs/2026-11-18-approval-verification-design.md`
- `docs/plans/2026-11-18-approval-verification.md`
- `privilege/crypto/approval-helper.c`
- `privilege/native/approval_verification.cpp`
- `privilege/native/broker.cpp`
- `privilege/native/broker_server.cpp`
- `privilege/native/offline_verifier.cpp`
- `privilege/native/root_seat_admission_controller.cpp`
- `privilege/native/seat_hardware_signer.cpp`
- `lib/system_checks.py`
- `tests/test_privilege_crypto.py`
- `tests/test_system_checks.py`
- `tests/native/privilege/approval_verification_test.cpp`
- `privilege/native/gate.sh`
- `skills/security-keys/SKILL.md`
- `.superpowers/sdd/2026-11-18-approval-verification/progress.md`

## Resume steps

1. Stay in `/mnt/work/worktrees/omarchy-auth-prompts/approval-verification`
   on `plan/approval-verification`. Do not switch to the master checkout.
2. Read this handoff. Do not start Task 1, Task 2, Task 3, or Task 4 again.
3. Run `privilege/native/gate.sh all`. Then, from the worktree root, run
   `make gate`. Runtime Python is `/usr/bin/python3` through
   `uv run --python /usr/bin/python3`. Never call a bare `python3`.
4. If either gate fails, fix that failure and re-run the failing command.
   Do not widen the change into enrollment or install.
5. Update context docs only where the committed proof changed durable facts.
   Do not retire the spec. Run `docgraph check --strict` and report the result.
6. Stop. Tell the owner the gate result. Do not merge, push, install, enroll,
   edit the live shell file, reload sshd, or open a pkexec dialog.

## Setup & warnings

Run root commands as `pkexec-queued`, and only if a later owner ask needs
root. Say that the password dialog is about to appear. A pkexec started from
a Herdr SSH-descended agent finds no graphical agent and exits 127.

Do not start a FIDO operation while a pkexec dialog may be waiting. Check
`auth-turn list` and `pgrep -x pkexec` first. Do not run `ykman`, `fido2-*`,
`ssh-keygen -K`, or `ssh` against a key in this session.

Do not search from `/` across mounts. Do not reboot. Do not send personal
identifiers to an external API.

Write a shared knowledge fact only after a live change. This session has no
live change to record. The writer for Codex is `agent:codex`.

This handoff commit may stage only `docs/handoff/` and `docs/_archive/handoff/`.
Do not push unless the receiving session pulls.

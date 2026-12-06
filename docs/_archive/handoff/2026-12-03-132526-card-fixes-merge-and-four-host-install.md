---
kind: archive
status: retired
created: "2026-12-03"
created_at: "2026-12-03T13:25:26Z"
owner: ntw
branch: card-fixes
scope: card-fixes-rollout
worktree: /mnt/work/worktrees/omarchy-auth-prompts/card-fixes
base_commit: 2e0c1bd9c82a9ceb8d32eea0997f9e1ebacc9e6e
supersedes: ""
handoff_reason: "agent_switch"
host: claude-code
---

# Merge card-fixes, then install it on all four hosts

> **Retired 2026-12-05: done.** `card-fixes` merged on 3 December and release `323aa3d` is installed on all four machines. Current state: [current-state.md](../../context/current-state.md).

## Goal

Merge branch `card-fixes` into master in omarchy-auth-prompts, then install the new card release on
main, Legion, Asus and basement. The owner must be at a machine for every install: each one restarts
the shell and opens a root dialog that needs a key touch. Until the owner says they are at a
machine, do code and docs work only.

## Done

- `card-fixes` (7 commits on master 10f1a23, not merged, not pushed):
  - b610bf4: the companion never cancels a request because of that request's own helper on the key.
    This was the Asus self-cancel: without the root waiter, `pam_u2f` opened the key before the
    helper was claimed and the key scan called it "an earlier authorization".
  - b1c5882, 92dc73b, 7d49fa0: the local polkit card now shows what the remote card shows: a
    "· N s" countdown in key mode only (30 s from when the touch prompt appears, then the request
    is cancelled), the host, the user it runs as, and the command, all parsed from polkit's own
    message and escaped.
  - e24984e, e51b474: complexity splits; the security-key rules moved to
    `polkit-dialog/SecurityKey.js` with its own sprawl module `polkit-dialog-key` (budget 311).
  - 2e0c1bd: `polkit-dialog/Companion.qml` (the per-request companion process, talks to the card
    through four signals) and `polkit-dialog/AuthSettings.qml` (the [polkit] settings applier) split
    out of `PolkitAgent.qml`, which went from 1,253 to 1,066 lines.
- `make gate` and `make test` pass on 2e0c1bd. `qmllint` finds no syntax errors in the three QML files.
- remote-approval master 3a039c8 (pam-quiet) is merged, pushed and installed on main, Legion and Asus.
- omarchy-auth-prompts master 10f1a23 is pushed and installed on main and Legion (user release and
  root half).

## Not yet done

1. Merge `card-fixes` into master, rerun `make gate` and `make test` on master. Push only if the
   owner agrees.
2. Install on main, then Legion: `install.py install --auth-card <AuthCard.qml>` (restarts the shell),
   then `install.py install --system` (one root dialog), because the companion changed. Check that
   the shell loads `Companion.qml` and `AuthSettings.qml`: the journal must show no QML error from
   `ntw.polkit`, and a `pkexec-queued /usr/bin/true APPROVE-card-fixes-main` shows the card with
   host, user, command and countdown.
3. Asus: its card was rolled back to 5b8b864 because of the self-cancel. Install the new user
   release there. Its root half stays uninstalled: its `/etc/pam.d/polkit-1` ends with
   `include system-auth`, a shape the root half does not handle.
4. Basement: the user release is 10f1a23 with no card. The replace script
   `~/.local/state/omarchy-auth-prompts-deploy/replace-10f1a23.sh` on basement is written but not
   run. It must run over `ssh -tt` from main, so the seat on main approves it: two touches on main,
   the login and then APPROVE-BASEMENT-REPLACE. Then remote-approval's `--role target` install on
   basement, which adds `quiet` to the approve-pam line; copy the 3a039c8 binaries there first.
5. `docs/open-items.md` is out of date: items 1, 5, 6b, 6c, 10, 12a and 15c.
6. Low: when the 30 s touch limit cancels a request there is no "timed out" notice.
7. Open, not ours to fix here: approve-pam's "ambiguous request" step-aside (two fresh records in the
   spool) has an unknown cause; remote-approval master now logs the competitors.
8. Owner decisions pending: the 48 sprawl `edges` FAILs (expected, leave them); the live check of
   the locked-host plan (`docs/plans/2026-12-02-locked-host-seat-approval.md` step 5).

## Failed approaches

- `pkexec-queued /usr/bin/install ... APPROVE-label`: `install` took the label as its target path.
  Put the label where the program ignores it:
  `pkexec-queued /bin/sh -c 'install ... "$1" /etc/...' APPROVE-label <file>`.
- `pkexec` from a herdr pane on basement's own server gets "no seat chosen" and falls back to a
  password prompt. A pane seat choice does not help. Basement reaches main's seat only through an
  SSH session from main that forwards the seat socket.
- Loading the plugin in `gui-sandbox` was skipped on purpose: the full shell there would register a
  second polkit agent on the system bus.

## Key decisions

- The touch limit is owned by the card (30 s, `PolkitModel.KEY_TOUCH_S`), not taken from the queue
  deadline, so time spent waiting in the queue does not eat the touch time.
- The command and the run-as user come from polkit's message, never from the requester's label.
- The split JS files are self-contained (no `.import`) so the node tests can `require` them.
- Budget raises only with the owner's agreement; none was needed for these splits.

## Current state

- Main and Legion: user release 10f1a23-card-6057deb3dc02, root half installed, remote-approval
  target 3a039c8 with `quiet`, seat binary sha256 f8e1a1f5….
- Asus: remote-approval 3a039c8, card 5b8b864, no root half. A herdr tab "rollout" (pane w1:p4) exists there.
- Basement: user release 10f1a23 without a card; root half not replaced.
- Main is unlocked; its approval seat choice is auto.

## Pointers

- `/mnt/work/worktrees/omarchy-auth-prompts/card-fixes` (the branch)
- `/mnt/work/projects/omarchy-auth-prompts` (master checkout, clean)
- `/mnt/work/projects/remote-approval` (master 3a039c8; release binaries in `target/release`)
- `/mnt/scratch/ra-3a039c8.sha256` (hashes of the remote-approval release binaries)
- `/mnt/scratch/omarchy-auth-prompts/deploy-10f1a23/` (`repo.bundle` and `AuthCard.qml` used for the last rollout)
- `docs/open-items.md`, `machines/<host>.md`, `skills/security-keys/SKILL.md`
- Shared facts: `main-seat-login-relay-c6eb201-20261202`, `auth-release-10f1a23-main-legion-20261202`

## Resume steps

1. Read `CLAUDE.md` and `skills/security-keys/SKILL.md` in the repo.
2. `cd /mnt/work/worktrees/omarchy-auth-prompts/card-fixes && git log --oneline master..HEAD` should list the 7 commits above.
3. Run `make gate` and `make test`; both must pass.
4. Ask the owner whether to merge and push, and whether they are at a machine for the installs.
5. Work through "Not yet done" in order. Do the code and docs items while the owner is away.

## Setup & warnings

- Root only through `pkexec-queued`, never sudo. Say a dialog is coming before each one and put an
  APPROVE- label in the command.
- Never run libfido2 tools (`ykman`, `fido2-*`, `ssh-keygen -K`) while a pkexec may be waiting.
- Do not restart the shell while a host is locked, or while a pkexec is in flight.
- Warn the owner before a seat reinstall: it closes SSH connections.
- Ask right before any reboot.
- Use `VAULT_WRITER=agent:codex` for vault or knowledge writes.
- Worktrees go under `/mnt/work/worktrees/<repo>/`. Never hand-edit the sprawl baseline.
- Never run `git stash` in a worktree with uncommitted work; another worktree's stashes share the list.

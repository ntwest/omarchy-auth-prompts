---
kind: status
status: active
owner: ntw
created: 2026-12-01
last_verified: 2026-12-05
---

# Open items and gaps, 5 December 2026

The legacy broker and seat signer are gone, and the source on `master` (`9156d53`) now includes the
`authprompts/` package refactor, card hiding with `approve-pam`, locked-host seat hold, local card
details and countdown, and checked `system-auth` PAM fallback. What is left is the four-host
rollout of `9156d53`, the retirement plan's monitoring step, a few cleanup items (including dead
delegated-card code in `ssh-askpass` and `turns`), and owner decisions. Each item below says its
state, the evidence, and the next step. Items marked **owner** need a decision or an approval.

## Agent Index

- Read when: picking the next piece of work in this repository, or checking whether something is
  already done.
- Evidence: `git log` on `master` (`9156d53`, 3 commits ahead of `origin/master` `cd78670`), the
  [retirement plan](plans/2026-11-29-legacy-privilege-retirement.md),
  `docs/handoff/2026-12-03-132526-card-fixes-merge-and-four-host-install.md`,
  `agent-practice-sprawl check`, and `/etc/pam.d/polkit-1` on omarchy-main.
- Remaining work: everything below.
- Boundary: this page installs nothing and changes no machine.

## Rollout and release

1. **Four-host rollout of `master` `9156d53` is open.** **Owner.** Since 1 December, `master`
   merged `authprompts/` (`1fc1b5f`), `cards-hide-again` (`a742591`), `locked-seat-hold`
   (`10f1a23`), `card-fixes` (`96dc7c7`), `fix/local-card-visibility` (`cd78670`), and
   `fix/asus-waiter` (`08392f3`–`9156d53`). Installed state as of 5 December:
   - `omarchy-main`: user release `cd78670-card-6057deb3dc02` (card from fixed export
     `~/.local/share/auth-cards/72ecf73/plugin`), root half from `10f1a23`, `remote-approval`
     target `3a039c8` with `quiet`.
   - Legion: user release `10f1a23-card-6057deb3dc02`, root half from `10f1a23`, `remote-approval`
     target `3a039c8` with `quiet`.
   - Asus: card rolled back to `5b8b864` (prior to the self-cancel fix in `b610bf4`), no root half
     installed yet (unblocked by `08392f3`–`ab7e197`, which adds checked `system-auth` PAM fallback),
     `remote-approval` target `3a039c8`.
   - Basement: user release `10f1a23` with no card, September waiter still active (item 12a),
     `remote-approval` target not yet updated to `3a039c8` with `quiet`.
   Next: when the owner is at a machine, roll out `9156d53` (user + `--system` where root-half
   files changed, including Asus's checked `system-auth` stack and basement's card/waiter
   replacement).
2. **Basement's release has no card.** Basement's `10f1a23` install predates the card requirement
   there, so its next install stops with the "no authentication card" message unless `--auth-card`
   is passed. That is expected. Copy `plugin/AuthCard.qml` from main's `72ecf73` export.
3. **The update-rollout check is ready for that release.** machine-configuration `fff0ec4`
   checks `ntw.ssh-askpass` as enabled instead of through the removed `ssh-askpass-seat` IPC
   target. Done on 1 December.
4. **Git push status.** `origin/master` is at `cd78670`. `master` (`9156d53`) is 3 commits ahead
   (`08392f3`, `ab7e197`, `9156d53` from `fix/asus-waiter`). **Owner** decides when to push.
5. **`approval-seat` / `remote-approval` alignment.** `remote-approval` `3a039c8` (`pam-quiet`) is
   installed on main, Legion and Asus. Basement still needs the `3a039c8` `--role target` install
   to add `quiet` to its `approve-pam` line. Verify main and Asus Herdr pane choices if any seat
   binary still predates `d24665b`.
6. **`desktop-ssh` installer not run.** machine-configuration `20d6e50` makes `desktop-ssh` use
   `/usr/bin/ssh` and removes the `~/.bashrc` PATH helper. All four machines still have the old
   source line, the helper file and a dangling `~/.local/bin/ssh` link. They are harmless.
   **Owner** decides when to run `install-desktop-ssh.sh` on each host.
6a. **Locked-host seat approval is merged (`10f1a23`), awaiting live checks.** **Owner.** Merged
    2 December (`locked-seat-hold`). Holds a request hidden on a locked screen for up to 30 seconds
    when `approve-pam` leads the stack, with the companion never writing `turn` while locked. Next:
    run the two live checks in step 5 of the
    [locked-host plan](plans/2026-12-02-locked-host-seat-approval.md), then add the note to
    `remote-approval`'s `docs/architecture.md` step 5.
6b. **Polkit cards hiding (`cards-hide-again`) is merged (`a742591`).** Merged 2 December.
    `PATCHED_QUICKSHELL` now includes the `0.3.2.r7` builds, `pam_edit.is_approve_pam_line` exempts
    the strict `quiet` `approve-pam` lines, and `remote-approval` `3a039c8` adds `quiet` on main,
    Legion and Asus. Remaining: finish the root `--system` rollout on Asus and basement (with
    `3a039c8` on basement) so `install.py install --system --check` passes cleanly on all four.
6c. **Reinstalling a seat closes every SSH connection without warning.** On 1 December
    `remote-approval-install install --role seat` ran `ssh -O exit` for each host. `remote-approval`
    `b1db8f8` (and later `3a039c8`) tells the owner when a login gives up after its card was shown.
    Always warn the owner before any seat reinstall.
6d. **Card fixes (`96dc7c7`), compact local card (`cd78670`), and `fix/asus-waiter` (`08392f3`–`9156d53`)
    are merged.**
    - `card-fixes` (`96dc7c7`, merged 3 December) fixed the Asus self-cancel (`b610bf4`), added the
      30 s touch countdown, host, run-as user and escaped command to the local polkit card, and
      split `SecurityKey.js`, `Companion.qml` and `AuthSettings.qml` out of `PolkitAgent.qml`.
    - `fix/local-card-visibility` (`cd78670`, merged 3 December, installed on main) shows the polkit
      action and key countdown on the compact local card.
    - `fix/asus-waiter` (`08392f3`, `ab7e197`, `9156d53`, merged 3 December) adds checked
      `system-auth` PAM fallback, rechecks `system-auth` on PAM settings changes, and rearms the
      touch countdown when PAM requests another touch.
    - Low-priority follow-up: when the 30 s touch limit cancels a request there is no "timed out"
      notice.

## Retirement plan

7. **Steps 2, 3 and 4 are ticked.** Fixed 1 December. Each box names the plan section that records
   its proof: "November 30 verification", "December 1 caller inventory", "December 1 migrations"
   and "December 1 installer change".
8. **Step 6, monitoring and the final matrix, is open.** Nothing in machine-configuration yet
   alerts on a retired unit returning, target trust or PAM drift, or a missing seat socket. The
   final release matrix needs the four-host rollout in item 1 first.
   Found 1 December: main's nightly update-rollout has been on hold since 2026-11-21
   (`hold:update`), when `make test` failed in the old privilege install tests. Those tests are
   deleted and `make test` passes. The stored copy of `/etc/pam.d/polkit-1` that the nightly check
   compares was also missing `remote-approval`'s two lines; machine-configuration `4636630` fixes
   it. **Owner:** a passing `rollout test` lifts the hold and resumes nightly updates with their
   reboots.
9. **Root from Asus to basement is not configured.** **Owner.** Asus's seat has no `root-basement`
   login route. Decide whether Asus should reach `root@omarchy-basement` at all.

## Modules and code structure

10. **`lib/` is now the `authprompts` package.** **Owner.** Merged 2 December (`1fc1b5f`). The
    sprawl charters split it by job into `lib-base`, `lib-turns`, `lib-ssh`, `lib-polkit` and
    `lib-cli`, and each now has a `may_import` list that sprawl checks. The
    [lib package plan](plans/2026-12-01-lib-package.md) is steps 1 to 5 plus the installer matrix
    test of step 6; rollout rides with item 1. Sprawl now sees 48 cross-module imports for the
    first time and reports each as a new `edges` failure. All 48 go the allowed way. **Owner:**
    accept them into the baseline; the tool asks for a reason per edge, and hand edits to the
    baseline are not allowed.
11. **`install.py` is split.** Done 1 December: `authprompts/install/install_core.py`,
    `install_ssh_config.py` and `install_system.py`.
11a. **Dead delegated-card code in `ssh-askpass` and `turns`.** After the legacy broker and seat
     signer were retired, the delegated-card paths in `ssh-askpass` (see
     [ssh-askpass/README.md](../ssh-askpass/README.md)) and `authprompts/turns` are no longer
     reachable from any installed binary. Next: prune the dead delegated-card code and tests once
     the four-host rollout settles.
12. **`polkit-dialog/` mixes shipped and investigation code.** The charters separate the plugin,
    the three shipped helpers, and the tools no release installs. Leave the files where they are:
    two of those tools are live on omarchy-basement (item 12a).
12a. **Basement runs a September waiter, not this repository's.** Checked 1 December over the
     existing SSH connection. Basement's `polkit-1` is `approve-pam`, `approve-pam --was-refused`,
     `pam_exec /usr/local/bin/fido-wait-free`, then `pam_u2f` and `pam_unix`. The
     `fido-contention-watch` service is enabled and active. Both files match
     `polkit-dialog/fido-wait-free.py` and `fido-contention-watch.py` byte for byte. Basement has
     no root half of this repository and no `auth-turn-pam`. Its `pam_u2f` line still names
     `origin=pam://office-tower-omarchy`, which the enrolled keys need, so leave it. The owner
     chose on 1 December to replace it. The steps, with a dry run first, are in
     `/mnt/scratch/omarchy-auth-prompts/basement-replace/PROCEDURE.md` (and
     `~/.local/state/omarchy-auth-prompts-deploy/replace-10f1a23.sh` on basement, to be updated for
     `9156d53` and run over `ssh -tt` from main so main's seat approves it). Open question: with no
     polkit card on basement, `auth-turn-pam` there only adds its 2-second claim wait, so removing
     the two September programs may be all that is needed.

## Contracts between the repositories that nothing tests

13. **The `Tag no-auth-turn` ordering.** Fixed 1 December. `remote-approval`'s managed block tags
    each seat host `no-auth-turn`, so this repository's SSH gate skips it and the seat key service
    takes the turn. The installer writes the `Include` after the block, and `install.py status`
    reports an `Include` above the block as `ssh_config_problem`.
14. **The seat key service calls `~/.local/bin/auth-turn` by path.** Tested here 1 December:
    `tests/test_seat_proxy_contract.py` runs `register`, `wait` and `release` exactly as
    `seat-agent-proxy` does. `remote-approval` still has no test against the real tool.
15. **The card's packaged path.** This installer puts the `auth-cards` card at
    `AuthUi/AuthCard.qml` in both plugins, and both plugins import it by that name. `auth-cards`
    does not know about the path. Next: `auth-cards` documents the two consumers and the path.
15a. **`remote-approval`'s plans and specs still live here.** **Owner.** Seven
     `docs/plans/2026-11-2*-remote-approval-*` plans, the seat key service plan, and the 22 and 24
     November designs describe code in `remote-approval`. Six of those plans have no inbound links.
     Both sister repositories point readers at the 22 November design here. Next: move them to
     `remote-approval` with a stub that links to the new place, after asking the owner, since links
     from the other repos change too.
15b. **Main's seat card is the live `auth-cards` checkout.** **Owner.** `remote-approval-install`
     links `--cards-plugin`, and main's link points at `/mnt/work/projects/auth-cards/plugin`. An
     uncommitted edit there goes live on the next shell restart. Point it at a clean worktree or
     fixed export of `auth-cards` master instead.
15c. **A basement approval stepped aside as "ambiguous request".** At 09:30:15 on 1 December the
     first labelled check on basement stepped aside; the retry at 09:31 passed. `remote-approval`
     master now logs the competing record's subject when it steps aside, so the next occurrence will
     show the cause.

## Stale documents

16. **[Three repositories](architecture/three-repositories.md).** Refreshed 1 December: current
    commits and releases, the retired broker and wrapper, and the SSH turn tag as contract 6.
17. **The [architecture overview](architecture.md).** Fixed 1 December: the card section names
    `auth-cards` as the one source, and the overview links the system pictures and this page.
18. **Machine notes.** Fixed 1 December. The basement note is `machines/omarchy-basement.md`, and
    `machines/omarchy-main.md` gives the live five-line `polkit-1` stack.
18a. **Active roadmap and context docs.** Refreshed 5 December (`docs/open-items.md`,
     `plans/README.md`, `docs/context/current-state.md`, `docs/context/intent-map.md`) to reflect
     `master` at `9156d53` and `omarchy-main` at `cd78670-card-6057deb3dc02`.

## Old worktrees and stashes

19. Four merged, clean worktrees were removed on 1 December (`retire-legacy-payload`,
    `local-auth-cards`, `installer-sprawl`, `retire-queue`), and six more merged, clean worktrees
    were removed on 5 December (`asus-waiter`, `local-card-visibility`, `card-fixes`,
    `cards-hide-again`, `locked-seat-hold`, `diagrams-20261201`). Three older worktrees still have
    uncommitted or unmerged work and were left alone: `build-scratch`, `auth-plugin-spec` and
    `unlock-ux-plan`. The `agentic-docs-*` worktrees and four detached worktrees under
    `agent-practices-*` belong to other tools. The two stashes are kept on purpose; the retirement
    plan's "Existing changes and stashes" section says why.

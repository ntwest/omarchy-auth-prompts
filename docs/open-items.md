---
kind: status
status: active
owner: ntw
created: 2026-12-01
last_verified: 2026-12-02
---

# Open items and gaps, 1 December 2026

The legacy broker and seat signer are gone, and the source now matches what runs. What is left is
one rollout, the retirement plan's monitoring step, a handful of stale docs, and two places where
the code is not yet split well enough for the tools to check its boundaries. Each item below says
its state, the evidence, and the next step. Items marked **owner** need a decision or an approval.

## Agent Index

- Read when: picking the next piece of work in this repository, or checking whether something is
  already done.
- Evidence: `git log` on master, the [retirement plan](plans/2026-11-29-legacy-privilege-retirement.md),
  `agent-practice-sprawl check`, `/etc/pam.d/polkit-1` on omarchy-main, `~/.ssh/config` on
  omarchy-main, and the shared fact `auth-prompts-release-5b8b864-20261201`.
- Remaining work: everything below.
- Boundary: this page installs nothing and changes no machine.

## Rollout and release

1. **Release `03a7039` is on main and Legion only.** **Owner.** On 1 December main took
   `03a7039-card-6057deb3dc02` and passed `APPROVE-RELEASE-03a7039-main`. Legion took the same
   release and its shell restarted, but all three labelled checks ended "Request dismissed":
   Legion's screen was locked, and the card cancels every request on a locked screen. The fix is on branch `locked-seat-hold`, awaiting review.
   Asus and basement still run `5b8b864`. The bundle and card for them are in
   `/mnt/scratch/omarchy-auth-prompts/deploy-03a7039/`. Master has since moved on to the
   `authprompts` package (item 10), so the next release covers all four. Main's card now comes
   from a fixed export of auth-cards `72ecf73`, `~/.local/share/auth-cards/72ecf73/plugin`, for
   both this installer and remote-approval's seat link.
2. **Basement's release has no card.** It was installed before the card became required, so its
   next install stops with the "no authentication card" message unless `--auth-card` is passed.
   That is expected. Copy `plugin/AuthCard.qml` from main.
3. **The update-rollout check is ready for that release.** machine-configuration `fff0ec4`
   checks `ntw.ssh-askpass` as enabled instead of through the removed `ssh-askpass-seat` IPC
   target. Done on 1 December.
4. **Pushed on 1 December.** This repository to `03a7039`, remote-approval to `b1db8f8`, auth-cards
   to `72ecf73`. Commits made overnight on 2 December are local.
5. **`approval-seat` `d24665b` is only on Legion.** Main and Asus still key Herdr pane choices
   without the server socket. Next: install remote-approval master on main and Asus, then set
   pane choices again.
6. **`desktop-ssh` installer not run.** machine-configuration `20d6e50` makes `desktop-ssh` use
   `/usr/bin/ssh` and removes the `~/.bashrc` PATH helper. All four machines still have the old
   source line, the helper file and a dangling `~/.local/bin/ssh` link. They are harmless.
   **Owner** decides when to run `install-desktop-ssh.sh` on each host.
6b. **Polkit cards never hide on main, Legion or Asus.** Found 2 December. On branch
   `cards-hide-again`, awaiting owner review (nothing installed, merged or pushed). `install.py
   install --system --check` on main warns twice. First, the `approve-pam` lines run before our
   waiter and jump (`success=done`, `success=die`), so `pam_edit.analyse` set `talker_first`.
   Second, Quickshell `0.3.2.r7.g2b4501a-8.1` was not in `PATCHED_QUICKSHELL`, although
   quickshell-arch `cdb34ff` (and `ace1349` for `-3.1`) applies the same two polkit patches
   (`0001`, `0002`); `0003` was dropped as upstream since `18c95fa`. So `may_hide` was false and
   every card showed at once instead of waiting hidden for its turn.
   The branch adds both builds to `PATCHED_QUICKSHELL`, and makes `pam_edit.is_approve_pam_line`
   exempt exactly the two `approve-pam` lines (`[success=done default=ignore]`, and
   `[success=die default=ignore]` with `--was-refused`; only `quiet`/`quiet_log`; the exact
   path; `quiet` is required on both lines). Anything looser stays a talker. `pam_waiter.waiter_shape` and `judge` look only at our
   line and below, so they need no change.
   Also needed on each host (main, Legion, Asus): remote-approval must add `quiet` to its first
   PAM line (`[success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/
   approve-pam`), an options-only edit through `remote-approval-install` on each target. Without
   `quiet`, pam_exec sends a pam_error on every non-zero exit, which is the step-aside path; the
   card turns any PAM event into a `pam` word and the companion promotes a request hidden behind
   a busy key (`test_a_pam_event_from_a_chatty_module_...`). Today's file has no `quiet` on line
   1, so with this branch alone `may_hide` stays false (asserted in the tests) until that edit.
   Root reinstall: `lib/pam_edit.py` is a root-half file (`system_apply.FILES`), so after the
   branch is installed for the user, `install.py install --system --check` fails on it with
   "differs from the active release: run install.py install --system", until one `install.py
   install --system` (a root step, one per host: main, Legion, Asus) copies it. The hide decision
   itself runs from the user release; the root copy edits `/etc/pam.d/polkit-1` only.
   Next: owner review, user install, `--system` reinstall per host, then `--check` should show no
   cards-never-hide warning. Item 6c's warning applies to a seat reinstall, not to this one.
6c. **Reinstalling a seat closes every SSH connection without warning.** On 1 December
   `remote-approval-install install --role seat` ran `ssh -O exit` for each host. Herdr's web
   client and three background `BatchMode` checks reconnected at once and queued four touches.
   The background ones gave up after about 14 s while their cards were still up. remote-approval
   `b1db8f8` now tells the owner when a login gives up after its card was shown; it is not yet
   installed on main's seat. Next: install it, and warn before a seat reinstall.

6a. **A locked host cannot yet be approved from a seat.** **Owner.** On branch `locked-seat-hold`,
    awaiting owner review; nothing is merged or installed. The card cancels every request on a
    locked screen, so `approve-pam` loses its race (1 December, Legion). The branch holds the request
    hidden for up to 30 seconds when `approve-pam` leads the stack, with the companion never writing
    `turn` while locked. It needs the first lock reading before the companion starts, because
    `may_hide` is False on every target. The hold needs the strict `approve-pam` line and does not
    require `quiet`, so it engages on main's live line today; a failed seat ends it at once through
    pam_exec's failure message, as intended. Next: review the
    [plan](plans/2026-12-02-locked-host-seat-approval.md), install on a machine, run the two live
    checks in its step 5, then add the note to remote-approval's `docs/architecture.md` step 5.

## Retirement plan

7. **Steps 2, 3 and 4 are ticked.** Fixed 1 December. Each box now names the plan section that
   records its proof: "November 30 verification", "December 1 caller inventory", "December 1
   migrations" and "December 1 installer change".
8. **Step 6, monitoring and the final matrix, is open.** Nothing in machine-configuration yet
   alerts on a retired unit returning, target trust or PAM drift, or a missing seat socket. The
   final release matrix needs the rollout in item 1 first.
   Found 1 December: main's nightly update-rollout has been on hold since 2026-11-21
   (`hold:update`), when `make test` failed in the old privilege install tests. Those tests are
   deleted and `make test` passes. The stored copy of `/etc/pam.d/polkit-1` that the nightly check
   compares was also missing remote-approval's two lines; machine-configuration `4636630` fixes
   it. **Owner:** a passing `rollout test` lifts the hold and resumes nightly updates with their
   reboots.
9. **Root from Asus to basement is not configured.** Asus's seat has no `root-basement` login
   route. Decide whether Asus should reach `root@omarchy-basement` at all.

## Modules and code structure

10. **`lib/` is now the `authprompts` package.** **Owner.** **Merged 2 December (`1fc1b5f`), not yet
    released.** The sprawl charters split it by job into `lib-base`, `lib-turns`, `lib-ssh`,
    `lib-polkit` and `lib-cli`, and each now has a `may_import` list that sprawl checks. The
    [lib package plan](plans/2026-12-01-lib-package.md) is steps 1 to 5 plus the installer matrix test of
    step 6. Left: step 6's rollout, one host at a time. The eight installed root files are
    byte-identical to the new release's, so it needs no root reinstall. Sprawl now sees 48
    cross-module imports for the first time and reports each as a new `edges` failure. All 48 go
    the allowed way. **Owner:** accept them into the baseline; the tool asks for a reason per
    edge, and hand edits to the baseline are not allowed.
11. **`install.py` is split.** Done 1 December: 882 lines, with `authprompts/install/install_core.py`,
    `install_ssh_config.py` and `install_system.py`. The root-installed files did not change.
12. **`polkit-dialog/` mixes shipped and investigation code.** The charters separate the plugin,
    the three shipped helpers, and the tools no release installs. Leave the files where they are:
    two of those tools are live on omarchy-basement (item 12a).

12a. **Basement runs a September waiter, not this repository's.** Checked 1 December over the
    existing SSH connection. Basement's `polkit-1` is `approve-pam`, `approve-pam --was-refused`,
    `pam_exec /usr/local/bin/fido-wait-free`, then `pam_u2f` and `pam_unix`. The
    `fido-contention-watch` service is enabled and active. Both files match
    `polkit-dialog/fido-wait-free.py` and `fido-contention-watch.py` byte for byte, and were copied
    on 20 September by the `install-*.sh` scripts. Basement has no root half of this repository and
    no `auth-turn-pam`. Its `pam_u2f` line still names `origin=pam://office-tower-omarchy`, which
    the enrolled keys need, so leave it. The owner chose on 1 December to replace it. The steps, with a dry run first, are in
    `/mnt/scratch/omarchy-auth-prompts/basement-replace/PROCEDURE.md`. Open question: with no
    polkit card on basement, `auth-turn-pam` there only adds its 2-second claim wait, so removing
    the two September programs may be all that is needed.

## Contracts between the repositories that nothing tests

13. **The `Tag no-auth-turn` ordering.** Fixed 1 December. remote-approval's managed block tags
    each seat host `no-auth-turn`, so this repository's SSH gate skips it and the seat key service
    takes the turn. That works only when the block comes before this repository's `Include`. The
    installer used to write the `Include` at the top of `~/.ssh/config`, so a fresh install would
    have made seat logins take two turns. It now writes it after the block, and `install.py status`
    reports an `Include` above the block as `ssh_config_problem`. On omarchy-main the order was
    already right.
14. **The seat key service calls `~/.local/bin/auth-turn` by path.** Tested here 1 December:
    `tests/test_seat_proxy_contract.py` runs `register`, `wait` and `release` exactly as
    `seat-agent-proxy` does. remote-approval still has no test against the real tool.
15. **The card's packaged path.** This installer puts the auth-cards card at
    `AuthUi/AuthCard.qml` in both plugins, and both plugins import it by that name. auth-cards
    does not know about the path. Next: auth-cards documents the two consumers and the path.

15a. **remote-approval's plans and specs still live here.** Seven `docs/plans/2026-11-2*-remote-approval-*`
    plans, the seat key service plan, and the 22 and 24 November designs describe code in
    remote-approval. Six of those plans have no inbound links. Both sister repositories point
    readers at the 22 November design here. Next: move them to remote-approval with a stub that
    links to the new place, after asking the owner, since links from the other repos change too.

15b. **Main's seat card is the live auth-cards checkout.** **Owner.** `remote-approval-install`
    links `--cards-plugin`, and main's link points at `/mnt/work/projects/auth-cards/plugin`. An
    uncommitted edit there goes live on the next shell restart. Point it at a clean worktree of
    auth-cards master instead.

15c. **A basement approval stepped aside as "ambiguous request".** At 09:30:15 on 1 December the
    first labelled check on basement stepped aside; the retry at 09:31 passed. `approve-pam` calls a
    request ambiguous when two fresh records with live subjects are in its spool. Basement's journal
    shows only the one request in that minute, and the spool is gone, so the cause is unknown.
    Next: remote-approval logs the competing record's subject when it steps aside.

## Stale documents

16. **[Three repositories](architecture/three-repositories.md).** Refreshed 1 December: current
    commits and releases, the retired broker and wrapper, and the SSH turn tag as contract 6.
17. **The [architecture overview](architecture.md).** Fixed 1 December: the card section names
    auth-cards as the one source, and the overview links the system pictures and this page.
18. **Machine notes.** Fixed 1 December. The basement note is now `machines/omarchy-basement.md`,
    and `machines/omarchy-main.md` gives the live five-line `polkit-1` stack: `approve-pam`,
    `approve-pam --was-refused`, `auth-turn-pam`, `pam_u2f` and `pam_unix`.

## Old worktrees and stashes

19. Four merged, clean worktrees were removed on 1 December: `retire-legacy-payload`,
    `local-auth-cards`, `installer-sprawl` and `retire-queue`. Three merged worktrees still have
    uncommitted files and were left alone: `build-scratch` (12 files), `auth-plugin-spec` (4) and
    `unlock-ux-plan` (2). The `agentic-docs-*` worktrees and four detached worktrees under
    `agent-practices-*` belong to other tools. The two stashes are kept on purpose; the retirement
    plan's "Existing changes and stashes" section says why.

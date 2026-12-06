---
kind: archive
status: retired
created: "2026-11-28"
created_at: "2026-11-28T15:06:11Z"
owner: ntw
branch: master
scope: seat-key-service
worktree: /mnt/work/projects/omarchy-auth-prompts
base_commit: 87fb7c12ae258afc3a6bb2a6829ef9223ce90ac6
supersedes: "2026-11-25-151734-seat-key-service-live-rollout-on-main.md"
handoff_reason: "user_requested"
host: grok
---

# Seat key service: card waits, then the local card

> **Retired 2026-12-05: done.** The card wait is configurable (`remote-approval` `c64b370`, 27 s on main), the local card was rebuilt on `auth-cards`, and the old seat signer, askpass and `yk-has-cred` were retired on 1 December. Current state: [current-state.md](../../context/current-state.md).

## Goal

Finish the seat key service after the SSH login cutover. The next code change is a configurable card wait in remote-approval. After that, rebuild the local pkexec card on auth-cards. Leave the older privilege-approval acceptance list, the lock screen, and boot unlock for other scopes.

## Done

Checked on omarchy-main on 2026-11-28, with no pkexec running and an empty auth-turn list:

- `omarchy-auth-prompts` master is clean at `87fb7c1` and matches origin. The last commit embeds the seat and card pictures.
- The user release file reads `b7bb579`, the 2026-11-24 askpass fix. The file was written at 10:49 that day.
- The seat proxy is active. Process 2476670 started at 06:53:54 EST on 2026-11-27 from `~/.local/lib/remote-approval/seat-agent-proxy`. The on-disk binary is the 2026-11-26 master build `0d778ce`.
- `seat.toml` was saved at 10:04 EST on 2026-11-27. It names `ntw-nfc-a`, `ntw-nano-a`, and `ntw-nano-c`. Host entries are `omarchy-legion-laptop`, `omarchy-asus-l203m.local`, and `office-tower-omarchy`.
- `remote-approval` master matches origin at `0d778ce`. `auth-cards` master is clean and matches origin at `dda73d2`.
- The old feature worktrees still exist and are ancestors of those masters. `feat/seat-key-service` is `3e7bc8d`. `feat/pin-mode` is `58b009b`. Both checkouts are clean.
- `herdr-ssh-keeper` has been inactive since 06:52:35 EST on 2026-11-27.

Recorded on 2026-11-26 and 2026-11-27, and not re-run on 2026-11-28:

- Main signs Legion, Asus, and basement user and root logins. The Legion is also a seat on `ntw-nano-c` and signed user and root logins to main, the basement, and Asus.
- Escape on one Legion login refused the other identities on that connection.
- The three Legion seat-choice origins passed: an SSH session, a Herdr pane with no choice, and `approval-seat use main` in that pane.
- The first basement switch try reached the key deadline with no blink. The retry signed user login and root login.
- Two Legion touch cards closed on the 20 second deadline. A later retry signed.

## Not yet done

1. Ask the owner before starting `herdr-ssh-keeper`. It has been stopped since the basement switch. Starting it can open touch cards. Leave it stopped while a card test is in progress.
2. In `/mnt/work/projects/remote-approval`, separate the uncommitted module split from the card-wait change. The split deletes `crates/seat-agent-proxy/src/conn.rs` and adds `conn/`, and it also splits `fido`, `card-client`, and the installer. `docs/architecture.md` only records that the wait is not configurable. This session did not build or review that tree. It is not what is running. Show it to the owner and either finish it as its own commit or set it aside.
3. Make the card wait a setting the service reads. The touch default is 20 seconds and the PIN default is 45. Both live only in `Limits::default`. `main` always passes that default. `seat.toml` has no field. Tests assert the pair `(20, 45)`. A touch card has to stay under the key's 30 second touch wait. `KEY_WAIT` is 35 seconds. The proxy reloads `seat.toml` on `SIGHUP` only. The owner asked for this on 2026-11-27 after the Legion cards closed on the deadline.
4. Install that new proxy, run `doctor --role seat`, and with the owner watching the main screen run one touch login that may take longer than 20 seconds. Put the instruction in the ssh command and say the card is coming before it starts.
5. Rebuild the local pkexec card on auth-cards. That work has not started. `sudo` stays unchanged. Until the rebuild, `ntw.polkit` handles local pkexec and approve-pam steps aside. On the Legion, `pkexec-queued` refuses with "remote privilege scope could not be verified", so the live checks used plain `pkexec`. An Asus pkexec started from an SSH session found no authentication agent.
6. After that local card, retire the old SSH askpass, the old seat signer, seat delegation, any remaining `yk-has-cred` blocks, and the stock ssh-agent that only holds approval keys. The privilege-ssh wrapper stays until herdr no longer needs it for `--remote`.
7. Then append live findings to the existing findings file, update the YubiKey names in the hardware inventory, and send the owner the rulings and deferred minors from the ledger. The spec still says "design, waiting for the owner's approval." Do not mark it built in the same change as the card-wait setting.
8. Leave these out of this scope. The privilege-approval acceptance list is still open: the Asus target checks through 2026-11-17 ended unknown and were not replayed, and Asus as an approving seat is untested. Key choice stays off. The lock screen, boot unlock, the companion spec, and the laptop night-run installer gates are separate tracks. `docs/context/current-state.md`, `plans/README.md`, and `docs/context/intent-map.md` were last verified on 2026-11-16 and still describe that older release. Updating them is a separate docs pass.

## Failed approaches

- The 2026-11-25 handoff still says to install branch heads and then switch hosts. Those switches are done. Its named heads are ancestors of the current masters. Do not install from the old worktrees.
- The 12:58 signature on 2026-11-25 does not count as the Legion remote-approval test. The 2026-11-26 checks do.
- The first basement login after the 06:53 restart on 2026-11-27 reached the deadline with no blink. The 07:01 retry is the passing one.
- Two Legion touch cards closed because the compiled touch wait is 20 seconds. That is why the setting is next. Do not treat a deadline close as a bad key.
- A shared fact still says the user release is `29daf43`. The release file on this machine reads `b7bb579`.
- Do not replay the Asus privilege requests that exited 69. Do not enable `seat_key_choice`.

## Key decisions

- SSH login cutover order was Legion from main, then Asus, then the basement, then the same checks with the Legion as the seat. That order is done.
- One host is added to `seat.toml`, checked live, and only then removed from the old `yk-has-cred` blocks. Rollback is the reverse, from the backups named in the 2026-11-27 notes.
- A local pkexec at the machine stays on the frozen `ntw.polkit` card until the auth-cards rebuild. The seat service's card is the one used for SSH login and remote approval.
- The PIN is checked before the touch. It protects a stolen key. The owner's own software is outside that protection.
- All three root publics belong on all four machines' root lists. That edit was made on 2026-11-27. This session did not recheck the files. The basement config repo copy was recorded as updated and uncommitted.
- `install-on-old-tower.sh` must not replace the live basement `authorized_keys`. The live file has more keys than the two-line repo copy.

## Current state

`omarchy-auth-prompts` is on master at `87fb7c1`, clean, matching origin. The running seat is the `0d778ce` proxy, not the dirty remote-approval tree. `auth-cards` at `dda73d2` is clean. No authentication prompt is in flight. `herdr-ssh-keeper` is stopped.

`remote-approval` has 14 modified files, 1 deletion, and 12 untracked paths on top of `0d778ce`. Treat that as an unfinished split. The card-wait follow-up in `docs/architecture.md` says the setting is not built.

The ledger at `.superpowers/sdd/2026-11-24-seat-key-service/progress.md` still names the old worktrees. Use it for rulings R1 to R20, findings L1 to L6, and the deferred minors. Use the primary checkouts for code.

This session did not recheck Hyprland, the other machines' root privilege binaries, or the plugin symlink. The 2026-11-25 handoff recorded a Hyprland safe-mode session after an 08:33 crash. Do not assume that is still true.

## Pointers

- `/mnt/work/projects/omarchy-auth-prompts/docs/plans/2026-11-24-seat-key-service.md`
- `/mnt/work/projects/omarchy-auth-prompts/docs/specs/2026-11-24-seat-key-service-design.md`
- `/mnt/work/projects/omarchy-auth-prompts/docs/plans/2026-11-23-remote-approval-slices-5-6.md`
- `/mnt/work/projects/omarchy-auth-prompts/.superpowers/sdd/2026-11-24-seat-key-service/progress.md`
- `/mnt/work/projects/omarchy-auth-prompts/docs/context/current-state.md`
- `/mnt/work/projects/omarchy-auth-prompts/docs/context/intent-map.md`
- `/mnt/work/projects/omarchy-auth-prompts/plans/README.md`
- `/mnt/work/projects/omarchy-auth-prompts/docs/architecture/three-repositories.md`
- `/mnt/work/projects/omarchy-auth-prompts/skills/security-keys/SKILL.md`
- `/mnt/work/projects/remote-approval/docs/architecture.md`
- `/mnt/work/projects/remote-approval/crates/seat-agent-proxy/src/conn`
- `/mnt/work/projects/auth-cards`
- `/mnt/work/worktrees/remote-approval/seat-key-service`
- `/mnt/work/worktrees/auth-cards/pin-mode`
- `/mnt/work/worktrees/omarchy-auth-prompts/auth-plugin-spec`
- `/mnt/work/worktrees/omarchy-auth-prompts/unlock-ux-plan`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-service/looks`
- `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md`
- `/mnt/work/projects/machine-configuration-omarchy-main/hardware/hardware-inventory.md`
- `/home/ntw/.config/remote-approval/seat.toml`
- `/home/ntw/.local/share/omarchy-auth-prompts/current`
- `/home/ntw/.local/lib/remote-approval/seat-agent-proxy`

## Resume steps

1. Read this handoff and `skills/security-keys/SKILL.md`. Read the ledger for rulings and findings. Do not follow the 2026-11-25 resume list.
2. Check `pgrep -a pkexec` and `auth-turn list` before any hardware step. Never run a libfido2 tool while a pkexec or an ssh login may be waiting.
3. Ask the owner about `herdr-ssh-keeper` before starting it.
4. Show the owner the dirty remote-approval tree. Finish that split on its own, or set it aside, before editing the card wait.
5. Add the card-wait setting, with a test that the touch wait stays under 30 seconds. Install the new proxy only after that test passes. Run `doctor --role seat`. Restart the shell if the plugin changes. Say that a card is coming, and put the instruction in the ssh command.
6. With the owner at the main screen, run one touch login that is allowed to outlast 20 seconds. Do not send a second card until the owner is watching.
7. Start the local pkexec card on auth-cards only after that login passes. Leave `sudo` alone.
8. Keep the privilege-approval failures, the lock screen, and boot unlock out of this scope.

## Setup & warnings

- The owner is the person who touches the key. Say the card is coming before any ssh login or pkexec. Put the instruction in the command, for example `echo TOUCH-WHEN-READY`. Never print or echo a PIN.
- A cancelled or background ssh can open a string of cards. Escape refuses later identities on that connection in the installed proxy. Do not start `herdr-ssh-keeper` during the test.
- On the Legion, use plain `pkexec`. `pkexec-queued` refuses there with "remote privilege scope could not be verified."
- Unplugged keys produce a harmless ssh line, `sign_and_send_pubkey: signing failed`. The proxy text for a missing key is that no plugged security key holds the requested key.
- The shell restart that loads a plugin change is `env -u HYPRLAND_INSTANCE_SIGNATURE omarchy-restart-shell`, then confirm a new quickshell pid. Do that only with no pkexec in flight.
- This handoff was checked against the live process list, the release file, `seat.toml`, and the three git checkouts. It was not checked by signing a new login.

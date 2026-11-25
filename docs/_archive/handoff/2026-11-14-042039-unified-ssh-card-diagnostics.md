---
kind: archive
status: retired
created_at: "2026-11-14T04:20:39Z"
owner: "ntw"
branch: "fix/unify-ordinary-ssh-touch"
scope: "unified-ssh-touch"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/unify-ordinary-ssh-touch"
base_commit: "ef3375a"
supersedes: "2026-11-14-034635-unified-ssh-card-handoff.md"
handoff_reason: "stopping"
host: "claude-code"
created: "2026-11-14"
last_verified: "2026-11-25"
---

> **Retired — superseded by `docs/handoff/2026-11-25-151734-seat-key-service-live-rollout-on-main.md`.**

## Goal

Finish ordinary touch-only SSH with remote root approval over the same persistent connection. Main to basement passed on 2026-11-14 at 06:25: card shown, owner approved, root ran, master PID unchanged. The other routes are not yet retested.

## Done

- `4ad67bb`: `bin/pkexec-queued` creates `pkexec.lock` 0600 under umask 077, keeps the caller's umask for the command, and repairs a caller-owned 0644 lock in place through fd 9. New shell tests fail against the old wrapper.
- `fb7fe4a`: bounded diagnostics. The privilege card's `shell.qml` warns when its verifier gate refuses, times out, or rejects or opens a verified card. The root seat service logs `seat-hardware` stages 15 to 18 for each `claim_pin` step, stage 19 when the guard's controller entry is gone, stage 20 with `lock=N`, and `seat-context` refusals and claims. One native test covers stage 20.
- Full native gate at `fb7fe4a` exited 0: format, build, strict tidy, 92 tests. One reviewer found nothing blocking. Its test-strength note was fixed.
- User release `fb7fe4a` is installed on all four machines with no drift. On each remote machine the clone under `/tmp/auth-rollout-e943195/source` is at `fb7fe4a`. The rollout files are copied to `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-rollout-e943195/` on main. The root set is still `cf2c66b`.
- Every live `pkexec.lock` is 0600 with its inode kept. Main's was 0644.
- `ef3375a`: docs and machine notes. Shared facts were updated: `auth-ordinary-ssh-touch-conflict`, plus the new `omarchy-main-hyprland-crash-gui-sandbox-no-outputs-20261113`.

## Not yet done

1. Main to Legion also passed at 06:31, master PID 818988 unchanged. Retest routes with Legion or Asus as the approving seat, owner present, one at a time. Only main runs the `fb7fe4a` seat service; install it on another seat only if a test there fails and its log names no step.
2. The cause of the earlier failures is not proved. See the rollout record's section on 2026-11-14.
3. `pkexec` from an agent whose process descends from an SSH login finds no polkit agent and exits 127. Run it through `systemd-run --user --wait --pipe` so polkit uses the desktop session.
4. Done on main: `c9bcbf4` stops an SSH login to an unreachable server from taking a queue turn. Install it on Legion, basement and Asus when convenient. Herdr's own retry pause is a separate change in `/mnt/work/projects/herdr-worktrees/remote-reconnect-pause`, uncommitted, awaiting the owner.

## Failed approaches

- A gui-sandbox run of the card harness crashed main's real Hyprland at 23:00:09. Main had no outputs; DP-2 had disconnected at 22:46:41. Do not run gui-sandbox on main unless `hyprctl monitors` lists an output.
- Inside a Quickshell config root, the plugin failed with "PrivilegeCard is not a type". Load it from outside the root as a `file://` URL, as the real host does. The harness is in the session scratchpad and may be gone.
- Wrong-shell theory, likely ruled out: with no `WAYLAND_DISPLAY`, `omarchy-shell` picks the newest `wayland-N` in `/run/user/1000`. gui-sandbox uses `/run/user/1000/gs-ID`, and only `wayland-1` existed.
- `flock -n <file>` creates the file. Do not use it as a read-only probe.

## Key decisions

- The cancel at stage 13 is a symptom. The card's verifier never claimed its root context: a late claim would give `denied`, not `cancelled`. Python's approval timeout is 120 s, so the cancel came from the native guard, the controller entry, or the PIN wait. The diagnostics decide which.
- The open hypotheses, in this order:
  1. QML or verifier runtime failure in `shell.qml`, which no test has ever run.
  2. A lock probe overrunning its 200 ms limit under load. The guard polls two subprocess probes about every 50 ms.
  3. The target's reply deadline.
- Do not weaken fail-closed lock handling without owner agreement.

## Current state

Main's desktop was restored by a new login at 06:00:41. The `fb7fe4a` seat service is installed on main, backup under `/var/lib/omarchy-privilege-staging/manual-rollout-fb7fe4a/`. Basement's master is PID 819300; the Asus master is not running. No authentication is in flight.

## Pointers

- `docs/proof/2026-11-13-unified-ssh-touch-rollout.md`
- `privilege/native/seat_popup_service.cpp`
- `privilege/native/root_seat_admission_controller.cpp`
- `privilege/native/seat_lock_source.cpp`
- `ssh-askpass/privilege-plugin/shell.qml`
- `lib/privilege_root_seat_controller.py`
- `lib/privilege_popup_verifier_entry.py`
- `bin/pkexec-queued`
- `tests/test-pkexec-queued.sh`
- `.privilege-build/rollout-fb7fe4a/candidate/manifest.json`

## Resume steps

1. Use `docgraph:pickup-handoff` for scope `unified-ssh-touch`. Read the security-keys skill. Confirm `auth-turn list` and `pgrep -x pkexec` are empty.
2. Ask the owner to restore main's session from the safe-mode dialog, with "Load config" or a Hyprland restart. Confirm `quickshell` runs and `omarchy-shell privilege-seat status` answers.
3. Decide with the owner whether to install the root seat service first. Then run one attended test and read the diagnostics as in Not yet done item 3.

## Setup & warnings

- No reboot, no push, no replay of uncertain requests, no approving for the owner.
- Remote admin uses `/usr/bin/ssh -F /dev/null -S ~/.ssh/cm-ntw@<host>:22 -oProxyCommand=/usr/bin/false -oBatchMode=yes -oPubkeyAuthentication=no -oControlMaster=no x <cmd>`. Run `-O check` first.

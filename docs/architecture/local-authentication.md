---
kind: architecture
status: built
owner: ntw
created: 2026-11-07
last_verified: 2026-12-05
---

# Participating local authentication requests share one turn

The queue, SSH gate, Polkit companion and root PAM waiter coordinate participating authentication requests. They reduce overlapping prompts and key use. Arbitrary FIDO clients still need separate coordination.

Every picture on this page is listed in the [diagram index](../diagrams/README.md).

## Overlapping key access is the failure this prevents

Two programs talking to a security key at once can wedge its FIDO applet. A wedged applet answers "Key not found in authenticator" and clears itself in about 30 seconds. Sequential access is harmless; overlap is the problem, not volume.

libfido2 programs take an exclusive `flock` on the hidraw node. They include `pam_u2f`, `ssh-sk-helper`, `fido2-token -I` and `fido2-assert`. python-fido2 programs such as `ykman` take no lock, and neither does `fido2-token -L`. A lockless caller can interleave with a caller that believes it holds the key.

A libfido2 caller that finds the lock held retries 20 times with growing sleeps, then gives up after 21 seconds. A key's touch timeout is about 29 seconds, so an untouched holder always outlasts a new request's wait.

Nothing here opens a key to find out whether it is busy. Devices are counted from the HID report descriptor in sysfs, usage page `0xF1D0`. The polkit card counts with `security-key-status.py --count`. The retired `yk-has-cred` listed devices the same way until its removal on 2026-12-01.

Evidence: [fido_locks](../../polkit-dialog/fido_locks.py), [security-key-status.py](../../polkit-dialog/security-key-status.py). Tests: [test_fido_locks.py](../../tests/test_fido_locks.py). The reproductions are summarised in the [security-keys skill](../../skills/security-keys/SKILL.md). Verified 2026-11-14 by source inspection.

## The turn list orders requests in arrival order

Follow the readiness decision to see when the next request can proceed.

[![Decision flow for which authentication request is ready](../diagrams/authentication-turns/activity-turn-ready.svg)](../diagrams/authentication-turns/activity-turn-ready.svg)

[![PNG of that readiness decision](../diagrams/authentication-turns/activity-turn-ready.png)](../diagrams/authentication-turns/activity-turn-ready.png)

Entries are small JSON files in `/run/user/<uid>/omarchy-auth-prompts/turns/`, one per request. A counter taken under an `flock` on `turns/.lock` orders them. The lock is tried without blocking for up to 2 seconds and never held while sleeping. If it stays busy, callers fail open and run without a turn.

SSH and `pkexec` entries are version 1. Polkit entries are version 2, one per request, written by that request's companion. An SSH or `pkexec` entry lives while its process lives, checked by PID, start time and not being a zombie. A locked `pkexec` entry lives while a process holds `pkexec.lock`.

A finished or cancelled polkit request leaves a tombstone. The tombstone blocks no one and stays until every helper it lists has exited, for at most 30 seconds.

One ready rule decides every turn. An entry that holds its turn blocks everyone. Otherwise only the first eligible entry in place order may start. While a polkit request is live, no `pkexec` entry is eligible and a locked one does not block. A polkit request never waits behind a `pkexec-queued` entry, so the queue cannot wait in a cycle.

A polkit request that continues a `pkexec-queued` call takes that call's place in line. The link matches the program's base name, such as `pkexec true` and `Authorize running '/usr/bin/true'`.

Readers refuse unsafe entries. Each file is opened without following links and must be a regular file of at most 4 KiB. Stored and displayed text loses control and Unicode format characters, has its whitespace collapsed and is cut to 120 characters.

Evidence: [turns](../../authprompts/turns/turns.py), [settings](../../authprompts/base/settings.py) and [text hygiene](../../authprompts/base/textutil.py). Tests: [test_turns_v2.py](../../tests/test_turns_v2.py), including `test_first_in_line_with_a_free_key_is_ready` and `test_turn_is_never_written_over_a_cancelled_or_ended_entry`. Verified 2026-11-14 by source inspection.

## The SSH gate runs from ssh's own configuration

Start with SSH. The gate records the login in the turn list. The watchdog owns cleanup, and askpass reads the existing entry.

[![SSH gate, turn list, watchdog, and askpass](../diagrams/ssh-login/container-ssh-turn.svg)](../diagrams/ssh-login/container-ssh-turn.svg)

[![PNG of the SSH login container](../diagrams/ssh-login/container-ssh-turn.png)](../diagrams/ssh-login/container-ssh-turn.png)

Read down the sequence to see how the gate and askpass use the same entry.

[![Message order for an SSH login taking a turn](../diagrams/ssh-login/sequence-ssh-turn.svg)](../diagrams/ssh-login/sequence-ssh-turn.svg)

[![PNG of that SSH login order](../diagrams/ssh-login/sequence-ssh-turn.png)](../diagrams/ssh-login/sequence-ssh-turn.png)

The gate can exit before registering. If an error occurs after registration, the gate removes the entry.

[![Gate decisions before and after registration](../diagrams/ssh-login/activity-ssh-gate.svg)](../diagrams/ssh-login/activity-ssh-gate.svg)

[![PNG of the SSH gate decision](../diagrams/ssh-login/activity-ssh-gate.png)](../diagrams/ssh-login/activity-ssh-gate.png)

The installer's `--ssh-config` step adds one `Include ~/.ssh/omarchy-auth-prompts.conf` line near the top of `~/.ssh/config`. The included file holds one `Match exec` block that never matches, so it applies no settings. ssh runs it while reading its configuration, before any key access, for every ssh-based tool. `/bin/sh` runs the gate whatever the login shell is. Without an executable `auth-turn`, the block does nothing.

A host opts out with `Tag no-auth-turn` in a `Host` block placed before the `Include`, or with `ssh -P no-auth-turn`. The gate always returns "no match". Any error, Ctrl-C included, leaves ssh as it would be without the gate, and an entry it registered is removed.

The gate takes no turn in these cases:

- the ssh never authenticates, because `-G`, `-O`, `-V` or `-Q` appears among its options, including options after the destination;
- the ssh already has an entry, which happens on a second configuration parse;
- an ancestor ssh holds a turn, as with a ProxyJump's inner `ssh -W`;
- a live ControlMaster socket accepts a connection, so the ssh will be a mux client;
- the server does not answer a direct TCP connect.

The gate resolves the final configuration by running `ssh -G` with the ssh's own arguments. The label is `user@hostname` from that output, falling back to the first-pass `%r@%h`.

Evidence: [gate](../../authprompts/ssh/gate.py), [argument parsing](../../authprompts/turns/ssh_args.py) and the [configuration template](../../ssh/omarchy-auth-prompts.conf.in). Tests: `test_short_circuit_flags`, `test_second_parse_and_proxyjump_share_the_turn` and `test_live_control_master_takes_no_turn` in [test_gate.py](../../tests/test_gate.py), and [test_integration_sshd.py](../../tests/test_integration_sshd.py). Verified 2026-11-14 by source inspection.

## An unreachable SSH server takes no turn

Before registering, the gate tries a direct TCP connect to the resolved host and port. If nothing answers, the login cannot touch the key, so it takes no turn. It no longer holds every other prompt behind it, or shows "SSH connection pending", while it times out.

The probe waits as long as the login's own `ConnectTimeout`, at most 10 seconds. Name lookup and every address share that one deadline. No answer by the deadline counts as unreachable.

Some routes count as reachable without a probe. A ProxyCommand or ProxyJump route cannot be probed from the gate. A missing or malformed host or port proves nothing either. A host that comes up between the probe and ssh's own connect logs in without a turn; that window is accepted.

Evidence: [gate](../../authprompts/ssh/gate.py) `server_unreachable`. Tests: [test_gate.py](../../tests/test_gate.py), including `test_unreachable_server_takes_no_turn`, `test_refused_port_takes_no_turn_through_the_real_probe` and `test_server_unreachable_probes_the_resolved_port`. Verified 2026-11-14 by source inspection.

## A BatchMode login on a terminal is refused

A BatchMode ssh cannot present the askpass card, and on a terminal it could consume the user's keystrokes. The gate stops such an ssh before any turn, key read or watchdog: it has a terminal and `SSH_ASKPASS_REQUIRE` is not `force`. It prints `auth-turn: refusing a BatchMode ssh to <label>`. A BatchMode ssh over a live ControlMaster is left alone, and a detached one without a terminal queues normally.

Evidence: [gate](../../authprompts/ssh/gate.py) and [argument parsing](../../authprompts/turns/ssh_args.py). Tests: `test_explicit_batch_mode_stops_before_turn_key_read_or_watchdog`, `test_explicit_batch_mode_with_live_control_master_is_untouched` and `test_detached_batch_mode_queues_and_reads_the_key` in [test_gate.py](../../tests/test_gate.py). Verified 2026-11-14 by source inspection.

## Waiting SSH logins and pkexec calls tell the user why

The gate waits until the ready rule lets its entry go and no outside program uses the key. Waiters poll every 0.25 seconds. The terminal names the cause, for example `auth-turn: ssh <label> waits: security key in use by Brave`. After 1.5 seconds a critical notification appears; a click runs `auth-turn cancel`, which stops that ssh only if its entry is still waiting. After 2 minutes in total the ssh is stopped and the user is told who had the key.

Inside its turn, with exactly one FIDO device present, the gate reads the PIN tries with one locking `fido2-token -I`. If the count fell by 3 or more for the same plug-in, it posts "Unplug and replug the security key". The per-plug record lives in `~/.local/state/omarchy-auth-prompts/pin-retries.json`.

`pkexec-queued` joins the same list. It waits up to 600 seconds and then exits 75 without running anything; 75 means a real timeout only. A click on its waiting notification exits 130, and `pkexec` never runs. If `auth-turn` is missing or fails in another way, a plain `pkexec.lock` serializes callers. The lock is created mode `0600` under umask 077, and the caller's own umask is restored before the command runs. A caller-owned lock left with another mode by an older release is repaired in place, through the open descriptor, so a holder's `flock` on that inode stays valid. `pkexec` closes inherited descriptors just before it runs the command, so the next caller starts when the previous command begins.

Evidence: [gate](../../authprompts/ssh/gate.py), [waiting](../../authprompts/turns/waiting.py), [notices](../../authprompts/turns/notices.py), [keys](../../authprompts/turns/keys.py) and [pkexec-queued](../../bin/pkexec-queued). Tests: `test_request_cancel_only_while_waiting_and_by_start_time` in [test_gate.py](../../tests/test_gate.py) and [test-pkexec-queued.sh](../../tests/test-pkexec-queued.sh), whose check 11b creates the lock under umask 022 and expects `0600`. Verified 2026-12-05 by source inspection.

## The watchdog holds an SSH turn while the key is in use

Follow the wait loop until the watchdog reaches a terminal action. Each terminal path removes the entry.

[![Watchdog polling and turn cleanup](../diagrams/ssh-login/activity-watchdog.svg)](../diagrams/ssh-login/activity-watchdog.svg)

[![PNG of that watchdog poll](../diagrams/ssh-login/activity-watchdog.png)](../diagrams/ssh-login/activity-watchdog.png)

ssh signs each request in a separate `ssh-sk-helper`. It asks for a PIN with no helper running, between a first helper without a PIN and a second that signs. So a turn ends only after a helper was seen and then none runs, with no prompt open, for 2 seconds.

A prompt is open when ssh reads its terminal, or when it waits on a pipe from an askpass child. A login that never uses the key is released after 10 seconds without a prompt. Timers stop while a prompt is open or ssh is still in a blocking connect, such as a slow tailnet wake-up. A ProxyJump's inner ssh counts as part of the same login.

Two limits always apply. An absolute cap releases the turn 10 minutes after it started, whatever the state. If helpers are still running 3 minutes after the first one appeared, the watchdog kills them and the ssh and tells the user; this covers an untouched key or a stuck server.

An outside program that takes the key while the ssh holds its turn stops the ssh. The terminal says `auth-turn: cancelled: security key taken by <name>`, and a notification names the program. Brief opens are debounced: the taker must still be there at the next scan.

A wrong PIN is checked inside the turn. Once a prompt follows the first helper, the entry is marked `checking` and outlives the ssh. When the turn ends, the watchdog reads the tries again for the same plug-in and reports a drop: "Wrong PIN for your security key: N tries left", with the replug reminder at 3 or fewer.

Evidence: [watchdog](../../authprompts/ssh/watchdog.py), [wrong PIN](../../authprompts/turns/wrong_pin.py) and the timings in [settings](../../authprompts/base/settings.py). Tests: [test_watchdog.py](../../tests/test_watchdog.py), including `test_release_two_seconds_after_the_last_helper`, `test_kill_cap_paused_while_the_pin_is_typed`, `test_absolute_cap_releases_an_abandoned_question` and `test_a_connect_is_not_a_prompt_but_pauses_the_grace`. Verified 2026-11-14 by source inspection.

## The askpass shows only verified context

The askpass is display only; the gate takes the turn. It reads its label, root warning, PIN tries and fingerprint facts from its parent ssh's entry, matched by PID and start time. It never takes them from the environment, which a ProxyJump's inner ssh inherits. With no matching entry, the card says "unverified host".

The PIN field is used only for ssh's own local prompt, `Enter PIN for ED25519-SK key …` or the ECDSA-SK form. A server's keyboard-interactive prompt is shown as text marked "Server asks:", so a server cannot imitate the PIN request. The answer travels back through a mode `0600` FIFO in a `0700` directory under the runtime directory.

A ProxyJump hop's inner ssh has no entry of its own, so its prompts show as unverified. A security key held in `ssh-agent` runs its helper under the agent, so that login's turn ends on the grace timer. Neither is used on these machines.

Evidence: [askpass](../../authprompts/ssh/askpass.py) and [askpass model](../../ssh-askpass/plugin/AskpassModel.js). Tests: `test_classify` and `test_context_trusts_only_the_parent_ssh_entry` in [test_askpass.py](../../tests/test_askpass.py). Verified 2026-11-14 by source inspection.

## The gate and companion own request lifetimes

The SSH configuration hook registers a turn before eligible key access. Existing ControlMaster reuse can avoid a new authentication turn. The configuration gate returns no-match; its failure preserves ordinary SSH behavior. Askpass displays context while the gate and watchdog own admission and cleanup.

The Polkit companion owns its request's queue entry. Readiness considers participating requests and observed outside key users. Cancellation is recorded before promotion: a `cancel_requested` entry cannot become usable. A root waiter that has already exited cannot be recalled.

The card waits up to one second for companion confirmation. A PAM conversation shows it immediately. Once visible, it remains until completion. Locked requests cancel and produce an after-unlock notice. An already-running orphan helper may continue blinking until timeout.

## The polkit companion claims helpers and decides visibility

Find the companion and PAM waiter on either side of the turn list. The companion owns the visible prompt. The waiter coordinates when PAM can proceed.

[![Polkit agent, companion, and PAM waiter sharing the turn list](../diagrams/polkit/container-polkit-turn.svg)](../diagrams/polkit/container-polkit-turn.svg)

[![PNG of the polkit container](../diagrams/polkit/container-polkit-turn.png)](../diagrams/polkit/container-polkit-turn.png)

Follow the companion’s registration and the waiter’s reply. Exit zero skips the hardware-prompt path and can lead to a password prompt.

[![Message order for a local polkit approval](../diagrams/polkit/sequence-polkit-turn.svg)](../diagrams/polkit/sequence-polkit-turn.svg)

[![PNG of that polkit order](../diagrams/polkit/sequence-polkit-turn.png)](../diagrams/polkit/sequence-polkit-turn.png)

The polkit adapter is split by job. `PolkitAgent.qml` owns the request and the card. `Companion.qml` runs one companion process per cookie and passes what it says back to the card. `AuthSettings.qml` applies the `[polkit]` settings, never while a request is active. `PolkitModel.js` holds the pure decisions and `SecurityKey.js` the key wording.

The card starts one companion, `auth-turn polkit-session`, per request cookie. It passes the cookie and label on stdin, not in the arguments. The companion claims its request's root helpers by systemd unit instance name. The name must list this Quickshell as the peer and this user's uid, and be newer than a high-water mark and than the agent's last tombstone.

The companion may keep the card hidden only when every safety condition holds:

- the waiter line sits directly above a known PAM shape;
- the `pam_u2f` line has `cue`, so PAM speaks before the key blinks;
- no module that talks to the user runs before the waiter line;
- the running Quickshell is the locally patched build;
- the helper's sandbox lets the waiter read the turn list;
- this request's helper is claimed and its waiter is seen running.

Otherwise the card shows at once. Any PAM conversation event also shows the card, so a key can never prompt behind a hidden card.

A waiting request gets a critical notification after 1.5 seconds; a click cancels it. After 60 seconds of total waiting it is cancelled with a notification naming the blocker. In its turn, an outside program taking the key while one of its helpers holds the lock cancels it. Once `pam_u2f` is over, nothing outside cancels it.

The card checks the lock screen while the agent is active, not only while visible: on open and every 500 milliseconds. A request arriving at a locked screen is cancelled before a touch can approve it. After unlock, one "Privileged request blocked" notification lists the blocked requests.

**A locked screen holds a request for a seat.** This is on `master` since 2 December (`10f1a23`) and installed with release `323aa3d`; its two live checks are still open. When the first active line of `/etc/pam.d/polkit-1` is remote-approval's `approve-pam`, a request on a locked screen is held hidden instead of cancelled, so a seat can approve it. The line must match `pam_edit.is_approve_pam_line` exactly: `pam_exec.so` with `quiet`, and no `stdout`, `expose_authtok`, `seteuid`, `log=` or `type=`. Without `quiet`, every step-aside would print a PAM message and end the hold.

The card takes its first lock reading before it writes the companion's start line, and the line carries `"locked": true|false`. A companion that gets no reading within 800 ms (`LOCK_PROBE_MS`) starts as unlocked. A companion that starts locked, or hears `locked`, never writes `turn` (not through `go`, the claim or the ready path, and whatever `may_hide` says), so the root waiter keeps `pam_u2f` back. The start line is needed because `approve-pam` talks to PAM above the waiter, so `may_hide` is false on every target and an unheld companion would write `turn` on its first tick.

The hold needs `cue` on the `pam_u2f` line. It is provisional until the companion says `waiting` (helper claimed). If that has not happened 1 second after the request began (`PROVISIONAL_HOLD_MS`), the card cancels the hold. The card also cancels as before, with the after-unlock notice, in three cases: the hold passes 30 seconds (`LOCKED_HOLD_MS`, equal to `locked_hold` in settings); a confirmed hold sees any companion state but `waiting` (`turn`, death); or a PAM conversation event arrives. A failed or stepped-aside `approve-pam` prints such an event, so it ends the hold, as intended. An `unknown` reading during a hold counts as locked. A request that completed meanwhile is not cancelled and leaves no notice. On unlock the card sends `unlocked` and carries on. `PolkitModel.lockedAction` makes the decision. The remaining live checks are step 5 of [Let a seat approve a request on a locked host](../plans/2026-12-02-locked-host-seat-approval.md).

The card begins a flow once per flow object, from either `flowChanged` or `authenticationRequestStarted`, whichever comes first. So the header always names the request a touch approves, whatever order Quickshell signals in. A wrong-password restart keeps the same flow object and does not begin again.

Evidence: [companion](../../authprompts/polkit/polkit_session.py), [hide checks](../../authprompts/polkit/system_checks.py), [card](../../polkit-dialog/PolkitAgent.qml), [companion process](../../polkit-dialog/Companion.qml), [settings applier](../../polkit-dialog/AuthSettings.qml), [card model](../../polkit-dialog/PolkitModel.js) `shouldBegin`, `holdBackMs` and `lockedAction`, [locked hold setting](../../authprompts/base/settings.py) `locked_hold` and [approve-pam shape](../../lib/pam_edit.py) `is_approve_pam_line`. Tests: [test_polkit_session.py](../../tests/test_polkit_session.py), [test_polkit_card_wiring.py](../../tests/test_polkit_card_wiring.py) and the `shouldBegin` and locked-hold checks in [polkit test-model.js](../../polkit-dialog/test-model.js). Verified 2026-12-05 by source inspection.

## The PAM waiter coordinates access without authenticating

The root waiter reads companion state before `pam_u2f`. Exit zero skips only the recognized prompting shape. Other outcomes preserve the underlying PAM stack. The waiter never grants authentication.

The waiter line is `auth [success=N default=ignore] pam_exec.so quiet quiet_log <waiter>`, where N counts the prompting lines below it. Exit 0 comes from one guarded path only. It needs the same answer seen twice: this helper's request is cancelled or a tombstone, or this helper is an orphan, and exactly one entry lists it. Skipping can only lead to a password prompt. A missing, crashing or killed waiter ends as `PAM_SYSTEM_ERR`, which `default=ignore` treats as "go on".

The waiter takes the user's uid from its helper's cgroup unit name, never from `PAM_USER`. It reads the runtime directory through directory descriptors, requires owner and mode `0700`, and accepts at most 256 regular single-link entry files of at most 4 KiB. It writes nothing, signals nothing and opens no device. It is installed root-owned under `/usr/local/lib/omarchy-auth-prompts/`.

The waiter, installer and hide checks share PAM-shape analysis. Five recognized shapes sit below the waiter line. Unknown shapes refuse hiding or editing.

Four end in `pam_unix`: the clamshell gate, `pam_fprintd` and `pam_u2f`; `pam_u2f` first, then the gate and `pam_fprintd`; the gate and `pam_fprintd` alone; and `pam_u2f` alone. A fingerprint request therefore also waits its turn. The fifth, `fido2+system-auth`, is `pam_u2f` followed by `auth include system-auth`, as on the Asus laptop. It counts only while `/etc/pam.d/system-auth`'s auth lines equal the checked sequence, so a changed `system-auth` stops hiding and editing until it is checked again. Any other include is never a shape.

The picture shows the order on a target with remote approval, and what each exit means.

[![PAM stack order on a target and what each exit does](../diagrams/polkit/activity-pam-stack.svg)](../diagrams/polkit/activity-pam-stack.svg)

`install.py install --system` refuses an unpatched Quickshell, a setuid helper, a `pam_u2f` line without `cue` or an unchecked `system-auth`. `uninstall --system` removes only its own line, so Omarchy's later edits survive. `sudo`'s PAM file is never touched and stays the way back.

Evidence: [PAM waiter](../../lib/pam_waiter.py), [PAM analysis](../../lib/pam_edit.py), [system installer](../../lib/system_apply.py) and [checks](../../authprompts/polkit/system_checks.py). Tests: `test_waiter_shape`, `test_our_line_and_its_n` and `test_a_cancelled_request_skips_only_a_known_shape` in [test_pam_waiter.py](../../tests/test_pam_waiter.py), the `system-auth` cases in [test_pam_edit.py](../../tests/test_pam_edit.py), and [test_install_system.py](../../tests/test_install_system.py). Verified 2026-12-05 by source inspection.

## Root helpers apply the key order and PIN settings

Authentication order and PIN-on changes use the apply helper; PIN-off has separate `auth_admin` authorization.

Two settings in the user's own `~/.config/omarchy/shell.toml` drive them. `[polkit] auth-order` is `key-first` or `finger-first`. `[polkit] security-key-pin` is `required` or `off`. Unset leaves the PAM file as it is. Theme values are ignored.

Each helper has its own polkit action, split by security direction:

| Helper | Action | May do |
| --- | --- | --- |
| `auth-prompts-apply` | `org.ntw.auth-prompts.apply`, allowed for the active session | Reorder the known lines and turn the PIN on with `--pin required`. `--pin off` exits 2. |
| `auth-prompts-pin-off` | `org.ntw.auth-prompts.pin-off`, always `auth_admin` | Turn the PIN off. It takes no arguments. It refuses while a credential in the authfile itself requires a PIN. |

The program `pkexec` ran fixes what a run may do; no argument or environment value can widen it. Turning the PIN on is refused when the plugged-in key has no PIN set.

The card never weakens authentication on its own. It checks `auth-turn pam-settings` first and runs `pkexec` only when the helper would succeed. When the setting says the PIN should be off, it posts the administrator command instead of running it.

Every change to `/etc/pam.d/polkit-1` holds an exclusive lock on `/var/lib/omarchy-auth-prompts/apply.lock`. A change takes a backup and writes through a temporary file, `fsync` and rename. A failed post-condition restores the backup. The first backup and the newest 10 are kept.

Evidence: [apply helpers](../../lib/auth_apply.py), [system installer](../../lib/system_apply.py) and the card's settings handling in [PolkitModel.js](../../polkit-dialog/PolkitModel.js). Tests: [test_auth_apply.py](../../tests/test_auth_apply.py), including `test_reorder_both_ways_moves_only_the_known_lines`, and [test_polkit_auth_order_wiring.py](../../tests/test_polkit_auth_order_wiring.py). Verified 2026-11-14 by source inspection.

## User and root pieces install separately

User releases and root PAM artifacts have separate installers. Installed shell plugins remain user-writable copies. Root-owned dialog distribution and its proposed package hook are separate unfinished work.

A user release is a byte-compiled copy in `~/.local/share/omarchy-auth-prompts/releases/<version>/`, verified in a staging directory and then renamed into place. Launchers in `~/.local/bin` run the current release; nothing points into the working tree. A manifest records every file written, with its hash, and every file replaced, with its backup. `uninstall` removes only files still as installed and restores the backups; `rollback` re-activates the previous release. The `--ssh-config` step runs only after a dry run of the gate against the user's own configuration passes. The shell restarts only when no authentication prompt is live.

The root install, `install.py install --system`, runs through one `pkexec-queued`. It also refuses while an older `auth-turn` gate, watchdog or wait is running, because those ignore polkit entries. `--trial` installs a throwaway PAM service, `/etc/pam.d/auth-turn-trial`, for a `pamtester` check before the real file changes.

Evidence: [install.py](../../install.py) and [system installer](../../lib/system_apply.py). Tests: [test_install.py](../../tests/test_install.py) and [test_install_system.py](../../tests/test_install_system.py). Verified 2026-11-14 by source inspection.

## Outside key users are classified, not opened

The key scan reads FIDO nodes from sysfs, libfido2 locks from `/proc/locks` and the descriptor links of processes this user may read. It opens nothing. Each process using a key is one of three kinds:

- `lock`: it holds the libfido2 lock;
- `open`: it has a node open without the lock and is not a libfido2 program, such as a browser's WebAuthn request or `ykman`; this kind can wedge the key;
- `waiting`: a libfido2 program queueing on the lock; it blocks nobody.

A queued ssh and everything under it count as ours, and so do each entry's recorded owners and the helpers a live polkit entry lists. A tombstoned request's helper that still holds the lock is named "a cancelled authorization". A polkit helper of another uid is always `waiting`. An inotify open on a FIDO node triggers a scan at once, on top of the periodic 0.25-second scan.

Names are for display only. Known programs get friendly names, such as Brave, Firefox and systemd-cryptenroll; unknown ones appear as `name (pid N)`. Notifications are sent as the `omarchy-action` app so they show during Do Not Disturb, and are removed by their summary token.

Evidence: [keyuse](../../authprompts/turns/keyuse.py), [names](../../authprompts/base/names.py), [keywatch](../../authprompts/turns/keywatch.py) and [events](../../authprompts/base/events.py). Tests: `test_lock_open_and_waiting`, `test_everything_under_a_queued_ssh_is_ours` and `test_owners_and_their_children_are_ours` in [test_keyuse.py](../../tests/test_keyuse.py), and [test_names.py](../../tests/test_names.py). Verified 2026-11-14 by source inspection.

## Quickshell must carry the local polkit queue fix

Quickshell 0.3.1's polkit agent activates a second request while the first is live, then deletes the second when the first finishes. That request's `pkexec` waits forever. The local build fixes activation and acts only on the flow that finished.

The installer and hide checks accept only the patched builds listed in `PATCHED_QUICKSHELL`: `0.3.1-1.1`, `0.3.1-1.4`, `0.3.2-1.1`, `0.3.2.r7.g2b4501a-3.1` and `0.3.2.r7.g2b4501a-8.1`. Those checks also confirm the running agent started after that build was installed. An official update replaces the patched build; cards then stop hiding, and `install --system --check` reports it. `pkexec-queued` stays the defence for this project's own callers. D-Bus clients such as udisks and systemctl can still overlap on an unpatched shell.

Evidence: [system checks](../../authprompts/polkit/system_checks.py) `PATCHED_QUICKSHELL`, the unsent [upstream notes](../../handoffs/quickshell-polkit-queue-upstream-report.md) and the [repro script](../../handoffs/quickshell-polkit-repro/two-overlapping-pkexec.sh). Verified 2026-11-14 by source inspection.

## Escape cannot stop a key that is already waiting

Cancelling a polkit request closes the helper's connection, but `pam_u2f` stays blocked until a touch or the key's timeout of about 29 seconds. The helper keeps the libfido2 lock meanwhile, so the key keeps blinking. Touching that orphaned wait approves nothing: polkit refuses the late result with "No session for cookie". A cancel from another process is ignored by the key; only the request's own channel can cancel it.

Evidence: live tests T4t and T8c in the [raw live-test logs](../../plans/live-test-2026-09-16/README.md) (the test plan is archived at `docs/_archive/plans/dialog-live-test.md`), and the card's orphan handling, `securityKeyOrphaned`, in [PolkitModel.js](../../polkit-dialog/PolkitModel.js). The proposed upstream fix is in [pam-u2f proposals](../../plans/pam-u2f.md). Verified 2026-11-14 by source inspection.

## The card names a program that contends for the key

`security-key-status.py` reports the key's `holders`, `waiters` and `openers`, and each opener carries `locked`. A missing `locked` field counts as locked. The card words a lock holder as in use and taking turns ("Key in use by Brave — waiting"). It words a lockless opener as a risk, naming the consequence rather than judging the program: "ykman is using your key — this can leave it unresponsive for about 30 s". The risky line outranks the holder line, and keeps "touch it to clear" when an orphaned wait also exists.

A failed device count is not "no key": the card accepts a count only on exit 0 with numeric output. The status script parses locks only through `fido_locks.py`, matching device and inode and `FLOCK` type, including `->` waiter lines. The card never opens a key to count it.

Evidence: [SecurityKey.js](../../polkit-dialog/SecurityKey.js) `securityKeyRiskyOpener`, `securityKeyRiskyText` and `securityKeyStatusText`, [security-key-status.py](../../polkit-dialog/security-key-status.py) and [fido_locks.py](../../polkit-dialog/fido_locks.py). Tests: [polkit test-model.js](../../polkit-dialog/test-model.js), [test_security_key_status.py](../../tests/test_security_key_status.py) and [test_fido_locks.py](../../tests/test_fido_locks.py). Verified 2026-12-05 by source inspection.

## pam_u2f logging can be turned on and filtered

`polkit-dialog/install-pam-u2f-logging.sh` adds `debug` to the polkit `pam_u2f` line and a `LogFilterPatterns` allow-list drop-in on `polkit-agent-helper@.service`. `debug` also sets `FIDO_DEBUG`, so libfido2 would log every HID frame, including the credential ID. The filter keeps about six lines per authentication. `debug_file=` cannot be used, because the helper runs with `ProtectSystem=strict`, so the journal is the sink. The installer backs up only when `debug` is off, and uninstall strips the option rather than restoring a copy. Which machines have it on is recorded in `machines/<host>.md`.

`pam-u2f-trace.py` reads that journal, groups lines by helper PID and prints one verdict per authentication: `KEY_OK`, `KEY_SEEN`, `NO_DEVICE`, `NO_MATCH`, `NO_CREDS` or `INCOMPLETE`. `NO_MATCH` repeated with a counted device and no lock holder points to a wedged applet.

Evidence: [install-pam-u2f-logging.sh](../../polkit-dialog/install-pam-u2f-logging.sh) and [pam-u2f-trace.py](../../polkit-dialog/pam-u2f-trace.py). Tests: [test_pam_u2f_trace.py](../../tests/test_pam_u2f_trace.py). Verified 2026-12-05 by source inspection. The September `fido-wait-free` and `fido-contention-watch` programs beside them are diagnostics now; `auth-turn-pam` replaced the waiter, and no machine runs either since 5 December.

## The code follows module charters

User code is the `authprompts` package. Its subpackages are charters in `agent-practice-sprawl.toml`, and each may import only the ones below it:

| Charter | Paths | May import |
| --- | --- | --- |
| `lib-base` | `authprompts/base/` | nothing internal |
| `lib-turns` | `authprompts/turns/`, `lib/pam_waiter.py` | `lib-base`, the dialog helpers |
| `lib-ssh` | `authprompts/ssh/` | `lib-turns`, `lib-base` |
| `lib-polkit` | `authprompts/polkit/`, `lib/pam_edit.py`, `lib/system_apply.py`, `lib/auth_apply.py` | `lib-turns`, `lib-base`, the dialog helpers |
| `lib-cli` | `authprompts/cli/` | `lib-ssh`, `lib-polkit`, `lib-turns`, `lib-base` |
| `install` | `install.py`, `authprompts/install/`, `bin/` | the four library charters |

The root half stays flat on purpose. `lib/pam_waiter.py`, `lib/pam_edit.py`, `lib/system_apply.py`, `lib/auth_apply.py` and `polkit-dialog/fido_locks.py` import only each other and the standard library. The emergency path, `python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall`, depends on that layout. It also means a user release needs no root reinstall and leaves `--system --check` clean.

[![Python charters and import direction](../diagrams/system/component-lib.svg)](../diagrams/system/component-lib.svg)

Evidence: [agent-practice-sprawl.toml](../../agent-practice-sprawl.toml) and `system_apply.FILES` in [system_apply.py](../../lib/system_apply.py). Tests: [test_layering.py](../../tests/test_layering.py), the byte-identity checks in [test_install_system.py](../../tests/test_install_system.py) and the import trace in [test_install.py](../../tests/test_install.py). Verified 2026-12-05 by source inspection.

## Discovery avoids opening the security key

Discovery reads sysfs, process and lock state. Repeated silent password fallback triggers replug advice; it does not prove the applet is wedged. The manual USB-reset action is restricted to a tested hub port and rechecks device identity, companion-port emptiness and idle FIDO users.

Physical voltage cutoff and recovery of an actively wedged applet remain unverified. The lock-screen key/PIN product, key-only retry policy, key-manager/PAM profiles and upstream reporting also remain separate tracks.

## Tests never reach the real key or desktop

Test mode is on only when `OMARCHY_AUTH_PROMPTS_TEST=1` and `OMARCHY_AUTH_PROMPTS_RUNTIME` is an absolute path outside `/run/user/`. Only then do runtime, state, timing and tool overrides apply. With the flag set, outside tools run only through a stub a test names. Without one, key reads return "unknown" and notifications are skipped. Outside test mode a leaked variable changes nothing.

Evidence: [settings](../../authprompts/base/settings.py). Tests: [test_settings.py](../../tests/test_settings.py) and [conftest.py](../../tests/conftest.py). Verified 2026-11-14 by source inspection.

## Evidence

- Code: [queue](../../authprompts/turns/turns.py), [SSH gate](../../authprompts/ssh/gate.py), [watchdog](../../authprompts/ssh/watchdog.py), [companion](../../authprompts/polkit/polkit_session.py), [PAM waiter](../../lib/pam_waiter.py), [PAM analysis](../../lib/pam_edit.py), [system installer](../../lib/system_apply.py), and [fallback recovery](../../authprompts/polkit/key_recovery.py).
- Tests: [layering](../../tests/test_layering.py), [turn lifecycle](../../tests/test_turns_v2.py), [gate](../../tests/test_gate.py), [watchdog](../../tests/test_watchdog.py), [companion](../../tests/test_polkit_session.py), [waiter](../../tests/test_pam_waiter.py), [PAM shapes](../../tests/test_pam_edit.py), [card wiring](../../tests/test_polkit_card_wiring.py), [ordering](../../tests/test_polkit_auth_order_wiring.py), and [recovery](../../tests/test_key_recovery.py).
- Historical designs: the C1 and C2 designs, their reviews, plans and the fingerprint addendum were retired on 2026-11-14 and are in Git at `ce94c33`; their [decision log entry](../context/decisions.md) lists them. The PIN tries wording for one try left now reads "Last PIN attempt — another mistake blocks the key", not the specs' wording. The ControlMaster check connects to the resolved socket, not `ssh -O check` as the first C1 review proposed.
- Verified: 2026-11-07 through source and test inspection, 2026-11-14 by source inspection for the sections added that day, and 2026-12-05 by source inspection for the locked hold, the fifth PAM shape, the polkit file split, the `pkexec.lock` mode, the contention wording, pam_u2f logging and the module charters. The 2026-11-07 precommit review ran the project gate and automated tests; its results are recorded in the [review report](../_archive/context/2026-11-07-documentation-review.md). No hardware probes or PAM changes ran during either pass.

---
kind: research
status: retired
last_verified: 2026-11-14
owner: ntw
created: 2026-11-13
---

# Ordinary SSH connection reuse rollout

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Two routes now pass. On 2026-11-14 supported root commands from main to basement and from main to Legion ran over the existing ordinary SSH connection after the owner approved each card on main. User release `fb7fe4a` is installed on all four machines with no manifest drift. Main also runs the `fb7fe4a` approval-seat service; the other machines keep the `cf2c66b` root set. Routes approved on Legion or Asus have not been retested.

## Source and behavior

Runtime source is `cf2c66b28147f2270c2afe0f54f7908b337ea6a1`. Desktop and shell selection comes from configuration commit `56b3b2b` in `machine-configuration-omarchy-main`.

Ordinary SSH keeps the configured login identity and persistent connection. Each supported login adds its own approval forwarding. Root requests borrow that connection without another SSH authentication. Root enrollment, command approval and signed outcomes still govern execution.

The desktop helper selects the installed SSH integration. A managed Bash initializer adds a directory containing only the SSH launcher before the noninteractive early return. Existing terminals need a new shell to pick up this selection.

The [design](../specs/2026-11-13-unified-ssh-touch-design.md) and plan (retired 2026-11-14; in Git at `ce94c33`) describe the supported scope.

## Installed root artifacts

The final candidate manifest has SHA-256 `f4974395508c9cdbb324ddfd6d515e63d4f3e3f25fb3d7a5d81875278015be69`. It contains 42 root artifacts. Compared with the preceding `e943195` root installation, only the seat approval service changed.

| Artifact | SHA-256 |
| --- | --- |
| Root seat approval service | `192132c2732297860b859b86bd40d64aebd09d90101291d358d44327902aa2d8` |
| Root broker, retained | `545677527caf849e316de984b1984f57aaf695da97827841de5a9cf57d6e7743` |
| Final payload archive | `a696efb706e588c79ff2948ff3209b07e84955023fbae3a128524fe92569a4e8` |

| Machine | Policy generation | Root role | Final controller |
| --- | --- | --- | --- |
| Main | 4 | Target and approval seat | Installed and loaded hash verified |
| Legion | 3 | Target and approval seat | Installed and loaded hash verified |
| Basement | 2 | Target only | Installed; seat service remains inactive |
| Asus | 2 | Target and approval seat | Installed and loaded hash verified |

The final installer checked all 42 installed root hashes on each machine. It proved zero active committed jobs before replacing files. It also synchronized target-generation floors: main 4, laptop 3, basement 2 and Asus 2. Main and Asus each raised two route entries. Legion needed no further floor increase.

Legion advanced from generation 2 to 3 during the preceding installation. Three new Signal Desktop policy actions caused source drift. Review found all three required administrator authentication and added no execution mapping. Recovery retained the old policy files, proved zero committed jobs, moved an inert broker socket aside, and refreshed the policy through the installed lifecycle. The final controller update preserves that generation.

## Bugs found during live checks

The first borrowed connection requested the private transport's default one-hour lifetime. The borrowed transport allows at most ten minutes. Commit `42fc1cd` corrected the initial lifetime.

A later root check was refused before an approval card opened. Native diagnostics found a generated intermediate directory at mode 0755. The native verifier requires private runtime ancestors. The opener now creates and checks each managed directory at mode 0700.

The same diagnostic also exposed OpenSSH's socket publication behavior. OpenSSH binds a temporary filename, creates the final hard link, and removes the temporary name. The kernel still reports the original name. The verifier now matches the socket's filesystem inode and mount device through Linux socket diagnostics. The live SSH master must hold that listener. Peer UID, process identity, installed executable and fixed no-authentication control checks remain required.

The corrected native record and process checks passed against the actual persistent main-to-basement SSH connection. That diagnostic exercised connection validation; it did not execute a root command.

A refused route open could also leave its borrowed runtime behind. The source now releases it after a proved rollback. Uncertain outcomes retain recovery state. A failed release reports incomplete cleanup rather than claiming the runtime was removed.

## Verification and remaining acceptance

The final Python gate passed with zero lint or type errors. The project suite passed 4,711 Python tests, with 191 skips and five existing fork warnings. JavaScript, shell and 20 Qt checks also passed.

The final native gate exited zero after formatting, strict compilation, 199 clang-tidy inputs and 92 tests. The new regression publishes a socket through a temporary hard link and retains the inherited-listener check. Focused Python, native and installation-script reviews found no remaining actionable findings.

The first final native build overlapped another build and lost an archive during linking. A serialized run then exposed strict lint findings. Those were corrected without suppressions. The final foreground run is recorded in `/tmp/unified-ssh-native-final-gate-fix.log`.

Before the final controller update, non-root SSH commands passed to all three remote machines without a new authentication. Their persistent master PIDs stayed unchanged. The final root-command checks failed before an approval card appeared. Fresh hardware-key SSH login, all twelve physical approval routes, both keys and crash/reboot behavior remain outside this acceptance record.

Main's root installation session `51543` completed with exit zero. The first ordinary-SSH test, session `17296`, returned 74 after waiting for its route to expire. Its request was `8c48899ebaccd3daa32fdf7bdc95fa25`. The test used `/usr/bin/env` to carry its marker, but basement's six reviewed executable mappings exclude that program. Recovery reported unknown. The request was not replayed and its submission records remain retained.

A separate supported Bash test, session `49848`, returned 74 promptly without a card. Its request was `580a3665815447ac93a838209aee521d`. Authenticated status recovery proved `not started`. Its log is `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-basement-cf2c66b-2.log`. The SSH entry discarded the interactive response diagnostic, so the empty log did not identify the failing stage. Investigation and a diagnostic-output fix are in progress. An uncertain outcome must not be replayed.

## Later findings on 2026-11-13

An in-process diagnostic, request `cd4659be8daf9e796b1bdfdda211e26b`, stopped at target readiness. Basement's `pkexec.lock` was mode 0644. `acquire_authentication_turn_lock` requires exactly 0600, so every remote root request to basement was refused there. The local `pkexec-queued` path had created the lock under the caller's umask. An operator chmod kept the inode and moved the next test forward.

Commit `4ad67bb` fixes the cause. It creates the lock 0600, keeps the caller's umask for the command, and repairs a caller-owned lock in place.

The next ordinary SSH test started at 21:18:45 and returned 69 without a card. Main's seat service logged `seat-hardware stage=13 error=4` at 21:19:07. Stage 13 is `claim_pin`, and error 4 is cancelled. The source shows what that means:

- `summon` had returned `ok`. The Omarchy shell answers `ok` once the payload is queued, so that does not prove a card opened.
- The root service was waiting for the card's verifier to claim its context. That claim was never seen. If the verifier had arrived after the two-second opening window, `claim_pin` would have failed with `denied`, not `cancelled`.
- `cancelled` comes from the approval guard when the controller entry was gone or a lock probe did not read `unlocked`. It can also come from the PIN wait. The guard polls the seat lock about every 50 ms, using two subprocess probes that are each limited to 200 ms. Load average was near 20 that evening.
- The Python approval timeout is 120 seconds, so Python's own timeout did not end the request.

The shell plugin was loaded and reported capability version 3, and the installed plugin files matched the source. The real `shell.qml` had never run in any test; only its text was checked. A cross-language test proves the Python verifier output passes the JavaScript gate for fixture values.

Commit `fb7fe4a` adds bounded diagnostics. The card now logs when its verifier gate refuses, times out, or rejects or opens a verified card. The root service logs which `claim_pin` step failed, the guard's lock state, and verifier-context refusals and claims. Only stage numbers, error codes, lock states, lengths and booleans are logged.

The user-level part is installed on all four machines. The root part is built but not installed. It was later installed on main at 06:23 on 2026-11-14; see below.

The full native gate passed at `fb7fe4a`: format, build, strict clang-tidy and 92 tests. The `pkexec-queued` shell suite passed twice, and its new lock checks fail against the old wrapper. One independent review found no blocking defects. Its test-strength note was fixed before commit.

The live locks are now 0600 on all four machines, with each inode kept. Main's was corrected from 0644. Legion and Asus had no lock until a check on 2026-11-13 at 23:13 used `flock -n`. That check created both at 0644, and both were set to 0600 immediately.

The staged root candidate is `.privilege-build/rollout-fb7fe4a/candidate/` in this worktree. It differs from the installed `cf2c66b` candidate in one root artifact. The seat approval service changes from `192132c2732297860b859b86bd40d64aebd09d90101291d358d44327902aa2d8` to `90d36b6309fc3cf67a3b8709f5296d40159f573d4722a28dcb130508af791dcc`. Installing it needs the owner's physical approval.

### A test crashed the desktop session

A gui-sandbox test of `shell.qml` at 23:00:09 crashed main's real Hyprland. Main's monitor on DP-2 had disconnected at 22:46:41. The nested compositor's window mapped 0.36 seconds after launch, and Hyprland 0.56.2 aborted in `CDwindleAlgorithm::newTarget`. Hyprland restarted in safe mode, so main's Omarchy shell and its polkit agent are not running. The shared fact `omarchy-main-hyprland-crash-gui-sandbox-no-outputs-20261113` holds the details. No further GUI tests were run.

## First passing root command on 2026-11-14

The owner restored main's desktop by logging in again; the new graphical session started at 06:00:41. The SSH masters were also new: basement's was PID 819300.

The `fb7fe4a` approval-seat service was installed on main at 06:23 through the same manual procedure as `cf2c66b`. Only the seat service changed, from `192132c2732297860b859b86bd40d64aebd09d90101291d358d44327902aa2d8` to `90d36b6309fc3cf67a3b8709f5296d40159f573d4722a28dcb130508af791dcc`. The payload archive is `6c38852f61833b18d21a0ef2ca182608d899bc424c7ef976acbb4e4180278d26` and the rollback script `cc6301e5d1d67348828d5b128f3ace366da3561a9b793d29f2702bf3e50b78ae`. The installer verified all 42 previous hashes, proved zero active committed jobs and checked the loaded service hash. Its log is `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-root-main-fb7fe4a.log`.

The first pkexec attempt exited 127 without running anything. The agent process belonged to an SSH login session from 2026-11-12, while the shell's polkit agent was registered for the new graphical session, so pkexec fell back to a text agent. Running the same `pkexec-queued` command through `systemd-run --user` reached the desktop agent.

At 06:25:09 the test ran `ssh basement` with `pkexec-queued /usr/bin/bash -c 'exec /usr/bin/id -u' APPROVE-SSH-root-check-5`. At 06:25:14 the seat service logged `seat-context claimed` and the card logged `card opened remainingMs=111168`. The owner approved it. The command printed `0` and exited 0. Basement's master was still PID 819300 afterwards. The log is `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-basement-fb7fe4a-5.log`.

At 06:31:14 the same test ran to Legion with `ssh laptop` and the label `APPROVE-SSH-root-check-legion-1`. The card opened on main at 06:31:19, the owner approved it, and the command printed `0` and exited 0. Legion's master was still PID 818988. The log is `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-legion-fb7fe4a-1.log`.

Which earlier fault the passing runs avoided is not proved. Between the failed 21:18 test and this pass, main's `pkexec.lock` became 0600, the desktop session and shell were restarted, and the load was lower. No diagnostic line reported a failure, so the new diagnostics did not need to name one.

### An unreachable host delays the card

The Legion card opened about 5 seconds after the command started. The owner first saw an "SSH connection pending" notification for an SSH login to `ntw@omarchy-asus-l203m`. Herdr opens its remote bridges through `privilege-ssh`, and the Asus was offline, last seen on Tailscale about 53 minutes earlier. Herdr retried that bridge about every 2 minutes 11 seconds from 06:18, eleven times by 06:31. Each attempt held an authentication-queue turn for up to its 10-second `ConnectTimeout` and showed the notification. The attempt from 06:31:08 to 06:31:16 overlapped the Legion test, which started at 06:31:14. The card opened at 06:31:19.

Any request that needs the key waits behind such an attempt: root cards, SSH logins and pkexec. Commit `c9bcbf4` fixes this in the `auth-turn` ssh gate. Before it registers a login, the gate probes a direct TCP connect to the resolved host and port, with the login's `ConnectTimeout` capped at 10 seconds under one deadline. A login whose server does not answer takes no turn and shows no notification. ProxyCommand and ProxyJump routes keep the old behavior. User release `c9bcbf4` was installed on main at about 06:45; the other machines still run `fb7fe4a`. Herdr's next Asus retry, at 06:46:08, took no queue turn and showed no notification.

## Legion approves with key 0406 on 2026-11-14

At 12:04:14 a root command from Legion to basement, approved on Legion with key 0406, printed `0` and exited 0. Legion's seat service logged `seat-context claimed` at 12:04:23. It was the first approval from a seat other than main and the first with key 0406. The log is `/tmp/auth-ordinary-root-legion-seat-6.log` on omarchy-legion-laptop (not copied to main).

Three defects blocked it, found in runs 1 to 5:

- Ordinary SSH always asked for key 0407 unless `OMARCHY_PRIVILEGE_SSH_KEY` was set. In run 1 at 10:07, with 0406 plugged in, the seat helper failed at signing (`seat-hardware stage=7 error=-4`) and the request ended "outcome is unknown; do not replay" (request `641b6d9b731c9c61cf20f30909e5bc80`). Commits `55f9658` and `af82215` make the launcher ask for the plugged-in key, identified by YubiKey serial through `~/.ssh/yubikey-aaguids`, read once per plug-in inside an authentication turn.
- Target and seat native code pinned the route's default key (0407) although root policy allows both. The target's launcher built every challenge for 0407 and its commit guard required 0407; inbox registration and the seat inbox supervisor used the default. Commit `9122e4b` makes every job, challenge, registration, receipt check and seat inbox controller use the key the route lease was opened with.
- A session that failed after recording its borrowed connection left the record behind; every later session on that route and key was refused within a second (runs 4 and 5). Run 6 passed after the record from run 4 was moved aside to `/run/user/1000/omarchy-auth-prompts/stale-20261114/` on Legion. Commit `74efb15` retires such records.

At 12:39:48 the same check ran from main to basement with only key 0406 plugged into main, label `APPROVE-SSH-root-check-main-0406-1`. No reading existed for that plug-in, so the launcher read the key once inside a short authentication turn and recorded serial REDACTED-NANO-C. The card opened on main at 12:39:53, the owner approved, and the command printed `0` and exited 0. Basement's master was still PID 819300. The log is `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-main-0406-1.log`. At 12:40:18 the check ran from main to Legion with 0406, label `APPROVE-SSH-root-check-main-legion-0406-1`; the card opened at 12:40:24, the owner approved, and it printed `0` and exited 0. Legion's master was still PID 818988. The log is `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-main-legion-0406-1.log`. With both keys plugged in the launcher keeps the 0407 default; choosing between two keys is designed, not built.

Runs 2 and 3 timed out at the SSH login; the card asked for a PIN after a refused or missed touch. A plain `ssh -v` login from Legion afterwards signed with presence only (`flags 0x01`).

Root `9122e4b` was installed on basement at 11:56 (root SSH from main), on Legion at 11:57 (root SSH from main) and on main at 12:34 (`pkexec-queued`). Each verified all 42 hashes, proved zero committed jobs, kept generations (main 4, Legion 3, basement 2) and raised no routes. Backups are under `/var/lib/omarchy-privilege-staging/manual-rollout-9122e4b/`. The payload is `f34a5ba072ed690bcf7dac834b0f8b8be87b821c31d2353150d10a591b6bc5dd`. User release `74efb15` is on main and Legion. Asus still runs root `cf2c66b` and user `fb7fe4a`; basement runs user `fb7fe4a`.

## Retained recovery state

Each final root installation retains its previous files and rollback script under `/var/lib/omarchy-privilege-staging/manual-rollout-cf2c66b/`. Earlier `e943195` and `fc1e6cc` backups remain available. User releases `fc1e6cc`, `e943195` and `42fc1cd` remain retained.

The initial user/configuration backup is under `~/.local/state/omarchy-auth-prompts-rollouts/e943195/`. The desktop helper and Bash initializer were installed from the reviewed configuration scripts. Enrollment, hardware keys, PAM files and command history were preserved. Persistent SSH masters were not terminated.

---
kind: architecture
status: retired
owner: ntw
created: 2026-11-06
last_verified: 2026-11-16
---

# Four-machine installation and verified behavior

> **Retired 2026-12-01.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Main's root broker and seat use the five-second begin window.

They were installed on 2026-11-16 at 14:49 EST from source `7838fd7`, which contains `5344538`.

Main's user release is still `1343a9f`.

Legion, basement and Asus were not updated. Their last recorded root and user release is `1343a9f`.

Key choice remains off.

The main-to-Asus route is not accepted.

Three recorded main-to-Asus checks on 2026-11-15 exceeded the two-second window that was installed then.

A fourth check on 2026-11-16 passed the five-second admission and opened a card, then the seat cancelled it. It ended unknown, exit 69. The route is not accepted.

The [protocol architecture](remote-privilege.md#a-begin-stays-open-for-five-seconds) owns the source rule.

The [current state](../../../context/current-state.md) owns the latest acceptance details.

The [0408 enrollment record](../../../proof/2026-11-14-yubikey-0408-enrollment.md) owns the earlier three-key baseline.

The [protocol architecture](remote-privilege.md) owns command authority and operating commands.

The [UI architecture](../../../architecture/authentication-ui.md) owns presentation.

The [roadmap](../../../../plans/README.md) owns remaining delivery work.

The [November 13 rollout record](../../../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the historical attempts.

## Installed topology

| CLI ID | Host | Root target | Approval seat | Policy generation | Latest live root check |
| --- | --- | --- | --- | --- | --- |
| `main` | `omarchy-main` | Yes | Yes | 4 | 2026-11-13: local `pkexec-queued /usr/bin/true` returned zero. Root binaries were replaced on 2026-11-16. No newer command check has passed. |
| `laptop` | `omarchy-legion-laptop` | Yes | Yes | 3 | 2026-11-14 06:31: ordinary SSH from main, approved on main; `id -u` printed `0`, exit 0. |
| `basement` | `omarchy-basement`, SSH alias `office-tower-omarchy` | Yes | No | 2 | 2026-11-14 06:25: ordinary SSH from main, approved on main; `id -u` printed `0`, exit 0. |
| `asus` | `omarchy-asus-l203m` | Yes | Yes | 2 | Installed and hash-checked on `1343a9f`. Three 2026-11-15 checks exceeded main's then-installed two-second window. The 2026-11-16 check opened a card and was then cancelled. Asus as an approval seat remains untested. |

Enrollment contains twelve direct routes: four requester/target machines times three approval seats. Requester and target are the same machine within each route. Main can approve a basement command without becoming its original requester. This does not implement onward execution where requester and target differ.

Each machine keeps its own policy generation. The final root installer synchronized each route's target-generation floor to the target's generation: main 4, laptop 3, basement 2 and Asus 2.

Owner keys 0406, 0407 and 0408 are enrolled. Initial live root checks used 0407 at main. Later November 14 checks passed with 0406 on main and Legion, as recorded in the November 13 rollout record below. Physical remote approval with 0408 on Asus remains under test. Enrollment is not proof that all twelve routes or all three keys work.

The root seat service is active on main, Legion and Asus. Its binary is installed but inactive on basement, which is a target only. The broker is active on all four. Each machine's runtime `pkexec.lock` is mode 0600.

## Current artifact identity

Main's root runtime was replaced on 2026-11-16.
The capsule SHA-256 is
`1a02b12285a531dd477d4ae9bd011e65fe9fc1000266942d23640224409ea3e7`.
The candidate manifest SHA-256 is
`a4cbb103feba7ae46739fcc0c53056b8ef9be231aaed0465d73133815b2f349b`.
The backup and rollback script are under
`/var/lib/omarchy-privilege-staging/manual-rollout-five-second-20261115/` on main.
The build evidence is under
`/mnt/scratch/omarchy-auth-prompts/five-second-window-20261115/`.
Main's user release remains `1343a9f`.

Legion, basement and Asus were not updated.
Their last recorded root and user release is `1343a9f`, with no user-file drift.
That candidate manifest SHA-256 is
`4bf2a2bc9014c2952c47ca0bab8a2bb84342c0dab216c0da541f3e5f3dbab36b`.
Their root backups remain under
`/var/lib/omarchy-privilege-staging/manual-rollout-1343a9f/`.
The evidence for that rollout is under
`/mnt/scratch/omarchy-auth-prompts/seat-detailed-all-hosts-1343a9f/`.

The earlier three-key baseline ran user release `b98bb3b`. Its candidate manifest SHA-256 was
`216cb18abc28cf80692cb2632be4047e4bcb7158b91ae59799a3e3997adce496`.
That baseline's root backups and rollback script are under
`/var/lib/omarchy-privilege-staging/manual-yubikey-0408/` on each machine.
The following table preserves the earlier recorded installation states, rather than the current release:

| Machine | User release | Root artifacts | Previous root files and rollback script |
| --- | --- | --- | --- |
| Main | `c9bcbf4`, installed about 06:45 on 2026-11-14 | `cf2c66b` set, with the `fb7fe4a` seat service installed 06:23 on 2026-11-14 | `/var/lib/omarchy-privilege-staging/manual-rollout-fb7fe4a/`, then `manual-rollout-cf2c66b/` |
| Legion | `fb7fe4a` | `cf2c66b` set | `/var/lib/omarchy-privilege-staging/manual-rollout-cf2c66b/` |
| Basement | `fb7fe4a` | `cf2c66b` set | `/var/lib/omarchy-privilege-staging/manual-rollout-cf2c66b/` |
| Asus | `fb7fe4a` | `cf2c66b` set | `/var/lib/omarchy-privilege-staging/manual-rollout-cf2c66b/` |

User release `fb7fe4a` was verified with no manifest drift on all four machines at 23:30 on 2026-11-13. Main's `c9bcbf4` adds only the `auth-turn` change that keeps an SSH login to an unreachable server from taking an authentication turn.

The `cf2c66b` root candidate manifest has SHA-256 `f4974395508c9cdbb324ddfd6d515e63d4f3e3f25fb3d7a5d81875278015be69` and contains 42 root artifacts. The installer verified all 42 installed hashes on each machine and proved zero active committed jobs before replacing files.

| Root artifact | SHA-256 |
| --- | --- |
| Seat service, `cf2c66b`, on Legion, basement and Asus | `192132c2732297860b859b86bd40d64aebd09d90101291d358d44327902aa2d8` |
| Seat service, `fb7fe4a`, on main | `90d36b6309fc3cf67a3b8709f5296d40159f573d4722a28dcb130508af791dcc` |
| Root broker, all four | `545677527caf849e316de984b1984f57aaf695da97827841de5a9cf57d6e7743` |

Main's `fb7fe4a` seat-service install used payload archive `6c38852f61833b18d21a0ef2ca182608d899bc424c7ef976acbb4e4180278d26` and rollback script `cc6301e5d1d67348828d5b128f3ace366da3561a9b793d29f2702bf3e50b78ae`. The installer checked the loaded service hash. The `fb7fe4a` seat service adds bounded diagnostics only; the [rollout record](../../../proof/2026-11-13-unified-ssh-touch-rollout.md) lists them.

Earlier root backups from `e943195` and `fc1e6cc` remain on each machine. User releases `fc1e6cc`, `e943195` and `42fc1cd` remain retained. Enrollment, hardware keys, PAM files and command history were preserved through every manual installation.

## Key-choice flag per route

The V4-capable runtime is installed on all four machines. Main's root copy is the 2026-11-16 five-second seat. The other three machines, and main's user release, remain `1343a9f`. The root policy flag `seat_key_choice` is off on every route, so every route still issues, approves and signs v2 only. Physical V4 acceptance and the old-seat compatibility negative gate remain unproved. The table has one row per requester and target machine and one column per approval seat. Each cell is one route.

| Requester and target | Seat main | Seat laptop | Seat asus |
| --- | --- | --- | --- |
| `main` | off | off | off |
| `laptop` | off | off | off |
| `basement` | off | off | off |
| `asus` | off | off | off |

The [protocol architecture](remote-privilege.md#protocol-v4-lets-the-seat-choose-among-the-routes-keys) lists the limits of v4. Before any route is flagged, the owner still needs the end-to-end v4 commit and refusal cases, which unprivileged tests do not cover, run as root lab or physical cases. Turning the flag off refuses pending v4 requests rather than finishing them. Verified 2026-11-14 by source inspection and the machine notes. No installation ran.

## Release history

These releases are superseded. Exact detail lives in the linked records.

| Date | Release | What changed | Record |
| --- | --- | --- | --- |
| 2026-11-04 | `20261104-privilege-c26b1cc701be` on main and Legion | Restart without policy replacement; first main-seat/Legion-target physical acceptance at epoch 1. | Simplification plan results (retired 2026-11-14; in Git at `ce94c33`) |
| 2026-11-06 | `20261106-four-host-34654e4de6c9`, then `20261106-turn-runtime-17c82a26ffc2` | Four-machine enrollment, then the safe missing-directory fix. Manifests `67899d78…` and `2e55cf93…`. | [Checkpoint archive](../../context/2026-11-06-remote-privilege-state.md) |
| 2026-11-06 | `20261106-request-diagnostics-02785aa` | Stage and request-ID diagnostics; replaced six user modules. Manifest `a52c51ff3299ea773866a40ec64f451f6fec02f679d189770f16907987946ace`. | This document, [Request failure diagnostics](#request-failure-diagnostics) |
| 2026-11-07 | `20261106-ordinary-ssh-679c7a2`, rolled back | First ordinary-SSH candidate. SSH login failed before any root request. Manifest `893ca6ad0237ab4b0b9eba1c7fd987e66fd1d1dbdf3f987fc2d22c8a95ac2f01`. | [Ordinary SSH candidate](#ordinary-ssh-candidate) |
| 2026-11-07 | `20261107-ordinary-ssh-a754a36` on all four | Carrier identity fix. Manifest `ea292d34c580fbd0642ae426b73238038f94188cf8d49828c5309e8641b979a1`. | [Ordinary SSH candidate](#ordinary-ssh-candidate) |
| 2026-11-07 | `29daf43` on main, `7d3bdba` on Legion | Post-PIN cancellation and generation-binding repairs; main recovered to generation 3. Manifests `e31622b9…` and `8344b6ab…`. | [Cancellation acceptance](../../../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) |
| 2026-11-13 | `fc1e6cc` on all four | Shared authentication rollout with new root binaries; main ran at generation 4. | Machine notes |
| 2026-11-13 | `e943195`, `42fc1cd`, then `cf2c66b` | Ordinary-SSH connection reuse and its live fixes. Legion moved to generation 3 during the `e943195` installation. `cf2c66b` became the root set on all four. | [Rollout record](../../../proof/2026-11-13-unified-ssh-touch-rollout.md) |

The full hashes of the November 7 repair are `e31622b9f4a7680baec4bbc92cf45ec72ae9abd8cb96d20b080f416bd2977c92` for main and `8344b6abc471298a786154d5f5077da986cc9847bf00162ec81e9cdaaf8627ed` for Legion. That repair loaded seat service `1233757988b4af4ba88ac55509dd830dbd2cbf483946c169dbf07a052f37c984`, inbox helper `efe59b3d5635fd32d84832e952ec9dfeaad457ceecbfba3e5fbeff85232111fb` and lifecycle helper `00932544ff24039d89f5a7dcd4f47686ba7032935ac0d2109f1d1ef6347ab72d` on main. Legion kept seat service `b6c4ec6a2d99f8e1c3401dc830aa7cd3c0d17c3b763dfbff519b69cf11b84a83`.

The November 6 four-host feature came from source checkpoints `5a6349a`, `98aa0ad` for native validation fixes, `02785aa` for diagnostics, `679c7a2` for the first ordinary-SSH candidate and `a754a36` for the carrier fix. Its user runtime module `privilege_scoped_relay.py` was `17c82a26ffc2624ad064673fb051cb22c3370761e2799a132fec130b21e6acd7`, and its root lifecycle helper was `6e033c6ff28d7159d48da395932f57904893317bac2578b11d7458c5ff0ac30d`.

## Ordinary SSH candidate

This section is the November 7 record of the first ordinary-SSH releases. The [ordinary-SSH architecture](ordinary-ssh.md) owns present behavior.

Release `20261106-ordinary-ssh-679c7a2`, built from `679c7a25d20a6e41e59393fd41682e80637f077c`, was activated on November 7 and rolled back. SSH login failed before any root request was submitted. Host configuration skipped IdentityFile selection when an ordinary master already existed, so the separate carrier offered no key. The fix in `a754a36` passed the identity path already selected from root enrollment into the carrier. It passed the project gate, 18 scoped source tests, 31 combined source and packaging tests, and focused review.

The candidate passed the project lint and type gate, 4,474 Python tests with 171 skips, JavaScript, shell and eighteen Qt checks. A real disposable OpenSSH server passed reverse Unix forwarding and the bound control exchange with separate stdout and stderr. That test used software keys and fake route callbacks.

After the fix, ordinary `ssh ntw@omarchy-legion-laptop` with `pkexec-queued /usr/bin/true` returned exit zero, approved on main with no manual route opening. One SSH signing attempt failed with an incorrect-passphrase error; the owner's single requested retry succeeded. These were distinct requests, not a replay. The route closed and the queue emptied.

One limitation was recorded then: a cold checked-connection key dialog that is already blocking has no cancellation handle. If the ordinary SSH carrier disappears, that operation continues until it completes or times out.

## Request failure diagnostics

For uncertain direct or inbox dispatch, diagnostics keep a fixed stage label: `prepare`, `readiness`, `turn`, or `notification`. A validated request ID survives a later preparation failure when it was received. These diagnostics exclude raw exception text.

Other CLI error paths keep their existing error messages. Known native exit status and existing output diagnostics remain authoritative.

Interrupting the queued CLI returns exit 130 with a fixed warning that the outcome is unknown and the command must not be resubmitted. It includes the request ID only after receipt. Successful commands do not print receipt metadata into program output.

A barriered unit test covers two successive successful requests with distinct IDs. It establishes controller composition, not physical queue advancement.

## Manual enrollment preserved existing history

The owner chose manual installation and rejected further upgrader or reinstall-tool development. On November 6, main and Legion kept their broker identities. Native maintenance advanced both from generation one to two after confirming zero active committed jobs. No counter was reset.

One existing outcome-store file on main and sixteen on Legion were retained. Fifteen settled Legion authentication records from generation one were archived rather than rewritten into the new generation. Backups are under `/var/lib/omarchy-privilege-staging/manual-four-host-20261106/` on the affected machines.

Basement and Asus received distinct software broker identities. Existing hardware-key handles were reused; no new physical key was enrolled. Root SSH was used for authorized administration on remote machines. Root SSH on main remains disabled.

Later generation changes also kept identities and outcomes. Main reached generation 3 through maintenance recovery on November 7 and generation 4 during the November 13 rollout. Legion reached generation 3 on November 13, when three new Signal Desktop polkit actions caused policy drift. Review found all three required administrator authentication and added no execution mapping. Recovery refreshed the policy through the installed lifecycle after proving zero committed jobs.

## Startup defects corrected during installation

Fresh enrollment can join a positive generation above one only with matching version-three public enrollment. Fresh-runtime and no-overwrite checks remain enforced.

Initial activation no longer tries to release masks belonging to a previous runtime. Restart and reactivation keep that check. Basement and Asus policy snapshots were measured after the required empty polkit directories existed; otherwise the first namespace setup changed recorded absences into directories.

The seat service once assumed all routes named one approval seat. It now identifies its local seat by proving the root-owned software key against enrollment, then filters seat admission, signing and inbox configuration to that seat. The target broker keeps all twelve routes. A missing or ambiguous key binding refuses startup.

Basement's requester runtime directory was absent, so acquiring `/run/user/1000/omarchy-auth-prompts/pkexec.lock` failed before main's approval queue received a request. The runtime now creates the missing final directory with mode 0700, reopens it without following links, and keeps exact owner and permission checks. It does not repair an unsafe existing directory.

The lock file itself must be mode 0600. Local `pkexec-queued` once created it under the caller's umask, so basement's lock was 0644 and every remote root request there was refused at target readiness. Commit `4ad67bb` creates the lock 0600, keeps the caller's umask for the command, and repairs a caller-owned lock in place.

## Acceptance and its limits

| Evidence | Established behavior | Limit |
| --- | --- | --- |
| 2026-11-04 main seat, Legion target | Repeated approvals, `id -u` output `0`, deliberate exit one, cancellation without output, close and reopen, busy restart refusal, and approval after idle restart. | Key 0407 and that route only. A fresh local password dialog on Legion remains unchecked. |
| 2026-11-04 busy restart | One committed job produced `active_committed_jobs:1`, `restarted:false`, and restart exit one. The original sleep caller finished with zero. | Does not prove crash, reboot or general replacement acceptance. |
| 2026-11-06 main seat, basement target | Installed `privilege-seat` CLI, physical approval on main, output `0`, exit zero, route closed and queue empty. | Explicit route opening, not ordinary SSH. |
| 2026-11-06 installed directory regression on all four | The release creates an absent test directory with the required owner and modes. Each release manifest verified. | Used a disposable directory; no reboot. |
| 2026-11-06 shared UI and delegated SSH | Main's local key, password and fresh SSH `true` calls returned zero. Main-to-Legion and delegated Legion-to-main SSH `true` calls returned zero. | The first local call's authentication method was not separately confirmed. |
| 2026-11-07 main to Legion over ordinary SSH | Post-PIN cancellation and a following fresh approval passed in one surviving shell. | See the [cancellation record](../../../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) for earlier ambiguous results. |
| 2026-11-14 main to basement and Legion over ordinary SSH | Each root `id -u` borrowed the existing SSH connection, opened a card on main, printed `0` and exited 0. Each SSH master PID was unchanged afterward. | Key 0407, main seat only. Fresh hardware-key SSH login, both keys, crash and reboot remain untested. |

The `cf2c66b` candidate passed the Python gate with zero lint or type errors, 4,711 Python tests with 191 skips, JavaScript, shell and 20 Qt checks. The native gate passed formatting, strict compilation, 199 clang-tidy inputs and 92 tests. The full native gate also passed at `fb7fe4a`. The older five-guest proof and upgrade matrices belong to their own frozen sources, not to these installed bytes.

## Evidence

- Code: [directory and lock acquisition](../../lib/privilege_scoped_relay.py), [requester runtime](../../lib/privilege_queued_runtime.py), [safe diagnostics](../../lib/privilege_safe_diagnostic.py), [seat configuration](../../privilege/native/seat_service_configuration.cpp), [seat startup](../../privilege/native/seat_service_main.cpp), [enrollment renderer](../../lib/privilege_enrollment_builder.py), [lifecycle helper](../../privilege/packaging/lifecycle.py), and [`pkexec-queued`](../../../../bin/pkexec-queued).
- Tests: [relay regression](../../tests/test_privilege_scoped_relay.py), especially `test_turn_lock_creates_a_missing_final_runtime_directory`; [native seat configuration](../../tests/native/privilege/seat_service_configuration_test.cpp); [initial enrollment](../../tests/test_privilege_initial_enrollment.py); and [lifecycle executor](../../tests/test_privilege_lifecycle_executor.py).
- Installation records: the [November 13 rollout record](../../../proof/2026-11-13-unified-ssh-touch-rollout.md), [main](../../../../machines/omarchy-main.md), [Legion](../../../../machines/omarchy-legion-laptop.md), [basement](../../../../machines/office-tower-omarchy.md) and [Asus](../../../../machines/omarchy-asus-l203m.md) machine notes. Local build evidence under `.privilege-build/` is ignored and not portable.
- Historical evidence: [pre-consolidation state](../../context/2026-11-06-remote-privilege-state.md) and the [bounded direct proof](../../../proof/2026-11-01-direct-queued-software-seat-proof.md).
- Verified 2026-11-14 by source inspection and the rollout and machine records. This update ran no authentication, installation or reboot.

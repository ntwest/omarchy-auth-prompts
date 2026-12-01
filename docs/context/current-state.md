---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-12-01
---

# Current authentication delivery state

## December 1: the legacy source is gone

User release `5b8b864` runs on all four machines and ships no broker, seat signer, `yk-has-cred` or `yk-ssh`. All seat SSH routes, the knowledge owner route included, use the remote-approval seat key service with the named keys `ntw-nfc-a`, `ntw-nano-a` and `ntw-nano-c`. Local approval passed on main, Legion and Asus, and remote approval from main passed on basement.

Commit `9955e36` then removed the broker, the seat signer, the patched OpenSSH, the QEMU lab and their tests from the source tree. Their architecture docs moved to `docs/_archive/retired-privilege-20261201/`. Step 6 of the [retirement plan](../plans/2026-11-29-legacy-privilege-retirement.md), monitoring and the final release matrix, is still open.

## November 29–30 broker retirement and remaining checks

The four live targets retired the legacy broker on November 29. Main, Legion
and Asus remain approval seats. Basement is headless and serves as a target
only. The retirement plan records the incoming approval evidence and rollback
archives for each target.

The isolated main-to-Legion Herdr attach and keeper reconnect checks passed
with system OpenSSH. A cancelled login left the test master absent and the
reconnect stamp unchanged. An explicit retry signed successfully, updated the
stamp and was reused on the next pass. Machine configuration merged the keeper
change at `12a99a8`. The production keeper stayed inactive during the test.

On November 30 the Asus shell routes and knowledge owner Git still used
`yk-has-cred`; both moved to the seat key service on December 1.
[Retirement plan and trace](../plans/2026-11-29-legacy-privilege-retirement.md)
[Remaining retirement work](intent-map.md#legacy-privilege-retirement)

## November 16 checkpoint before broker retirement

Main's root broker and seat use the five-second begin window.

They were installed on 2026-11-16 at 14:49 EST from source `7838fd7`, which contains `5344538`.

Main's user release is still `1343a9f`.

Legion, basement and Asus were not updated. Their last recorded root and user release is `1343a9f`.

Key choice remains off.

The main-to-Asus route is not accepted.

Three recorded main-to-Asus checks on 2026-11-15 exceeded the two-second window that was installed then. No card opened.

A fourth check on 2026-11-16, label `APPROVE-five-second-20261116-1`, passed the five-second admission. The probe took 2,306 ms. The card opened. One second later the inbox relay closed and the seat cancelled the approval. The command ended unknown, exit 69, request `6c426880fd84b3eecc7873e818f3b773`. It was not replayed. The card stayed on screen after that cancel.

## Installed versions

- Main's root broker and seat were replaced on 2026-11-16. Generation stayed 4. The installer reported key choice off, no routes raised, and no committed jobs. Main's user release remains `1343a9f`. Legion, basement and Asus were not part of this install. Their last recorded root and user release is `1343a9f`. The old-seat compatibility negative test remains unproved.
- All three keys, 0406, 0407 and 0408, remain enrolled. The [0408 enrollment record](../proof/2026-11-14-yubikey-0408-enrollment.md) owns the prior baseline hashes and enrollment history.
- Policy generations: main 4, Legion 3, basement 2, Asus 2.
- Main, Legion and Asus are approval seats. Basement is a target only.

The [archived November 15 handoff](../_archive/handoff/2026-11-15-231052-seat-key-choice-five-second-window-gx-yolo.md) owns the November 15 state and evidence paths. Its text still says the five-second change is not installed. That sentence is the pre-install record. This page is the later record. The [deployment architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md) owns deployment details. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the November 13–14 attempts, including the failures.

## Verification

The logging update passed lint, type checks, the native build, 205 clang-tidy inputs and 93 native tests. Its full application run passed 4,860 Python tests, JavaScript, shell and 21 Qt checks, with 192 skips and five existing warnings. Review found one logger-error handling gap. After that fix, lint, types and 311 scoped tests passed; focused review had no actionable findings.

The earlier `4a0d814` source passed lint, type checks, 4,855 Python tests, JavaScript, shell and 21 Qt checks. It had 192 skips and five existing warnings. Its root code matched the reviewed merge tested with 205 clang-tidy inputs and 93 native tests.

The earlier three-host rollout passed installed-file, loaded-binary and enrollment checks. Its user releases had no file drift. Both restarted graphical shells answered `ok`. A fresh PIN/touch approval passed with the diagnostic user release on the old root baseline. Another passed from main's new seat service to basement before its target runtime was updated. Paired-route setup and cleanup then passed on both updated targets without submitting commands.

On November 15, fresh commands against the fully updated targets exited 0: Legion at 18:00:53 UTC and basement at 18:01:14 UTC. Both PIN reply helpers exited 0. At 18:02:36 UTC, a separate Legion check opened a card with two FIDO devices connected. The service cancelled it two seconds later, before accepting the PIN. The owner entered the PIN and touched, but signing never started. That request ended unknown and was not replayed.

Main's diagnostic installation preserved generation 4, enrollment and disabled flags. All 42 installed root files and the loaded broker and seat binaries matched the manifest. User drift remained empty. A fresh Legion check at 18:41 UTC exited 0 with two devices connected before and after. The journal captured helper, shell, admission, signing and cleanup events. It logged no PIN, credential, message contents or request identifiers.

The later all-host rollout verified 42 root files per machine and active service hashes. Generations and enrollment stayed unchanged. Legion and Asus reloaded after the owner unlocked them. All four user releases have empty drift and all four desktop health checks returned `ok`.

Two distinct main-to-Asus checks returned unknown, exit 69.

Their target probes took 2,316 and 2,293 ms.

Main retired their pending begins at 2,003 and 2,036 ms under the installed two-second limit.

No card opened.

The warm check also exceeded the limit, so startup latency alone is not established.

Neither request was replayed.

A later retry at 22:47 UTC did the same.

The probe took 2,267 ms.

The begin was retired at 2,042 ms.

The request was `ecb68fc341bbf282cfeaa0374dd54378`.

It returned unknown, exit 69.

No card opened.

It was not replayed.

Source commit `5344538` uses five seconds.

Main's root seat has used that limit since 2026-11-16.

These unknown results were recorded against the previous two-second seat.

They were not replayed, so they still stand.

On 2026-11-16 the main root installer exited 0.

It printed generation 4, an unchanged profile, no committed jobs, no routes raised, and key choice off.

The broker and seat restarted at 14:49:43 EST.

Their process ids were 1904297 and 1904329.

The installer compared those loaded binaries with the capsule.

This session did not repeat that root hash check.

The 2026-11-16 check is separate from those three. Its probe took 2,306 ms and the seat admitted it. The card opened at 15:14:51 EST with about 107 seconds remaining. At 15:14:52 the inbox relay closed, the controller exited, and the seat retired the approval as an explicit cancel. The logged error is `cancelled`. The command printed an unknown outcome for request `6c426880fd84b3eecc7873e818f3b773` and exited 69. It was not replayed. The owner saw the card stay open, entered the key, saw the key icon, and then nothing further happened.

The earlier `b98bb3b` baseline passed `make gate` and `make test`: 4,759 Python tests, the JavaScript and shell suites and 20 Qt checks. Its native gate passed a strict 450-target build, 199 clang-tidy inputs and 92 tests. All four staged policies passed the native checker. At that rollout, loaded broker hashes matched on all four machines. Loaded seat-service hashes matched on main, Legion and Asus.

On 2026-11-14, root commands approved on main passed on basement at 06:25 and on Legion at 06:31. At 12:04, a root command approved on Legion with key 0406 passed on basement. Asus as an approval seat remains untested; its later target checks failed as described above.

## Known limits

- Why the November 13 root attempts failed is unproved.
- The November 15 stalled-touch failure also occurred on the restored baseline. Its cause remains unproved. The failed two-key check reproduced cancellation before PIN acceptance; the later successful check does not establish a fix. Unknown requests were not replayed. Detailed cancellation logging is active on main.
- The Asus pre-card admission expiry is distinct from the earlier post-card cancellation. Those checks ran against the two-second seat. Main's root seat has used five seconds since 2026-11-16. The unknown results were not replayed, so they still stand.
- When this agent runs under herdr, its processes descend from an SSH login, not the desktop session. `pkexec` then finds no graphical agent and exits 127. Running it through `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those retries no longer hold the queue on main. The retry pause itself belongs to herdr.

## Next work

The [November 21 touch-only rollout fix plan](../_archive/retired-privilege-20261201/plans/2026-11-21-touch-only-rollout-fixes.md) records the later incident and its proposed regression tests. The entries below describe the earlier November 16 work.

Main's root seat uses the five-second begin window, installed 2026-11-16 from source `7838fd7`.

Legion, basement and Asus were not updated.

The four recorded Asus checks ended unknown.

None was replayed.

The 2026-11-16 check shows that the five-second admission can open a card. It does not accept the route. The next failure to explain is the post-card cancel.

If post-card cancellation recurs, use the new events to identify its source.

Complete the old-seat compatibility gate and physical key-choice checks before setting `seat_key_choice` on any route.

Follow the [roadmap](../../plans/README.md) for the broader remaining work.

The [intent map](intent-map.md) lists the open work.

Never reset counters, invent a settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing. Manual installation, restart and policy replacement are separate operations. The owner rejected upgrader and reinstall tools on 2026-11-04.

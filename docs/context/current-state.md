---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-16
---

# Current authentication delivery state

Root and user release `1343a9f` are installed on all four machines, with no user-file drift.

All desktops reloaded and answered `ok`.

Key choice remains off.

The main-to-Asus route is not accepted.

Three recorded main-to-Asus checks exceeded the installed two-second admission window before a card opened.

Source commit `5344538` raises that limit to five seconds.

It is not installed.

## Installed versions

- Main, Legion, basement and Asus run root and user release `1343a9f`. The owner requested the all-host rollout, superseding the Asus hold. Old runtime backups remain available; the old-seat compatibility negative test remains unproved.
- All three keys, 0406, 0407 and 0408, remain enrolled. The [0408 enrollment record](../proof/2026-11-14-yubikey-0408-enrollment.md) owns the prior baseline hashes and enrollment history.
- Policy generations: main 4, Legion 3, basement 2, Asus 2.
- Main, Legion and Asus are approval seats. Basement is a target only.

The [current handoff](../handoff/2026-11-15-231052-seat-key-choice-five-second-window-gx-yolo.md) owns the November 15 state and evidence paths. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns deployment details. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the November 13–14 attempts, including the failures.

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

It is not installed, so these results still stand.

The earlier `b98bb3b` baseline passed `make gate` and `make test`: 4,759 Python tests, the JavaScript and shell suites and 20 Qt checks. Its native gate passed a strict 450-target build, 199 clang-tidy inputs and 92 tests. All four staged policies passed the native checker. At that rollout, loaded broker hashes matched on all four machines. Loaded seat-service hashes matched on main, Legion and Asus.

On 2026-11-14, root commands approved on main passed on basement at 06:25 and on Legion at 06:31. At 12:04, a root command approved on Legion with key 0406 passed on basement. Asus as an approval seat remains untested; its later target checks failed as described above.

## Known limits

- Why the November 13 root attempts failed is unproved.
- The November 15 stalled-touch failure also occurred on the restored baseline. Its cause remains unproved. The failed two-key check reproduced cancellation before PIN acceptance; the later successful check does not establish a fix. Unknown requests were not replayed. Detailed cancellation logging is active on main.
- The Asus pre-card admission expiry is distinct from the earlier post-card cancellation. The installed release was not given a longer begin window. Source commit `5344538` uses five seconds. It is not installed, so those unknown results still stand. They were not replayed.
- When this agent runs under herdr, its processes descend from an SSH login, not the desktop session. `pkexec` then finds no graphical agent and exits 127. Running it through `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those retries no longer hold the queue on main. The retry pause itself belongs to herdr.

## Next work

The five-second begin window is in source at `5344538`.

It is not installed.

The recorded Asus checks ended unknown.

They were not replayed.

They still stand until a release that contains the five-second limit is installed and a fresh check passes.

If post-card cancellation recurs, use the new events to identify its source.

Complete the old-seat compatibility gate and physical key-choice checks before setting `seat_key_choice` on any route.

Follow the [roadmap](../../plans/README.md) for the broader remaining work.

The [intent map](intent-map.md) lists the open work.

Never reset counters, invent a settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing. Manual installation, restart and policy replacement are separate operations. The owner rejected upgrader and reinstall tools on 2026-11-04.

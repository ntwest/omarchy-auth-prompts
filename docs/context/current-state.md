---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-15
---

# Current authentication delivery state

Detailed cancellation logging from `1343a9f` is installed in main's root runtime. A fresh two-key check passed and produced the new journal events. The earlier cancellation remains unexplained. Key choice is off. Asus remains on `b98bb3b` for the compatibility check.

## Installed versions

- Main runs root runtime `1343a9f` and user release `4a0d814`. Legion and basement run root and user release `4a0d814`. The earlier user update adds reply-child diagnostics to the popup.
- Asus remains on root and user release `b98bb3b`. All three keys, 0406, 0407 and 0408, remain enrolled. The [0408 enrollment record](../proof/2026-11-14-yubikey-0408-enrollment.md) owns the prior baseline hashes and enrollment history.
- Policy generations: main 4, Legion 3, basement 2, Asus 2.
- Main, Legion and Asus are approval seats. Basement is a target only.

The [current handoff](../handoff/2026-11-15-184229-seat-key-choice-diagnostics-installed.md) owns the November 15 state and evidence paths. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns deployment details. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the November 13–14 attempts, including the failures.

## Verification

The logging update passed lint, type checks, the native build, 205 clang-tidy inputs and 93 native tests. Its full application run passed 4,860 Python tests, JavaScript, shell and 21 Qt checks, with 192 skips and five existing warnings. Review found one logger-error handling gap. After that fix, lint, types and 311 scoped tests passed; focused review had no actionable findings.

The earlier `4a0d814` source passed lint, type checks, 4,855 Python tests, JavaScript, shell and 21 Qt checks. It had 192 skips and five existing warnings. Its root code matched the reviewed merge tested with 205 clang-tidy inputs and 93 native tests.

All three updated hosts passed installed-file, loaded-binary and enrollment checks. Their user releases have no file drift. Both restarted graphical shells answer `ok`. A fresh PIN/touch approval passed with the diagnostic user release on the old root baseline. Another passed from main's new seat service to basement before its target runtime was updated. Paired-route setup and cleanup then passed on both updated targets without submitting commands.

On November 15, fresh commands against the fully updated targets exited 0: Legion at 18:00:53 UTC and basement at 18:01:14 UTC. Both PIN reply helpers exited 0. At 18:02:36 UTC, a separate Legion check opened a card with two FIDO devices connected. The service cancelled it two seconds later, before accepting the PIN. The owner entered the PIN and touched, but signing never started. That request ended unknown and was not replayed.

Main's diagnostic installation preserved generation 4, enrollment and disabled flags. All 42 installed root files and the loaded broker and seat binaries matched the manifest. User drift remained empty. A fresh Legion check at 18:41 UTC exited 0 with two devices connected before and after. The journal captured helper, shell, admission, signing and cleanup events. It logged no PIN, credential, message contents or request identifiers.

The earlier `b98bb3b` baseline passed `make gate` and `make test`: 4,759 Python tests, the JavaScript and shell suites and 20 Qt checks. Its native gate passed a strict 450-target build, 199 clang-tidy inputs and 92 tests. All four staged policies passed the native checker. At that rollout, loaded broker hashes matched on all four machines. Loaded seat-service hashes matched on main, Legion and Asus.

On 2026-11-14, root commands approved on main passed on basement at 06:25 and on Legion at 06:31. At 12:04, a root command approved on Legion with key 0406 passed on basement. Asus as a seat or target remains untested.

## Known limits

- Why the November 13 root attempts failed is unproved.
- The November 15 stalled-touch failure also occurred on the restored baseline. Its cause remains unproved. The failed two-key check reproduced cancellation before PIN acceptance; the later successful check does not establish a fix. Unknown requests were not replayed. Detailed cancellation logging is active on main.
- When this agent runs under herdr, its processes descend from an SSH login, not the desktop session. `pkexec` then finds no graphical agent and exits 127. Running it through `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those retries no longer hold the queue on main. The retry pause itself belongs to herdr.

## Next work

If cancellation recurs, use the new events to identify its source before changing authentication behavior. Then run Asus compatibility and the physical key-choice checks before enabling any route. Follow the [roadmap](../../plans/README.md) for ordinary SSH approval from every seat, the remaining machine checks, clear failures and recovery acceptance. The [intent map](intent-map.md) lists the broader open work.

Never reset counters, invent a settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing. Manual installation, restart and policy replacement are separate operations. The owner rejected upgrader and reinstall tools on 2026-11-04.

---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-15
---

# Current authentication delivery state

Release `4a0d814` is installed on main, Legion and basement. Key choice is off. Final live checks against the updated targets await the owner at main. Asus remains on `b98bb3b` for the compatibility check.

## Installed versions

- Main, Legion and basement run root and user release `4a0d814`. Its root bytes match the reviewed `7a97e2e` candidate. The later code change adds reply-child diagnostics to the user popup.
- Asus remains on root and user release `b98bb3b`. All three keys, 0406, 0407 and 0408, remain enrolled. The [0408 enrollment record](../proof/2026-11-14-yubikey-0408-enrollment.md) owns the prior baseline hashes and enrollment history.
- Policy generations: main 4, Legion 3, basement 2, Asus 2.
- Main, Legion and Asus are approval seats. Basement is a target only.

The [current handoff](../handoff/2026-11-15-144301-seat-key-choice-installed-final-checks-pending.md) owns the November 15 state and evidence paths. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns deployment details. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the November 13–14 attempts, including the failures.

## Verification

The `4a0d814` source passed lint, type checks, 4,855 Python tests, the JavaScript and shell suites and 21 Qt checks. It had 192 skips and five existing warnings. The root code is unchanged from the merge tested with 205 clang-tidy inputs and 93 native tests.

All three updated hosts passed installed-file, loaded-binary and enrollment checks. Their user releases have no file drift. Both restarted graphical shells answer `ok`. A fresh PIN/touch approval passed with the diagnostic user release on the old root baseline. Another passed from main's new seat service to basement before its target runtime was updated. Paired-route setup and cleanup then passed on both updated targets without submitting commands.

The earlier `b98bb3b` baseline passed `make gate` and `make test`: 4,759 Python tests, the JavaScript and shell suites and 20 Qt checks. Its native gate passed a strict 450-target build, 199 clang-tidy inputs and 92 tests. All four staged policies passed the native checker. At that rollout, loaded broker hashes matched on all four machines. Loaded seat-service hashes matched on main, Legion and Asus.

On 2026-11-14, root commands approved on main passed on basement at 06:25 and on Legion at 06:31. At 12:04, a root command approved on Legion with key 0406 passed on basement. Asus as a seat or target remains untested.

## Known limits

- Why the November 13 root attempts failed is unproved.
- The November 15 stalled-touch failure also occurred on the restored baseline. Its cause remains unproved; the new logging is diagnostic. Unknown requests were not replayed. A later card against the fully updated target expired without a PIN reply, so that live check remains pending.
- When this agent runs under herdr, its processes descend from an SSH login, not the desktop session. `pkexec` then finds no graphical agent and exits 127. Running it through `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those retries no longer hold the queue on main. The retry pause itself belongs to herdr.

## Next work

Finish the two updated-target PIN/touch checks with the owner present. Then run Asus compatibility and the physical key-choice checks before enabling any route. Follow the [roadmap](../../plans/README.md) for ordinary SSH approval from every seat, the remaining machine checks, clear failures and recovery acceptance. The [intent map](intent-map.md) lists the broader open work.

Never reset counters, invent a settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing. Manual installation, restart and policy replacement are separate operations. The owner rejected upgrader and reinstall tools on 2026-11-04.

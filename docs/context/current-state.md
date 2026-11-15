---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-14
---

# Current authentication delivery state

Ordinary SSH root approval works from main and from Legion. On 2026-11-14, root commands approved on main passed on basement at 06:25 and on Legion at 06:31. At 12:04 a root command approved on Legion with key 0406 passed on basement. Asus as a seat or target is untested.

## Installed versions

- Root and user release `b98bb3b` are installed on all four machines. Their remote-approval enrollment includes 0406, 0407 and 0408. The [0408 enrollment record](../proof/2026-11-14-yubikey-0408-enrollment.md) owns artifact hashes, backups and the remaining physical checks.
- Policy generations: main 4, Legion 3, basement 2, Asus 2.
- Main, Legion and Asus are approval seats. Basement is a target only.

The [deployment architecture](../architecture/remote-privilege-deployment.md) owns exact hashes, backups and release history. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the November 13–14 attempts, including the failures.

## Verification

The `b98bb3b` source passed `make gate` and `make test`: 4,759 Python tests, the JavaScript and shell suites and 20 Qt checks. The native gate passed a strict 450-target build, 199 clang-tidy inputs and 92 tests. All four staged policies passed the native checker. Loaded broker hashes matched on all four machines; loaded seat-service hashes matched on main, Legion and Asus.

## Known limits

- Why the November 13 root attempts failed is unproved.
- When this agent runs under herdr, its processes descend from an SSH login, not the desktop session. `pkexec` then finds no graphical agent and exits 127. Running it through `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those retries no longer hold the queue on main. The retry pause itself belongs to herdr.

## Next work

Follow the [roadmap](../../plans/README.md): ordinary SSH approval from every seat, the remaining machine checks, clear failures, then recovery acceptance. The [intent map](intent-map.md) lists every open item.

Never reset counters, invent a settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing. Manual installation, restart and policy replacement are separate operations; the owner rejected upgrader and reinstall tools on 2026-11-04.

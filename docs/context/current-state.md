---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-14
---

# Current authentication delivery state

Ordinary SSH root approval works with main as the approving seat. On 2026-11-14, root commands from main passed on basement at 06:25 and on Legion at 06:31. Each time the card opened on main, the owner approved, the command ran as root, and the persistent SSH master kept the same PID. Other seats and targets are untested.

## Installed versions

- User release `fb7fe4a` is on all four machines. Main runs `c9bcbf4` instead, installed at about 06:45 on 2026-11-14. With it, an SSH login to a server that does not answer takes no authentication turn.
- Root controller `cf2c66b` is on all four machines. Main also runs approval-seat service `fb7fe4a`, installed at 06:23 on 2026-11-14.
- Policy generations: main 4, Legion 3, basement 2, Asus 2.
- Main, Legion and Asus are approval seats. Basement is a target only.

The [deployment architecture](../architecture/remote-privilege-deployment.md) owns exact hashes, backups and release history. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns the November 13–14 attempts, including the failures.

## Verification

The `c9bcbf4` source passed `make gate` and `make test`: 4,726 Python tests, the shell suite and 20 Qt checks. The `cf2c66b` native gate passed 199 clang-tidy inputs and 92 tests.

## Known limits

- Why the November 13 root attempts failed is unproved.
- When this agent runs under herdr, its processes descend from an SSH login, not the desktop session. `pkexec` then finds no graphical agent and exits 127. Running it through `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those retries no longer hold the queue on main. The retry pause itself belongs to herdr.

## Next work

Follow the [roadmap](../../plans/README.md): ordinary SSH approval from every seat, the remaining machine checks, clear failures, then recovery acceptance. The [intent map](intent-map.md) lists every open item.

Never reset counters, invent a settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing. Manual installation, restart and policy replacement are separate operations; the owner rejected upgrader and reinstall tools on 2026-11-04.

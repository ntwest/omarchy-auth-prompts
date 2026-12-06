---
kind: architecture
status: built
owner: ntw
created: 2026-11-25
last_verified: 2026-12-05
---

# This repository's neighbours and the contracts between them

Three private repositories make one authentication system, and this page lists the places where a change on one side changes another. This one owns the local path: the turn queue, the root PAM waiter, the polkit and SSH askpass adapters, `pkexec-queued` and the installer. [remote-approval](https://github.com/ntwest/remote-approval) owns approving a root action on one machine from a security key at another, and the seat key service that signs seat SSH logins. [auth-cards](https://github.com/ntwest/auth-cards) owns the card that every prompt shows. Each repository documents its own internals.

[![This repository with auth-cards, remote-approval and machine configuration](../diagrams/system/context.svg)](../diagrams/system/context.svg)

## Agent Index

- Read when: placing a change that crosses into remote-approval or auth-cards, or checking what a sibling expects from this repository.
- Evidence: the files and tests named under each contract, read on 2026-12-05 at omarchy-auth-prompts `323aa3d`, remote-approval `445798d` and auth-cards `7175ad4`.
- Remaining work: none on this page. Open items live in [open items](../open-items.md).
- Boundary: this page does not enroll a key, edit PAM, install, restart a shell or reboot.

## Where each neighbour documents itself

- remote-approval: [/mnt/work/projects/remote-approval/docs/architecture/README.md](/mnt/work/projects/remote-approval/docs/architecture/README.md) covers challenges and trust, seat selection, target approval, the seat key service, SSH logins, the PIN channel and installation. Its designs and plans moved there on 2026-12-05.
- auth-cards: [/mnt/work/projects/auth-cards/docs/architecture/README.md](/mnt/work/projects/auth-cards/docs/architecture/README.md) covers the card's states, keyboard flow, display protocol and install.
- machine-configuration-omarchy-main owns boot deployment, update rollout, monitoring and machine recovery. Its rollout must install this repository's root helper before the PAM files that call it.

## The contracts

1. **The card file.** auth-cards' `plugin/AuthCard.qml` is the only source of the card. `install.py --auth-card PATH` copies it into both plugins as `AuthUi/AuthCard.qml`, and both import it by that name. The release version ends in `-card-<digest>`. The decision is [ADR 0001](../adr/0001-local-polkit-shares-auth-card.md); the adapter side is in [the authentication UI](authentication-ui.md).

2. **The turn queue.** remote-approval's `seat-agent-proxy` runs `~/.local/bin/auth-turn register`, `wait` and `release` from this repository before it shows a card or uses a key. Both sides test it. Here, [test_seat_proxy_contract.py](../../tests/test_seat_proxy_contract.py) runs the three calls exactly as the proxy does. There, `sibling_auth_turn_registers_waits_and_releases` in `crates/seat-agent-proxy/tests/queue.rs` runs them against this repository's tool.

3. **The SSH turn tag.** remote-approval's managed block in `~/.ssh/config` tags every seat host `no-auth-turn`, so this repository's SSH gate skips it and the seat key service takes the turn itself. The block must come before this repository's `Include`. The installer writes the `Include` after the block, and `install.py status` reports an `Include` above it as `ssh_config_problem`.

4. **The first PAM lines.** remote-approval's install puts two `approve-pam` lines first in `/etc/pam.d/polkit-1`. A request on an unlocked host with a local desktop steps aside to this repository's turn and card. A locked host holds the request hidden for a seat when the lines match `pam_edit.is_approve_pam_line` exactly. The [PAM stack picture](../diagrams/polkit/activity-pam-stack.svg) shows the order; the rules are in [local authentication](local-authentication.md#the-pam-waiter-coordinates-access-without-authenticating).

5. **The display protocol.** auth-cards owns the schema and examples. remote-approval's `card-client` contract test reads them from `/mnt/work/projects/auth-cards/protocol/examples`, or from `AUTH_CARDS_PROTOCOL`. This repository does not use the protocol; its adapters load the card component directly.

6. **Callers own reconnects.** Reconnect and retry belong to callers such as Herdr. The SSH "connection pending" notice stays here.

## What moved out on 2026-12-01

The delegated SSH seat signer, the root privilege broker, the patched OpenSSH and their QEMU lab were removed from this repository in `9955e36`. remote-approval does both jobs now. Their architecture, plans and pictures are dated history in [the retired-privilege archive](../_archive/retired-privilege-20261201/architecture/remote-privilege.md), and the cutover is recorded in [the retirement plan](../plans/2026-11-29-legacy-privilege-retirement.md).

## Evidence

- Code: [install.py](../../install.py), [installer core](../../authprompts/install/install_core.py), [SSH config install](../../authprompts/install/install_ssh_config.py), [PAM analysis](../../lib/pam_edit.py).
- Tests: [test_seat_proxy_contract.py](../../tests/test_seat_proxy_contract.py), [test_install.py](../../tests/test_install.py), [test_pam_edit.py](../../tests/test_pam_edit.py).
- Verified: 2026-12-05 by source inspection of all three repositories.

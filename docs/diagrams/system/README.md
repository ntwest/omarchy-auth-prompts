---
kind: architecture
status: active
owner: ntw
created: 2026-12-01
last_verified: 2026-12-01
---

# System pictures: this repository, its neighbours and the four machines

These pictures show the system as it runs after the 1 December retirement. Start with the context
picture. Each picture was checked against the code or the live machine named under it.

## Agent Index

- Read when: explaining how omarchy-auth-prompts fits with auth-cards, remote-approval and
  machine-configuration, or which part runs where.
- Evidence: `install.py`, `lib/`, `/etc/pam.d/polkit-1` and `~/.ssh/config` on omarchy-main,
  remote-approval `crates/seat-agent-proxy/src/queue.rs` and `crates/remote-approval-install/src/seat.rs`,
  and the shared fact `auth-prompts-release-5b8b864-20261201`.
- Remaining work: [open items](../../open-items.md).
- Boundary: pictures only.

| File | Zoom | Links to |
| --- | --- | --- |
| [context.svg](context.svg) | System context: the owner, the sister repos, polkit, OpenSSH, pam_u2f, the key, Herdr | container.svg |
| [container.svg](container.svg) | What runs on one desktop | context.svg |
| [component-lib.svg](component-lib.svg) | The Python modules as sprawl charters, with import direction | container.svg |
| [deployment.svg](deployment.svg) | The four machines and which release each runs | |
| [sequence-remote-approval-fallback.svg](sequence-remote-approval-fallback.svg) | One `pkexec`: a seat approves, or `approve-pam` steps aside to the local card | |
| [sequence-install.svg](sequence-install.svg) | `install.py install` choosing the auth-cards card | |
| [activity-release-rollout.svg](activity-release-rollout.svg) | Shipping a change across the three repositories | |

## Context

[![System context](context.svg)](context.svg)

## Containers on one desktop

The polkit-1 stack on omarchy-main runs five lines in order: `approve-pam`,
`approve-pam --was-refused`, `auth-turn-pam`, `pam_u2f`, `pam_unix`. The container picture numbers
the first three PAM programs it draws.

[![Containers](container.svg)](container.svg)

## Python modules

Imports flow one way: `lib-cli` to `lib-ssh` and `lib-polkit`, both of those to `lib-turns`, and
everything to `lib-base`. That direction was read from the imports on 1 December. Nothing enforces
it yet, because `lib/` is not a package. See open item 10.

[![Modules](component-lib.svg)](component-lib.svg)

## Machines

[![Deployment](deployment.svg)](deployment.svg)

## One pkexec, with and without a seat

`approve-pam` steps aside when no seat is chosen and the request comes from the unlocked desktop
or a local Herdr pane. The PAM waiter then holds `pam_u2f` until the request's turn, and the local
card asks for the touch. Exit 0 from the waiter is kept for the password-only shape; the drawn
path is exit 1, which lets `pam_u2f` run.

[![Remote approval or local fallback](sequence-remote-approval-fallback.svg)](sequence-remote-approval-fallback.svg)

## Installing a release

[![Install](sequence-install.svg)](sequence-install.svg)

## Shipping a change

[![Release workflow](activity-release-rollout.svg)](activity-release-rollout.svg)

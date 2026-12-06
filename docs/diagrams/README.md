---
kind: architecture
status: built
owner: ntw
created: 2026-11-17
last_verified: 2026-12-05
---

# Diagram index for omarchy-auth-prompts

Every picture of this repository's architecture is listed here, with the page that explains it. Each folder keeps its PlantUML sources and rendered SVGs together; render with `plantuml -tsvg` from the folder. Shared labels live in [names.puml](names.puml). Start with the [system pictures](system/README.md).

## Agent Index

- Read when: looking for a picture, or adding one.
- Evidence: each picture names its source code on the page that embeds it. Checked 2026-12-05.
- Remaining work: none.
- Boundary: pictures only. remote-approval and auth-cards keep their own pictures in their own `docs/diagrams/`; this repository holds no copies.

| File | Kind | Shows | Explained in |
| --- | --- | --- | --- |
| [system/context.svg](system/context.svg) | C4 context | This repository, its sister repositories, polkit, OpenSSH, pam_u2f, the key and Herdr | [system pictures](system/README.md), [neighbours](../architecture/three-repositories.md) |
| [system/container.svg](system/container.svg) | C4 container | What runs on one desktop | [system pictures](system/README.md) |
| [system/component-lib.svg](system/component-lib.svg) | C4 component | Python charters and import direction | [local authentication](../architecture/local-authentication.md#the-code-follows-module-charters) |
| [system/deployment.svg](system/deployment.svg) | C4 deployment | The four machines and their roles | [system pictures](system/README.md) |
| [system/sequence-install.svg](system/sequence-install.svg) | Sequence | `install.py install` choosing the auth-cards card | [system pictures](system/README.md) |
| [system/sequence-remote-approval-fallback.svg](system/sequence-remote-approval-fallback.svg) | Sequence | One `pkexec`: a seat approves, or `approve-pam` steps aside to the local card | [system pictures](system/README.md) |
| [authentication-turns/activity-turn-ready.svg](authentication-turns/activity-turn-ready.svg) | Activity | Whose turn is ready | [local authentication](../architecture/local-authentication.md#the-turn-list-orders-requests-in-arrival-order) |
| [ssh-login/container-ssh-turn.svg](ssh-login/container-ssh-turn.svg) | C4 container | SSH gate, turn list, watchdog and askpass | [local authentication](../architecture/local-authentication.md#the-ssh-gate-runs-from-sshs-own-configuration) |
| [ssh-login/sequence-ssh-turn.svg](ssh-login/sequence-ssh-turn.svg) | Sequence | One SSH login taking a turn | same section |
| [ssh-login/activity-ssh-gate.svg](ssh-login/activity-ssh-gate.svg) | Activity | Whether an ssh takes a turn | same section |
| [ssh-login/activity-watchdog.svg](ssh-login/activity-watchdog.svg) | Activity | When the SSH turn ends | [local authentication](../architecture/local-authentication.md#the-watchdog-holds-an-ssh-turn-while-the-key-is-in-use) |
| [polkit/container-polkit-turn.svg](polkit/container-polkit-turn.svg) | C4 container | Polkit card, companion and PAM waiter sharing the turn list | [local authentication](../architecture/local-authentication.md#the-polkit-companion-claims-helpers-and-decides-visibility) |
| [polkit/sequence-polkit-turn.svg](polkit/sequence-polkit-turn.svg) | Sequence | One local polkit approval | same section |
| [polkit/activity-pam-stack.svg](polkit/activity-pam-stack.svg) | Activity | The `polkit-1` stack on a target and what each exit does | [local authentication](../architecture/local-authentication.md#the-pam-waiter-coordinates-access-without-authenticating) |
| [boot/container-boot-unlock.svg](boot/container-boot-unlock.svg) | C4 container, planned | Boot unlock (M4); no code exists | [boot unlock](../architecture/boot-unlock.md) |

The pictures of the removed broker, seat signer and ordinary-SSH approval are dated history in [the retired-privilege archive](../_archive/retired-privilege-20261201/diagrams/).

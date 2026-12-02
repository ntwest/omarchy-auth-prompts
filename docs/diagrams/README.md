---
kind: architecture
status: active
owner: ntw
created: 2026-11-17
last_verified: 2026-12-01
---

# Pictures of the authentication handoffs

> **Start with the [system pictures](system/README.md)** (1 December 2026): context, containers, modules, machines, and the install, approval and release flows.

> **Partly retired 2026-12-01.** The ordinary SSH, remote privilege and seat-signing pictures show the broker and seat signer that were removed in commit `9955e36`. They stay as dated history. Their code links now name files that exist only at commit `5b8b864`.

Eight of the thirteen pictures that sit beside this page show a runtime or a decision.

Five show the message order of one successful handoff.

Four are container views, one runtime each.

Three are activity pictures for the SSH gate, whose turn is ready, and when the SSH turn ends.

One opens the broker.

The five sequences are not C4 pictures.

Each folder covers one process and keeps its PlantUML sources, PNGs, and SVGs together. File names identify the diagram type.

Read the diagrams in context in [local authentication](../architecture/local-authentication.md), [ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md), [remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md), and [delegated seat signing](../_archive/retired-privilege-20261201/architecture/seat-signing.md).

A linked box opens the related picture. Each picture below is embedded as SVG and as PNG. Open the SVG to follow a box link. The PNG is the same picture without those links.

Copies of the seat and card pictures are in `remote-approval/` and `auth-cards/` beside this page. The [three-repository map](../architecture/three-repositories.md) embeds those copies. The sources remain in those repositories' working trees.

The broker picture links back.

The includes are the bundled C4 and EIP libraries plus a local `names.puml`.

None of the includes use a web address.

EIP appears only on the broker component picture.

These pictures were checked against the named source on 18 November 2026.

## Agent Index

- Read when: looking up a handoff picture or sequence for a local turn, ordinary SSH, seat signing, or one broker command.
- Evidence: the sources named under each picture, [local authentication](../architecture/local-authentication.md), [ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md), [seat signing](../_archive/retired-privilege-20261201/architecture/seat-signing.md), and [remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md).
- Remaining work: none in these pictures. Ordinary SSH approval stays the blocking delivery work in the roadmap.
- Boundary: these pictures follow the code. They do not enroll a key, edit PAM, install, or reboot.

## SSH login and the turn list

[container-ssh-turn.svg](ssh-login/container-ssh-turn.svg) is a container picture.

[![SSH login and the turn list, container](ssh-login/container-ssh-turn.svg)](ssh-login/container-ssh-turn.svg)

[![PNG of the SSH login container](ssh-login/container-ssh-turn.png)](ssh-login/container-ssh-turn.png)

This picture has no further zoom.

[sequence-ssh-turn.svg](ssh-login/sequence-ssh-turn.svg) is the order when a login does take a turn.

[![Order when an SSH login takes a turn](ssh-login/sequence-ssh-turn.svg)](ssh-login/sequence-ssh-turn.svg)

[![PNG of that SSH login order](ssh-login/sequence-ssh-turn.png)](ssh-login/sequence-ssh-turn.png)

The askpass card reads the parent ssh entry.

The askpass card does not register a turn.

[activity-ssh-gate.svg](ssh-login/activity-ssh-gate.svg) is the decision.

[![Decision for the SSH gate](ssh-login/activity-ssh-gate.svg)](ssh-login/activity-ssh-gate.svg)

[![PNG of the SSH gate decision](ssh-login/activity-ssh-gate.png)](ssh-login/activity-ssh-gate.png)

An error after registration removes the entry and leaves ssh unchanged.

They follow [authprompts/ssh/gate.py](../../authprompts/ssh/gate.py), [authprompts/ssh/watchdog.py](../../authprompts/ssh/watchdog.py), [authprompts/ssh/askpass.py](../../authprompts/ssh/askpass.py), and [authprompts/turns/turns.py](../../authprompts/turns/turns.py).

## Polkit request and the turn list

[container-polkit-turn.svg](polkit/container-polkit-turn.svg) is a container picture.

[![Polkit request and the turn list, container](polkit/container-polkit-turn.svg)](polkit/container-polkit-turn.svg)

[![PNG of the polkit container](polkit/container-polkit-turn.png)](polkit/container-polkit-turn.png)

This picture has no further zoom.

The companion writes one version-2 entry.

Exit 0 from the waiter skips the prompting shape.

Exit 0 from the waiter can only reach a password prompt.

Any other exit lets the prompting shape continue.

The waiter never authenticates.

[sequence-polkit-turn.svg](polkit/sequence-polkit-turn.svg) is that order.

[![Order of one polkit request and its turn](polkit/sequence-polkit-turn.svg)](polkit/sequence-polkit-turn.svg)

[![PNG of that polkit order](polkit/sequence-polkit-turn.png)](polkit/sequence-polkit-turn.png)

They follow [authprompts/polkit/polkit_session.py](../../authprompts/polkit/polkit_session.py), [lib/pam_waiter.py](../../lib/pam_waiter.py), and [polkit-dialog/PolkitAgent.qml](../../polkit-dialog/PolkitAgent.qml).

## Ordinary SSH carries a root request

[container-ordinary-ssh.svg](ordinary-ssh/container-ordinary-ssh.svg) is a container picture.

[![Ordinary SSH carrying a root request, container](ordinary-ssh/container-ordinary-ssh.svg)](ordinary-ssh/container-ordinary-ssh.svg)

[![PNG of the ordinary SSH container](ordinary-ssh/container-ordinary-ssh.png)](ordinary-ssh/container-ordinary-ssh.png)

The broker box links to [component-broker.svg](remote-privilege/component-broker.svg).

[sequence-ordinary-ssh.svg](ordinary-ssh/sequence-ordinary-ssh.svg) is one root request on that connection.

[![One root request on an ordinary SSH connection](ordinary-ssh/sequence-ordinary-ssh.svg)](ordinary-ssh/sequence-ordinary-ssh.svg)

[![PNG of that root request](ordinary-ssh/sequence-ordinary-ssh.png)](ordinary-ssh/sequence-ordinary-ssh.png)

The entry lists the current route with PRPC.

The entry then enters the inbox path.

The target uses a v4 challenge for touch mode or when key choice is enabled. The default PIN mode uses v2 with key choice off.

For v4 with key choice off, the seat tries enrolled touch credentials first. A successful touch closes the approval card. If the touch attempt allows fallback and a PIN credential is available, the seat asks for PIN on the same card. Other touch failures close the card and end approval.

The seat admission controller implements the signing flow.

The reverse socket carries acquisition and completion records, not commands, credentials, or program output.

A borrowed route checks the master with `ssh -O check`.

A borrowed route does not start SSH authentication.

They follow lib/privilege_ssh_client.py, lib/privilege_borrowed_ssh.py, lib/privilege_ssh_entry.py, lib/privilege_interactive_runtime.py, and [bin/pkexec-queued](../../bin/pkexec-queued).

## One session, one signer per job

[container-seat-signing.svg](seat-signing/container-seat-signing.svg) is a container picture.

[![One session and its signer, container](seat-signing/container-seat-signing.svg)](seat-signing/container-seat-signing.svg)

[![PNG of the seat-signing container](seat-signing/container-seat-signing.png)](seat-signing/container-seat-signing.png)

This picture has no further zoom.

[sequence-seat-signing.svg](seat-signing/sequence-seat-signing.svg) is one job on that session.

[![One delegated signing job](seat-signing/sequence-seat-signing.svg)](seat-signing/sequence-seat-signing.svg)

[![PNG of that signing job](seat-signing/sequence-seat-signing.png)](seat-signing/sequence-seat-signing.png)

The capture socket returns an empty identity list.

The capture socket does not sign.

The remote helper removes that socket from the job environment.

The remote helper does not remove a message.

The job relay replays the binding.

The constrained agent checks the binding again.

The PIN handoff is not drawn.

The PIN handoff lives in lib/seat_pin.py, removed on 2026-12-01.

They follow lib/seat_session.py, lib/seat_session_runtime.py, lib/seat_job_runtime.py, lib/seat_agent_wire.py, and lib/seat_remote.py.

## Whose turn is it?

[activity-turn-ready.svg](authentication-turns/activity-turn-ready.svg) is an activity picture.

[![Which authentication request is ready](authentication-turns/activity-turn-ready.svg)](authentication-turns/activity-turn-ready.svg)

[![PNG of that readiness decision](authentication-turns/activity-turn-ready.png)](authentication-turns/activity-turn-ready.png)

It follows `ready` in [authprompts/turns/turns.py](../../authprompts/turns/turns.py).

## When does the SSH turn end?

[activity-watchdog.svg](ssh-login/activity-watchdog.svg) is one poll of [authprompts/ssh/watchdog.py](../../authprompts/ssh/watchdog.py) `decide` and the taken check in `run`.

[![One poll of the SSH turn watchdog](ssh-login/activity-watchdog.svg)](ssh-login/activity-watchdog.svg)

[![PNG of that watchdog poll](ssh-login/activity-watchdog.png)](ssh-login/activity-watchdog.png)

While the action is wait, the poll repeats.

Release, kill, and an outside program taking the key are the endings.

Each ending removes the turn entry.

The lower "no" under the loop is not another ending.

The limits drawn here are the defaults in that file: 180 seconds, 2 seconds, 10 seconds, and 600 seconds.

## One command inside the broker

[component-broker.svg](remote-privilege/component-broker.svg) is a component picture.

[![One command inside the broker](remote-privilege/component-broker.svg)](remote-privilege/component-broker.svg)

[![PNG of the broker components](remote-privilege/component-broker.png)](remote-privilege/component-broker.png)

This picture links back to [container-ordinary-ssh.svg](ordinary-ssh/container-ordinary-ssh.svg).

[sequence-broker-command.svg](remote-privilege/sequence-broker-command.svg) is the same order as messages.

[![Message order of one broker command](remote-privilege/sequence-broker-command.svg)](remote-privilege/sequence-broker-command.svg)

[![PNG of that broker command](remote-privilege/sequence-broker-command.png)](remote-privilege/sequence-broker-command.png)

The frontend binds output before approval.

That binding is not a request-reply channel.

The unknown-outcome icon is the dead-letter sprite.

The code has no dead-letter queue.

An unknown result is not submitted again.

They follow lib/privilege_queued_runtime.py, lib/privilege_direct_queued_controller.py, privilege/native/launcher.cpp, and privilege/native/outcomes.cpp.

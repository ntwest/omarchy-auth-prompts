---
kind: architecture
status: active
owner: ntw
created: 2026-11-25
last_verified: 2026-12-01
---

# Three private repositories share one authentication system

One owner, three private GitHub repositories, one authentication system. This repository still owns the installed local path and the written designs. [remote-approval](https://github.com/ntwest/remote-approval) owns the new seat that signs and the target that checks the signature. [auth-cards](https://github.com/ntwest/auth-cards) owns the card that the seat's key service shows. This page is the map from that split down to the contracts between them. Detail stays in the linked designs.

Checked on 2026-12-01 on omarchy-main. All three remotes are private under the `ntwest` account. Each primary branch is `master`. The local masters were ahead of their remotes that day and had not been pushed: this repository at `62e0b58` or later, remote-approval at `b3db416`, and auth-cards at `463dd6a`.

The [system pictures](../diagrams/system/README.md) draw this page: the context, what runs on one desktop, the four machines, and one `pkexec` with and without a seat.

## Agent Index

- Read when: placing a change in omarchy-auth-prompts, remote-approval, or auth-cards, or deciding which written plan is the cutover.
- Evidence: the architecture pages and specs linked below, remote-approval's README and crate descriptions, and auth-cards' AGENTS.md. Commit ids above were read from each primary checkout and its `origin/master` on 2026-11-25.
- Remaining work: the seat key service rollout is done; the [28 November handoff](../_archive/handoff/2026-11-28-150611-seat-key-service-next-steps.md) is archived. The [delivery roadmap](../../plans/README.md) owns the frozen path's open acceptance.
- Boundary: this page does not enroll a key, edit PAM, install, restart a shell, or reboot. It does not identify the running seat key service build.

## What each repository owns

**omarchy-auth-prompts** owns local authentication turns, the root PAM waiter, the polkit and SSH askpass plugins, `pkexec-queued`, and the installer. Delegated seat signing and the privilege broker were removed on 2026-12-01; remote-approval does both jobs now. This repository also keeps the specs and plans for the newer seat, even though that seat's code lives elsewhere. The [architecture overview](../architecture.md) describes the two installed layers and names boot unlock as a planned one. The link at the top of the overview points here for the other two repositories.

**remote-approval** approves a root action on one machine from a security key at another. A program on the target asks for root through `pkexec`. A card appears on the seat. A touch-only key approves on the touch. A PIN key sends the PIN through `card-pin` before that touch. The seat key service design says a PIN key used for approvals asks for its PIN on every approval. The target checks the signature. Entry: [/mnt/work/projects/remote-approval/README.md](/mnt/work/projects/remote-approval/README.md) and [/mnt/work/projects/remote-approval/AGENTS.md](/mnt/work/projects/remote-approval/AGENTS.md). AGENTS.md points at the [22 November design](/mnt/work/projects/remote-approval/docs/specs/2026-11-22-remote-approval-design.md) in that repository, where it moved on 2026-12-05 with the seat key service design and the eight implementation plans. The README does not.

**auth-cards** owns the shared card and the display protocol. The seat proxy uses the protocol through `card-client`. The local polkit controller can use the card component directly. Entry: [/mnt/work/projects/auth-cards/AGENTS.md](/mnt/work/projects/auth-cards/AGENTS.md). There is no README in that checkout; AGENTS.md is the entry.

## A login and a remote approval

The system picture shows the owner, remote-approval, the target's polkit, OpenSSH, auth-cards, and the key. The remote-approval box links to the container picture.

[![System picture: the owner, remote-approval, polkit, OpenSSH, auth-cards, and the key](../diagrams/remote-approval/context.svg)](../diagrams/remote-approval/context.svg)

[![PNG of that system picture](../diagrams/remote-approval/context.png)](../diagrams/remote-approval/context.png)

The container picture splits the target from the seat. Its boundary links back to the system picture. The seat-agent-proxy box links to the component picture.

[![Container picture: target programs and the seat key service](../diagrams/remote-approval/container.svg)](../diagrams/remote-approval/container.svg)

[![PNG of that container picture](../diagrams/remote-approval/container.png)](../diagrams/remote-approval/container.png)

An SSH login on the seat uses the seat's own ssh. That ssh talks to a local socket the key service exposes, mode `0600`, in the owner's runtime directory. The service classifies the request, waits for a turn in this repository's auth-turn queue, and shows a card. A touch-only key signs on the touch. A PIN key sends the PIN from the card through `card-pin` to the key. The path is the key's own PIN protocol, CTAP2 ClientPIN, which the libfido2 library runs. The service does not return, store, or log the PIN. The design is the [seat key service](/mnt/work/projects/remote-approval/docs/specs/2026-11-24-seat-key-service-design.md). The socket mode and the PIN rule are in that design's "Design" and "Goals" sections.

The login picture is an onward login on the forwarded socket, and a login from the seat's own ssh.

[![Login flow on the forwarded socket and on the seat's own ssh](../diagrams/remote-approval/sequence-login.svg)](../diagrams/remote-approval/sequence-login.svg)

[![PNG of that login flow](../diagrams/remote-approval/sequence-login.png)](../diagrams/remote-approval/sequence-login.png)

The PIN picture is the check that runs before the touch when the key requires a PIN.

[![PIN check before the touch](../diagrams/remote-approval/sequence-pin.svg)](../diagrams/remote-approval/sequence-pin.svg)

[![PNG of that PIN check](../diagrams/remote-approval/sequence-pin.png)](../diagrams/remote-approval/sequence-pin.png)

A remote approval starts on the target. `pkexec` reaches `approve-pam` from the `polkit-1` PAM stack. An unknown lock counts as unlocked. If the target is unlocked, and a local herdr client is on the requester's pane or the request comes from the target's own desktop, `approve-pam` steps aside. A desktop request has no SSH login session and no `HERDR_PANE_ID`. The target's own card then handles it. An explicit seat choice overrides every step-0 rule, including the path taken when the target is locked. Otherwise `approve-pam` races every qualifying seat with one challenge. The target's own seat does not join while the frozen local path runs. One qualifying seat is a race of one. The first accepted signature wins. A seat that cannot answer drops out, and the others continue. A plain refusal drops out the same way. Escape at a seat ends the race and is a hard refusal. `seat-agent-proxy` on each raced seat shows the card and signs only after the owner acts. The target checks the signature against its trusted list. The first `approve-pam` line ignores that failure. The next line, `approve-pam --was-refused`, finds the refusal note and stops the stack. Later local lines run only when no seat accepts and the ending was not Escape. Those seat rules are in the 22 November design's [Choosing the seat](/mnt/work/projects/remote-approval/docs/specs/2026-11-22-remote-approval-design.md#choosing-the-seat). The PAM line is in [Install](/mnt/work/projects/remote-approval/docs/specs/2026-11-22-remote-approval-design.md#install).

The approval picture runs from `pkexec` through the signature check.

[![Approval flow from pkexec through the signature check](../diagrams/remote-approval/sequence-approval.svg)](../diagrams/remote-approval/sequence-approval.svg)

[![PNG of that approval flow](../diagrams/remote-approval/sequence-approval.png)](../diagrams/remote-approval/sequence-approval.png)

The same program, `seat-agent-proxy`, serves both sockets. Both speak the ssh-agent protocol. systemd user units start it by socket activation, with `Restart=on-failure`. Those units and the two front doors are in the seat key service design. The component picture is the inside of that program. Its boundary links back to the container picture.

[![Component picture of seat-agent-proxy](../diagrams/remote-approval/component-seat_agent_proxy.svg)](../diagrams/remote-approval/component-seat_agent_proxy.svg)

[![PNG of that component picture](../diagrams/remote-approval/component-seat_agent_proxy.png)](../diagrams/remote-approval/component-seat_agent_proxy.png)

## This repository's layers, and where their detail lives

This repository still installs two layers:

- Local turns, the SSH gate, and the root PAM waiter: [local authentication](local-authentication.md).
- The shared polkit and SSH card that this repository draws: [authentication UI](authentication-ui.md).

Three more layers were removed on 2026-12-01 and are kept as dated history. Their duties moved to the remote-approval seat key service and `approve-pam`:

- Delegated SSH signing at the seat: [seat signing](../_archive/retired-privilege-20261201/architecture/seat-signing.md).
- Remote root approval, the broker, and the five-second begin window: [remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md). Installed versions and generations: [deployment](../_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md).
- A plain `ssh` login that then asks the seat to approve root: [ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md).

The pictures below are dated history from 18 November 2026, except the first. Only the SSH login turn still matches the code. The index is [docs/diagrams/README.md](../diagrams/README.md). Each SVG is linked, and the PNG of the same picture follows it. A box in an opened SVG links to the next picture where the source says so.

An SSH login that takes a turn:

[![SSH login and the turn list](../diagrams/ssh-login/sequence-ssh-turn.svg)](../diagrams/ssh-login/sequence-ssh-turn.svg)

[![PNG of the SSH login turn](../diagrams/ssh-login/sequence-ssh-turn.png)](../diagrams/ssh-login/sequence-ssh-turn.png)

One root request on an ordinary SSH connection:

[![Ordinary SSH carrying a root request](../diagrams/ordinary-ssh/sequence-ordinary-ssh.svg)](../diagrams/ordinary-ssh/sequence-ordinary-ssh.svg)

[![PNG of that ordinary SSH request](../diagrams/ordinary-ssh/sequence-ordinary-ssh.png)](../diagrams/ordinary-ssh/sequence-ordinary-ssh.png)

One delegated signing job:

[![One delegated seat-signing job](../diagrams/seat-signing/sequence-seat-signing.svg)](../diagrams/seat-signing/sequence-seat-signing.svg)

[![PNG of that signing job](../diagrams/seat-signing/sequence-seat-signing.png)](../diagrams/seat-signing/sequence-seat-signing.png)

One broker command:

[![One broker command](../diagrams/remote-privilege/sequence-broker-command.svg)](../diagrams/remote-privilege/sequence-broker-command.svg)

[![PNG of that broker command](../diagrams/remote-privilege/sequence-broker-command.png)](../diagrams/remote-privilege/sequence-broker-command.png)

Boot unlock is a separate track and has no code in the running path. The overview points at two October 2026 documents, which that page calls M4. One is the boot-unlock design of 9 October. The other is the plan of 10 October. It also points at the machine boot plan in machine-configuration-omarchy-main.

All four machines run user release `5b8b864` from 2026-12-01: `5b8b864-card-1de1164ec912` on main, Legion and Asus, and `5b8b864` with no card on basement. The shared fact is `auth-prompts-release-5b8b864-20261201`. The [deployment picture](../diagrams/system/deployment.svg) draws it, and [current state](../context/current-state.md) keeps the history.

## The seat and the target, one level down

A machine can be a seat, a target, or both. The seat config is `~/.config/remote-approval/seat.toml`. The target config is `/etc/remote-approval/target.toml`, owned by root, because it decides who may approve root. The installer generates the rest and `doctor` reports drift. Generated files are rewritten on each install.

From the seat config the installer writes only its managed block in `~/.ssh/config`, between its marker lines. From the target config it writes `/etc/remote-approval/trusted` and `/etc/remote-approval/seats`. A seat install passes `--cards-plugin DIR` so the auth-cards plugin is linked into the Omarchy shell. A target install's root step runs through `pkexec-queued`, and the dialog is named `APPROVE-install-target`. The README names remote-approval commit [7abb6b8](https://github.com/ntwest/remote-approval/commit/7abb6b8) as the build before the key service, and it gives the seat rollback steps.

The current seat file uses `[[security_key]]` blocks and `[[key]]` entries. A key's `on` names the security key it lives on. The old per-key `name` field is refused. That parse is in [/mnt/work/projects/remote-approval/crates/machine-config/tests/config.rs](/mnt/work/projects/remote-approval/crates/machine-config/tests/config.rs). The same tests only expand a `found_by` path. They do not check that the named file is a touch key.

The touch-key rule is in [/mnt/work/projects/remote-approval/crates/seat-agent-proxy/src/keys.rs](/mnt/work/projects/remote-approval/crates/seat-agent-proxy/src/keys.rs). `load_key` refuses a PIN key with no `found_by`. That error says to name a touch key on the same security key. It also refuses a `found_by` file that itself needs a PIN. That error says to name a touch key, and it does not say the two files are on the same device.

The seat key service design still shows an older example, a bare `[[key]]` with `file`, `purposes`, and `logins`, and no `[[security_key]]`. Use the README example and the tests, not that embedded example.

The [22 November crate table](/mnt/work/projects/remote-approval/docs/specs/2026-11-22-remote-approval-design.md#modules) is the dependency map as recorded on 23 November 2026, after the modularizing pass. Three crates exist on `master` and are not in that table:

- `fido` wraps the few calls into the libfido2 library that the key service needs, and holds a locked, wiped PIN buffer.
- `card-pin` is the card's PIN helper. It checks the key service, fetches the card text, and sends the PIN.
- `machine-config` parses and checks the seat and target config files once, for every part that reads them.

Those one-line jobs are the `description` fields in each crate's `Cargo.toml`. The table's other rows still name the jobs of `layout`, `agent-wire`, `journal`, `approval-msg`, `trust`, `requester`, `seat-choice`, `host-lock`, `socket-resolver`, `seat-locator`, `seat`, `race`, `classify`, `card-client`, `polkit-agent`, and the programs `approve-pam`, `approval-record`, `approval-seat`, `session-agent`, and `remote-approval-install`.

The table's `seat-agent-proxy` row is not the current job. It still names the dedicated agent, `signer`, that the proxy sat in front of. The seat key service removes that agent. The proxy signs through the libfido2 library itself.

Two of those one-line descriptions are narrower than the code and the later design. `classify`'s source comment sorts an approval challenge, an SSH login, or a refusal. Its `Cargo.toml` description still says everything other than an approval challenge is refused. `seat-agent-proxy`'s `Cargo.toml` description mentions approval cards only. The [implementation plan](/mnt/work/projects/remote-approval/docs/plans/2026-11-24-seat-key-service.md) says the same program signs SSH logins and approval challenges through the libfido2 library.

Rules that bind every crate are in remote-approval's AGENTS.md. One crate, one job. Tests do not touch a live system. Signature tests use `trust`'s software key. No libfido2 tool runs while a `pkexec` may be waiting.

## The card, one level down

auth-cards is one Omarchy shell panel plugin, id `remote-approval.auth-cards`, plus the display protocol. The plugin directory holds `shell.qml`, `Card.qml`, `AuthCard.qml`, `CardModel.js`, `Accent.js`, and `manifest.json`. Only `AuthCard.qml` is packaged into this repository's plugins; it imports nothing from the rest of that folder. The protocol file is `protocol/card-v1.schema.json`. Shared fixtures are `protocol/examples/`.

The local polkit controller and the ssh-askpass plugin use `plugin/AuthCard.qml` from auth-cards, which is the only copy of the card. The user release installer packages it into both plugins and requires `--auth-card` unless the active release can supply it. The local controller continues to use its polkit connection. [Local polkit card decision](../adr/0001-local-polkit-shares-auth-card.md)

The plugin is `keepLoaded`. Saving a file does not reach the running shell. A shell restart applies it, and only when no `pkexec` is in flight. Enter approves. Escape cancels. Replies go to a FIFO the caller created, written from a child with a five-second timeout. The caller never creates a regular file for that reply. Those rules are in auth-cards' AGENTS.md.

`card-client` summons the card with `omarchy-shell shell summon remote-approval.auth-cards`. That command string is the comment on `OmarchyShell` in [/mnt/work/projects/remote-approval/crates/card-client/src/lib.rs](/mnt/work/projects/remote-approval/crates/card-client/src/lib.rs).

The card's system picture links to the plugin's component picture. card-client and card-pin sit outside auth-cards.

[![auth-cards, card-client, and card-pin](../diagrams/auth-cards/context.svg)](../diagrams/auth-cards/context.svg)

[![PNG of the auth-cards system picture](../diagrams/auth-cards/context.png)](../diagrams/auth-cards/context.png)

The component picture shows `shell.qml`, `CardModel.js`, and `Card.qml`. Its boundary links back to the system picture.

[![The auth-cards plugin components](../diagrams/auth-cards/component-plugin.svg)](../diagrams/auth-cards/component-plugin.svg)

[![PNG of the plugin components](../diagrams/auth-cards/component-plugin.png)](../diagrams/auth-cards/component-plugin.png)

One show ends in SHOWN, APPROVE, CANCEL, EXPIRED, CLOSED, or a close with no reply.

[![One card show and its reply](../diagrams/auth-cards/sequence-show.svg)](../diagrams/auth-cards/sequence-show.svg)

[![PNG of that card show](../diagrams/auth-cards/sequence-show.png)](../diagrams/auth-cards/sequence-show.png)

A PIN summon fetches the card text and sends the PIN.

[![PIN summon, fetch, and send](../diagrams/auth-cards/sequence-pin.svg)](../diagrams/auth-cards/sequence-pin.svg)

[![PNG of that PIN summon](../diagrams/auth-cards/sequence-pin.png)](../diagrams/auth-cards/sequence-pin.png)

The pictures above are copies in this repository, under [docs/diagrams/remote-approval](../diagrams/remote-approval) and [docs/diagrams/auth-cards](../diagrams/auth-cards). Their sources are now tracked in each repository's `docs/diagrams/`, which is where to update them. The indexes are [auth-cards docs/diagrams/README.md](/mnt/work/projects/auth-cards/docs/diagrams/README.md) and [remote-approval docs/diagrams/README.md](/mnt/work/projects/remote-approval/docs/diagrams/README.md).

## Where the repositories touch

These are the contracts. A change on one side changes the other.

1. **Display protocol.** auth-cards owns the schema and the examples. `card-client`'s contract test reads those examples. The default path is `/mnt/work/projects/auth-cards/protocol/examples`. `AUTH_CARDS_PROTOCOL` overrides it. The default is in [/mnt/work/projects/remote-approval/crates/card-client/tests/contract.rs](/mnt/work/projects/remote-approval/crates/card-client/tests/contract.rs). The seat plan does not mention `AUTH_CARDS_PROTOCOL`. The [25 November handoff](../_archive/handoff/2026-11-25-151734-seat-key-service-live-rollout-on-main.md) said to point that variable at `/mnt/work/worktrees/auth-cards/pin-mode/protocol/examples` until those branches were merged. Those branches are now ancestors of the primary masters.

2. **Plugin id and link.** `layout::CARDS_PLUGIN_ID` is `remote-approval.auth-cards`. Seat install takes the plugin directory with `--cards-plugin`. The install test `the_old_plugin_id_is_migrated_on_install_and_uninstall` removes a leftover `ntw.auth-cards` link and shell entry. The constant is in [/mnt/work/projects/remote-approval/crates/layout/src/lib.rs](/mnt/work/projects/remote-approval/crates/layout/src/lib.rs).

3. **The turn queue.** `seat-agent-proxy` runs `~/.local/bin/auth-turn` `register`, `wait` and `release` from this repository before it shows a card or uses a key. No contract test pins that command line; see [open item 14](../open-items.md). The queue comment is in [/mnt/work/projects/remote-approval/crates/seat-agent-proxy/src/queue.rs](/mnt/work/projects/remote-approval/crates/seat-agent-proxy/src/queue.rs). Local `pkexec` and `sudo` on the seat stay on `pam_u2f`. They are non-goals of the seat key service.

4. **Generated SSH and trust files.** The installer writes the managed SSH block, the trusted list, and the seats file. Hand-written `yk-has-cred` blocks in `~/.ssh/config` are removed by hand, one host at a time, with a backup. That step is in the seat key service design's "Rollout" section, not in the installer.

5. **Designs still live here.** remote-approval and auth-cards both tell the reader to start at the 22 November design in this repository. The seat key service design changes that design's seat role. Moving those specs into the other repositories is not started.

6. **The SSH turn tag.** remote-approval's managed block in `~/.ssh/config` tags every seat host `no-auth-turn`, so this repository's SSH gate skips it and the seat key service takes the turn itself. The block must come before this repository's `Include` line. On omarchy-main on 2026-12-01 it did. No installer checks the order; see [open item 13](../open-items.md). The old `ssh` wrapper that used to be contract 6 was removed on 2026-12-01.

7. **Machine configuration and Herdr.** The [architecture overview](../architecture.md) gives boot deployment, update rollout, monitoring, and machine recovery to the machine-configuration repository. That rollout must install this repository's root helper before dependent PAM files. Reconnect and retry belong to callers such as Herdr. The SSH "connection pending" notice stays in this repository. The machine boot plan is `/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-09-systemd-boot-unlock.md`.

## Two plans, and they are not the same step

> **Status on 2026-12-01.** The cutover is done. Every SSH route on the three seats goes through the seat key service, and the broker, seat signer and `privilege-ssh` wrapper were removed from this repository and from all four machines. The [retirement plan](../plans/2026-11-29-legacy-privilege-retirement.md) records it; only its step 6, monitoring and the final release matrix, is open. The rest of this section and the next are kept as the record of how the cutover was planned.

The [delivery roadmap](../../plans/README.md), last verified 2026-11-16, is the frozen path. Its next step is to prove ordinary SSH root approval with Legion and Asus approving, then cover the failure cases. Recovery acceptance follows. Boot unlock, key management, and the lock screen wait behind that work. Open items and their sources are in the [intent map](../context/intent-map.md).

The [seat key service plan](/mnt/work/projects/remote-approval/docs/plans/2026-11-24-seat-key-service.md) is the cutover onto the new signer. Its ten tasks add `machine-config`, the installer, `fido`, the signing core, the PIN channel, auth-cards PIN mode, the local socket, and the live rollout. The [seat key service design](/mnt/work/projects/remote-approval/docs/specs/2026-11-24-seat-key-service-design.md) has been marked built since 2026-12-05. Do not read the roadmap and that plan as one current sequence.

The live rollout record is the archived [28 November handoff](../_archive/handoff/2026-11-28-150611-seat-key-service-next-steps.md). The [25 November handoff](../_archive/handoff/2026-11-25-151734-seat-key-service-live-rollout-on-main.md), written at 15:17 UTC, is archived. It said main signs Legion logins through the seat key service, the other hosts switch one at a time, and the same list then runs with the Legion as the seat. That handoff names remote-approval branch `feat/seat-key-service` at commit [a42d55d](https://github.com/ntwest/remote-approval/commit/a42d55d). It names auth-cards branch `feat/pin-mode` at commit [6afc30a](https://github.com/ntwest/auth-cards/commit/6afc30a). It says neither branch was merged or pushed. Those sentences are that handoff's record. The primary masters checked later the same day contain the later text-cleaning commits named at the top of this page. This page does not say the running service matches either tree.

Hosts still on the old blocks stay there until each one is checked live. The seat design's rollout removes a host's `yk-has-cred` blocks only when that host switches, from a backup, and keeps the old path usable for the others.

## What the cutover retires, and what it leaves

> **Done on 2026-12-01**, with one change to the list below: the SSH askpass stayed. It now only asks for key-file passphrases and security-key PINs for ssh itself; its delegated-seat path was removed in `5cc5fca`.

The retirement list comes from the seat key service design and the 22 November design. It is not a new split. Non-goals cover seat `pkexec`, `sudo`, passwords, new enrollment, git signing, fingerprint authentication, and leaving the old system frozen. Rollout covers removing each host's `yk-has-cred` blocks. Design covers removing the stock `ssh-agent`. The 22 November constraints cover the frozen `privilege-ssh` wrapper.

Retire with the old system, not before the new seat covers each host that still uses it:

- the SSH askpass
- the remote-privilege seat signer
- the seat delegation path
- each host's hand-written `yk-has-cred` blocks, after that host's live check
- the stock `ssh-agent` that held only the touch keys' handles and refused PIN keys (`verify-required`)
- the `privilege-ssh` wrapper, which `herdr --remote` reached on this machine until it was removed on 2026-12-01

Leave in place:

- `pkexec` and `sudo` on the seat, through `pam_u2f`, touch only
- the local polkit card
- the auth-turn queue
- passwords and key-file passphrases, which ssh still needs itself
- new key enrollment, git signing, and fingerprint authentication

Boot unlock, key management, and the lock screen stay separate tracks on the roadmap. The screen and boot draft is on master as a plan only: [the 25 October draft](../plans/2026-10-25-screen-and-boot-unlock.md). Its review note does not authorize enrollment, initramfs, install, or reboot. The companion packaging spec was reviewed on 25 November 2026 and left off master. That judgment is in [the leftover-tracks plan](../../plans/2026-11-18-leftover-tracks.md). The companion files remain in the worktree `/mnt/work/worktrees/omarchy-auth-prompts/auth-plugin-spec`.

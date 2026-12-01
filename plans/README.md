---
kind: plan
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-11-16
---

# Authentication delivery roadmap

Ordinary SSH root approval works with main as the approving seat. The next step is to prove it with Legion and Asus approving, then cover the failure cases. Recovery acceptance follows. Boot unlock, key management and the lock screen are separate tracks that wait behind this work.

Architecture docs own built behavior: [local authentication](../docs/architecture/local-authentication.md), the [authentication UI](../docs/architecture/authentication-ui.md), [ordinary SSH](../docs/_archive/retired-privilege-20261201/architecture/ordinary-ssh.md), [remote privilege](../docs/_archive/retired-privilege-20261201/architecture/remote-privilege.md), [seat signing](../docs/_archive/retired-privilege-20261201/architecture/seat-signing.md) and [deployment](../docs/_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md). The [current state](../docs/context/current-state.md) is the short operational summary. The [intent map](../docs/context/intent-map.md) lists every open item with its source.

## What is built and installed

Main's root seat uses the five-second begin window, installed 2026-11-16 from source `7838fd7`.

Main's user release is still `1343a9f`.

Legion, basement and Asus were not updated. Their last recorded root and user release is `1343a9f`.

Key choice is off.

| Area | State | Open |
| --- | --- | --- |
| Local queue and polkit | Shared turns, SSH gate, PAM waiter and polkit companion run on all four machines. An SSH login to a server that does not answer takes no turn. That behavior is in user release `1343a9f` on all four. | Arbitrary FIDO programs still do not take turns. |
| Shared authentication card | Polkit, SSH and remote root share one card. The `1343a9f` rollout reloaded all four desktops. Each health check returned `ok`. | Look at the card on basement and Asus. A health check of `ok` is not that look. |
| Ordinary SSH root approval | Main's root seat uses the five-second window installed 2026-11-16. Main's user release and the other three hosts remain at last recorded release `1343a9f`. Ordinary SSH keeps its login identity. It borrows the persistent connection. It asks for the plugged-in key. The root side accepts any enrolled key of the route. Root commands passed from main to basement and Legion, and from Legion to basement with key 0406, on 2026-11-14. Three main-to-Asus checks on 2026-11-15 exceeded the two-second window that was installed then. A fourth check on 2026-11-16 opened a card and was then cancelled. All four ended unknown and were not replayed. | Asus as the approving seat. The 2026-11-16 post-card cancel. Key 0406 on other routes. Queue and failure cases. |
| Remote privilege core | Broker, enrollment, inbox, direct path, lifecycle and status recovery are built. Policy generations are main 4, Legion 3, basement 2 and Asus 2. | Recovery and crash acceptance. |
| Delegated SSH signing | Built. Main-to-Legion and delegated Legion-to-main demonstrations passed. | Its [physical runbook](ssh-seat-signing-live-validation.md). |

## 1. Prove ordinary SSH approval from every seat

Done means each claimed route has a real result.

Each result records seat, target, physical key, command, output, exit status and cancellation.

Untested cells stay visible.

- Approve a root command with Asus as the seat. Main is a proven seat. Legion passed with key 0406 on 2026-11-14, approving a basement command.
- Run a root command with Asus as the target. Three checks on 2026-11-15 returned unknown, exit 69, before a card opened. Their probes took 2,316 ms, 2,293 ms and 2,267 ms. The pending begins were retired at 2,003 ms, 2,036 ms and 2,042 ms. The 22:47 UTC check is request `ecb68fc341bbf282cfeaa0374dd54378`. A fourth check on 2026-11-16 opened a card after a 2,306 ms probe, then the seat cancelled it. It is request `6c426880fd84b3eecc7873e818f3b773`, also unknown, exit 69. None was replayed, so this cell stays open.
- Repeat key 0406 on other routes. Legion to basement, main to basement and main to Legion passed with 0406 on 2026-11-14.
- Start from a cold login: a fresh hardware-key SSH login, then a root command.
- Queue two requests. The first finishes or is cancelled, then the second appears and can finish.
- Watch for the missing approval popup reported on 2026-11-07. It was never reproduced.
- Test disconnect, expiry and a locked seat. A selected remote request must never fall back to local authentication or another seat.

Administrative root SSH, software-key guests and diagnostic wrappers do not count as user-path acceptance. Why the November 13 attempts failed is still unproved. The passing runs on November 14 do not identify which fault they removed.

## 2. Finish the remaining machine checks

- The install of root `9122e4b` and user `74efb15` is finished. Main's root seat was replaced on 2026-11-16. Main's user release, and the last recorded release on Legion, basement and Asus, remain `1343a9f`.
- Open a fresh local password dialog on Legion.
- Look at the card on basement and Asus while their queues are idle. Desktop health returned `ok` after the `1343a9f` reload. That is not a visual check of the card.

## 3. Make failures clear

The user must be able to tell whether a request is waiting, cancelled, expired, refused before running, or waiting for a status answer. Never replay an uncertain command.

- Safe stage labels and request IDs are installed for uncertain direct and inbox dispatch. Other CLI errors keep their old messages.
- Recover status from a replacement process. The November 13 recovery used the original process.
- Clean up a stale requester after it dies.

## 4. Close recovery and release acceptance

- Controller loss, original-requester loss and terminal or child cleanup.
- Crash and reboot recovery, and concurrent lifecycle handoffs.
- Integrated rollback without counter resets or invented settlement.
- A disposable-VM proof of the interactive scope: process tree, terminal hangup and resize, and isolation from sibling sessions.
- The order of steps for onboarding a fresh machine.
- Three findings from the [November 3 work review](../docs/_archive/retired-privilege-20261201/research/2026-11-03-remote-privilege-work-review.md) remain in code. A crash leaves the staging lock behind, route close runs one route at a time, and one lab script captures stderr.

Done means checked-in source, packaged release and running versions agree. The required live cases also need results. A single successful root command does not close this stage.

## Separate tracks

These do not block the work above.

- **Delegated SSH signing:** complete the [live runbook](ssh-seat-signing-live-validation.md), including lock, expiry, cancellation and rollback.
- **SSH key mesh:** finish steps 3 and 5 of the [mesh plan](ssh-mesh-design.md).
- **Profiles and key management:** decide retry gating and key-only polkit stacks in the [key-only investigation](key-only-failures.md). Settle the [key-manager](key-manager.md) questions and the [PAM profile proposal](../docs/proposals/omarchy-pam-profiles.md).
- **Lock screen:** the [lock-screen request](lock-screen.md) is a proposal with no design. The [25 October screen and boot draft](../docs/plans/2026-10-25-screen-and-boot-unlock.md) is on master as a draft. The [18 November replan](2026-11-18-leftover-tracks.md) keeps that track closed until ordinary SSH approval.
- **Boot unlock (M4):** only phase 0 is done and no boot code exists. See the [LUKS overview](luks.md), the [M4 design](../docs/specs/2026-10-09-m4-boot-unlock-design.md) and the [M4 plan](../docs/plans/2026-10-10-m4-boot-unlock.md). The [25 October draft](../docs/plans/2026-10-25-screen-and-boot-unlock.md) adds a 10-second USB-first stage and three key policies. It is on master as a draft and is not folded into these M4 documents.
- **Handoff pictures and companion packaging:** the [handoff pictures](../docs/diagrams/README.md) are on master. On 25 November 2026 the companion spec still called remote privilege research-only, so it stayed off master. The [18 November replan](2026-11-18-leftover-tracks.md) still rewrites that spec before any import.
- **Upstream reports:** the [Quickshell report](../handoffs/quickshell-polkit-queue-upstream-report.md), the [lock-asymmetry draft](upstream-lock-asymmetry.md), the [pam-u2f ideas](pam-u2f.md) and the [locked and remote report](security-locked-and-remote.md) are all unsent.
- **Onward root execution:** deferred. The output relay for a requester distinct from the target is not built.
- **Caller behavior:** reconnect and retry policy belongs to callers such as herdr. Herdr's pause after three failed reconnects belongs to the herdr project.

## Evidence

Proof records keep exact versions and results: the [November 13–14 rollout](../docs/proof/2026-11-13-unified-ssh-touch-rollout.md), the [November 7 cancellation acceptance](../docs/proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) and the [November 1 software-seat proof](../docs/proof/2026-11-01-direct-queued-software-seat-proof.md). The [decision log](../docs/context/decisions.md) records why plans were retired. The [November 6 roadmap](../docs/_archive/roadmap/2026-11-06-authentication-roadmap.md) is archived.

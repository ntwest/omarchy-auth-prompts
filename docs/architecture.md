---
kind: architecture
status: active
last_verified: 2026-11-07
---

# Authentication prompts and remote approval architecture

The project now has three layers: local authentication turns, delegated SSH signing, and a separate remote-privilege build. Boot unlock remains a planned fourth layer. The [roadmap](../plans/README.md) records delivery status and the next gates.

The remote sections include the November 7 coordinator checkpoint `e8b9c37` and its recorded live results. Local prompt and boot sections retain the earlier comparison of master `363c859`, coordinator `eef71f7`, connection notices `dbf0d8d`, and dated machine records. This documentation review ran no new hardware acceptance.

The [agent context](../CLAUDE.md) records the repository's development and authentication rules.

## Local prompts share an authentication turn

The [local authentication architecture](architecture/local-authentication.md) records implemented admission, cancellation, PAM-shape and fallback behavior promoted from the C1/C2 plans.

The user-side release owns the turn queue, SSH gate, watchdog, askpass and shell plugins. The SSH config hook admits eligible logins before key access. Connection reuse can avoid a new authentication. Askpass displays the request; the gate and watchdog own its turn and cleanup.

`pkexec-queued` serializes participating privileged callers. C2 adds polkit companion integration and a root PAM waiter before `pam_u2f`. This is implemented in `lib/pam_waiter.py`, `lib/system_apply.py`, `lib/pam_edit.py` and `bin/auth-turn-pam`; it is not the old `fido-wait-free` script. Queue coverage does not make arbitrary FIDO programs cooperate.

Discovery reads sysfs and process/lock state rather than probing a key during authentication. Repeated silent password fallback can trigger replug advice. The optional USB-port reset is manual, restricted to a tested port, and not proof that every stuck applet can be recovered.

User and root artifacts have separate installation paths. `install.py` builds versioned releases and restores replaced files on uninstall. The root installer manages the PAM waiter and its policies. Shell plugins remain user-writable copies; the older root-owned dialog patch/pacman-hook proposal is not delivered by that root installer.

Sources: [project entry point](../README.md), [C2 design](superpowers/specs/2026-10-06-c2-key-busy-turns-design.md), and [C2 fingerprint addendum](superpowers/plans/2026-10-07-c2-fingerprint-addendum.md).

The implemented turn queue follows the [C1 design](superpowers/specs/2026-10-05-c1-ssh-turns-design.md) and [C1 implementation plan](superpowers/plans/2026-10-05-c1-ssh-turns.md). The [C2 implementation plan](superpowers/plans/2026-10-06-c2-key-busy-turns.md) and [C2 review](superpowers/specs/2026-10-06-c2-key-busy-turns-review.md) retain the polkit integration requirements and earlier review findings. Their historical status text does not replace current delivery evidence.

The [PAM profile proposal](proposals/omarchy-pam-profiles.md) describes an upstream alternative that is not implemented here.

## Delegated SSH signing is a separate constrained service

Seat signing lets the owner approve an onward SSH authentication at their seated machine. A local supervisor owns a per-job signing agent, pinned requester/destination policy, expiry, signature budget, prompt context and authentication turn. A remote helper runs onward SSH using that job's forwarded socket.

The outer login uses a separate keyless agent path so its direct key use cannot be mistaken for delegated signing. Missing verified context refuses signing. Lock, expiry, disconnect and cancellation end the signer; they do not revoke a shell that already authenticated. Initial policy supports `ntw`, not delegated root destinations.

The pinned OpenSSH build and its optional release bundle are part of this feature's maintenance cost. Production and proof artifacts are distinct. Source completion on master does not establish the complete physical seat/key/target acceptance matrix.

The [seat-signing architecture](architecture/seat-signing.md) records implemented job, session, PIN, and release behavior. The [seat design](../plans/ssh-seat-signing-design.md) and [acceptance runbook](../plans/ssh-seat-signing-live-validation.md) retain requirements and physical cases.

## Remote privilege approval has its own root authority

The root Broker binds a particular privileged command to reviewed policy, kernel caller identity, a fresh approval, and durable outcomes. Reusable SSH transport supplies no command authority.

The [remote privilege architecture](architecture/remote-privilege.md) records completed transport reuse, direct queued codecs, prepared output, native execution, and lifecycle prerequisites. Five isolated guests on source `982306a` prove original-requester approval, exact output, precommit refusal, postcommit child survival, and truthful settlement. The [proof report](proof/2026-11-01-direct-queued-software-seat-proof.md) owns the bounded acceptance decision and archive hashes.

The production Broker remains the only OutcomeStore owner. The original requester retains its output streams; a separate checked frontend cannot replace it. Earlier failed Launcher/component guests remain historical evidence. They no longer describe the current direct path.

The installed feature covers four targets and three approval seats at generation two. Main approved normal installed CLI root commands on Legion and basement with key 0407. Ordinary enrolled SSH now opens a transient scope for each hinted root request while leaving the login shell outside that scope. Main-to-Legion `/usr/bin/true` passed without manual route opening. The [deployment architecture](architecture/remote-privilege-deployment.md) records exact versions and acceptance limits. Repeated requests, cancellation and wider physical coverage remain first in the [roadmap](../plans/README.md).

The [shared UI architecture](architecture/authentication-ui.md) owns the common card, short titles, inline Details, keyboard controls, process attribution and optional application context. Sharing UI does not merge SSH signing and privileged-command authority.

The [intent map](context/intent-map.md) retains missing physical routes, local password/UI checks, interactive/status behavior and crash/reboot acceptance. Historical proof results do not establish complete product acceptance. Older dirty alternative worktrees remain separate inputs.

## Boot unlock cannot depend on the desktop service

M4 plans a Rust key helper and boot coordinator, a Plymouth interface, initramfs integration and a Python remote-unlock client. These must work before the normal user session exists. The key-helper scratch-LUKS proof gates later boot integration. Neither master nor the reviewed coordinator contains a `boot/` implementation.

Sources: [M4 design](superpowers/specs/2026-10-09-m4-boot-unlock-design.md), [phased implementation](superpowers/plans/2026-10-10-m4-boot-unlock.md), and the machine boot plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-09-systemd-boot-unlock.md`).

## Adjacent projects own rollout and reconnect behavior

The machine-config repository owns boot deployment, update rollout, monitoring and machine recovery. Its rollout plan 4 must install the auth-prompts root helper before dependent PAM files. A locked desktop can defer shell restart; its restart-alert design is separate from prompt implementation. Main's unattended reboot remains disabled pending boot unlock.

The SSH pending-connection notice belongs here. It was deployed from `fix/ssh-connection-notices` at `dbf0d8d`; coordinator commit `748c542` carries identical versions of its three runtime modules. Reconnect purpose and retry behavior belong to callers such as herdr. Those caller changes remain proposals in the incident plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-24-basement-down-notifications.md`). They must not be treated as delivered by the queue notice fix.

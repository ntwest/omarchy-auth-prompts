---
kind: architecture
status: active
last_verified: 2026-10-31
---

# Authentication prompts and remote approval architecture

The project now has three layers: local authentication turns, delegated SSH signing, and a separate remote-privilege build. Boot unlock remains a planned fourth layer. The [roadmap](../plans/README.md) records delivery status and the next gates.

This review compares master `363c859`, the privilege coordinator `eef71f7`, the connection-notice branch `dbf0d8d`, and dated machine records. It does not certify every worker branch or re-run hardware acceptance.

## Local prompts share an authentication turn

The user-side release owns the turn queue, SSH gate, watchdog, askpass and shell plugins. The SSH config hook admits eligible logins before key access. Connection reuse can avoid a new authentication. Askpass displays the request; the gate and watchdog own its turn and cleanup.

`pkexec-queued` serializes participating privileged callers. C2 adds polkit companion integration and a root PAM waiter before `pam_u2f`. This is implemented in `lib/pam_waiter.py`, `lib/system_apply.py`, `lib/pam_edit.py` and `bin/auth-turn-pam`; it is not the old `fido-wait-free` script. Queue coverage does not make arbitrary FIDO programs cooperate.

Discovery reads sysfs and process/lock state rather than probing a key during authentication. Repeated silent password fallback can trigger replug advice. The optional USB-port reset is manual, restricted to a tested port, and not proof that every stuck applet can be recovered.

User and root artifacts have separate installation paths. `install.py` builds versioned releases and restores replaced files on uninstall. The root installer manages the PAM waiter and its policies. Shell plugins remain user-writable copies; the older root-owned dialog patch/pacman-hook proposal is not delivered by that root installer.

Sources: [project entry point](../README.md), [C2 design](superpowers/specs/2026-10-06-c2-key-busy-turns-design.md), and [C2 fingerprint addendum](superpowers/plans/2026-10-07-c2-fingerprint-addendum.md).

## Delegated SSH signing is a separate constrained service

Seat signing lets the owner approve an onward SSH authentication at their seated machine. A local supervisor owns a per-job signing agent, pinned requester/destination policy, expiry, signature budget, prompt context and authentication turn. A remote helper runs onward SSH using that job's forwarded socket.

The outer login uses a separate keyless agent path so its direct key use cannot be mistaken for delegated signing. Missing verified context refuses signing. Lock, expiry, disconnect and cancellation end the signer; they do not revoke a shell that already authenticated. Initial policy supports `ntw`, not delegated root destinations.

The pinned OpenSSH build and its optional release bundle are part of this feature's maintenance cost. Production and proof artifacts are distinct. Source completion on master does not establish the complete physical seat/key/target acceptance matrix.

Sources: [seat design](../plans/ssh-seat-signing-design.md), [production implementation](../plans/ssh-seat-signing-production-implementation.md), and [acceptance runbook](../plans/ssh-seat-signing-live-validation.md).

## Remote privilege approval has its own root authority

Remote privilege approval extends beyond SSH login signing. It binds a particular privileged command to root-owned policy, caller identity, an approval scope and retained execution outcomes. An authenticated SSH transport alone grants no command approval. Each privileged command needs a fresh approval.

The coordinator is branch `ssh-seat-signing-design`, not master. Its native broker, lifecycle, wire protocols, Python clients and QML cards are a substantial separate integration surface. The latest build aims to support an ordinary SSH terminal with a checked approval controller at the owner's seat. The command requester and output recipient remain the original scoped process.

A reusable checked transport and a narrow direct laptop-command path have recorded live acceptance. The newer ordinary-SSH composition is under active source integration and remains incomplete. Codecs and isolated VM proofs do not establish a working production controller. The CLI still defaults to `UnsupportedTransport`.

Lifecycle activation separates the enabled marker from command admission. Services start with admission closed. A fixed native helper writes a pending record bound to their policy witness. Publishing enabled alone leaves admission closed. The root-peer handoff rechecks current policy, enrollment and authority-record bytes, plus boot and generation bindings, before durable acknowledgement. The broker holds its handoff dispatch lock through the success reply. Native reply-write failure closes admission, enters maintenance and settles records without advancing the epoch.

The October 31 source work ports the PAHT activation handoff and registers its required packaged helper. Lifecycle locking now permits safe root-owned `/run` ancestors while retaining stricter permissions on the private runtime leaf and lock. Broker startup waits for a bounded closed-status response before the unchanged witness checks. Both native reply clients validate queued replies even when the broker has closed that connection.

These activation repairs passed scoped gates and independent reviews. Their native gate passed strict lint across 155 files and all 74 tests.

Launcher now writes authentication evidence before exposing a challenge and persists the authenticating state before registering with polkit. It settles only a confirmed receipt or verified identity refusal. Uncertain exchanges remain unresolved. Polling precedes terminal child cleanup, so a failed settlement write can be retried after the child exits. The existing outcome commit still precedes child release.

The hook tests use shared production ordering and polling functions with real temporary ledger files. The revised native gate passed strict lint across 156 inputs and all 75 tests. A successful real Launcher/polkit settlement proof remains outstanding. Launcher continues to refuse a missing ledger.

The new `activation-handoff-launcher` fixture uses production enrollment and initial activation. The older `authority-one` fixture uses legacy lab activation and cannot establish that lifecycle. The new fixture first fences an empty production broker, stops it, and starts a status-only replacement listener. The probe then opens the unchanged production outcome store under its exclusive lock. This is a component experiment; production broker dispatch is unavailable during the probe.

Four acceptance attempts and one separate diagnostic guest remain failed evidence. The fixture now supplies a signable software key, the correct provider path and the private signer scratch directory. Signing succeeds in the latest attempt, but held-process startup fails while duplicating stdout with `EBADF`. No accepted prepared/authenticating/settled snapshot set or successful execution outcome was produced. Only Broker can bind the retained output writers through its verified queued-prepare path. The next proof must respect that ownership boundary rather than expose a test setter or substitute output descriptors.

The final fixture checks passed 243 focused tests. The full repository run passed 3,343 tests with 171 skips; six later parent-directory checks passed in the final 121-test fixture run. The sealed attempts and exact source manifests remain under `.privilege-build/resume-20261031/`; `launcher-guest-acceptance-report.txt` records the latest failure. Software keys and disposable controller compatibility do not establish physical-key, original-owner, production-controller or live-job conservation acceptance.

Five fresh guests on one frozen candidate passed activation and sequential duplicate refusal. They also passed root-policy, public-enrollment and authority-drift refusals, plus actual reply-write failure recovery. That recovery preserves the native epoch and acknowledgement and leaves admission closed.

No committed job existed. Concurrent handoffs, internal reply/dispatch ordering, crash recovery and live committed-job conservation remain separate acceptance work.

The VM fixture stages the approved recovery-policy artifact before capture and real enrollment republishes identical bytes. Fresh production onboarding must still automate that order. The [roadmap](../plans/README.md) identifies the tested source and candidate.

The archived October 29 handoff (`/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design/docs/_archive/handoff/2026-10-29-190237-parallel-build-paused.md`) remains dated evidence of the earlier checkpoint. Its outstanding lint and missing PAHT items have been addressed in the resumed source. The design (`/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design/plans/remote-privilege-approval-design.md`) still owns the command-approval requirements. No live installation changed during this resumed work.

An older dirty `remote-auth-bridge` worktree implements a separate Python remote-approval protocol and installer. It overlaps this native design and must remain separate until its useful requirements are reconciled. The dirty `auth-plugin-spec` companion design is another documentation input, not proof of delivered privilege functionality.

## Boot unlock cannot depend on the desktop service

M4 plans a Rust key helper and boot coordinator, a Plymouth interface, initramfs integration and a Python remote-unlock client. These must work before the normal user session exists. The key-helper scratch-LUKS proof gates later boot integration. Neither master nor the reviewed coordinator contains a `boot/` implementation.

Sources: [M4 design](superpowers/specs/2026-10-09-m4-boot-unlock-design.md), [phased implementation](superpowers/plans/2026-10-10-m4-boot-unlock.md), and the machine boot plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-09-systemd-boot-unlock.md`).

## Adjacent projects own rollout and reconnect behavior

The machine-config repository owns boot deployment, update rollout, monitoring and machine recovery. Its rollout plan 4 must install the auth-prompts root helper before dependent PAM files. A locked desktop can defer shell restart; its restart-alert design is separate from prompt implementation. Main's unattended reboot remains disabled pending boot unlock.

The SSH pending-connection notice belongs here. It was deployed from `fix/ssh-connection-notices` at `dbf0d8d`; coordinator commit `748c542` carries identical versions of its three runtime modules. Reconnect purpose and retry behavior belong to callers such as herdr. Those caller changes remain proposals in the incident plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-24-basement-down-notifications.md`). They must not be treated as delivered by the queue notice fix.

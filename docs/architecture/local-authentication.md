---
kind: architecture
status: active
owner: ntw
created: 2026-11-07
last_verified: 2026-11-07
---

# Participating local authentication requests share one turn

The queue, SSH gate, Polkit companion and root PAM waiter coordinate participating authentication requests. They reduce overlapping prompts and key use. Arbitrary FIDO clients still need separate coordination.

## The gate and companion own request lifetimes

The SSH configuration hook registers a turn before eligible key access. Existing ControlMaster reuse can avoid a new authentication turn. The configuration gate returns no-match; its failure preserves ordinary SSH behavior. Askpass displays context while the gate and watchdog own admission and cleanup.

The Polkit companion owns its request's queue entry. Readiness considers participating requests and observed outside key users. Cancellation is recorded before promotion: a `cancel_requested` entry cannot become usable. A root waiter that has already exited cannot be recalled.

The card waits up to one second for companion confirmation. A PAM conversation shows it immediately. Once visible, it remains until completion. Locked requests cancel and produce an after-unlock notice. An already-running orphan helper may continue blinking until timeout.

## The PAM waiter coordinates access without authenticating

The root waiter reads companion state before `pam_u2f`. Exit zero skips only the recognized prompting shape. Other outcomes preserve the underlying PAM stack. The waiter never grants authentication.

The waiter, installer and hide checks share PAM-shape analysis. Four recognized key/fingerprint shapes precede `pam_unix`. Unknown shapes refuse hiding or editing.

Authentication order and PIN-on changes use the apply helper; PIN-off has separate `auth_admin` authorization.

User releases and root PAM artifacts have separate installers. Installed shell plugins remain user-writable copies. Root-owned dialog distribution and its proposed package hook are separate unfinished work.

## Discovery avoids opening the security key

Discovery reads sysfs, process and lock state. Repeated silent password fallback triggers replug advice; it does not prove the applet is wedged. The manual USB-reset action is restricted to a tested hub port and rechecks device identity, companion-port emptiness and idle FIDO users.

Physical voltage cutoff and recovery of an actively wedged applet remain unverified. The lock-screen key/PIN product, key-only retry policy, key-manager/PAM profiles and upstream reporting also remain separate tracks.

## Evidence

- Code: [queue](../../lib/turns.py), [SSH gate](../../lib/gate.py), [watchdog](../../lib/watchdog.py), [companion](../../lib/polkit_session.py), [PAM waiter](../../lib/pam_waiter.py), [PAM analysis](../../lib/pam_edit.py), [system installer](../../lib/system_apply.py), and [fallback recovery](../../lib/key_recovery.py).
- Tests: [turn lifecycle](../../tests/test_turns_v2.py), [companion](../../tests/test_polkit_session.py), [waiter](../../tests/test_pam_waiter.py), [PAM shapes](../../tests/test_pam_edit.py), [card wiring](../../tests/test_polkit_card_wiring.py), [ordering](../../tests/test_polkit_auth_order_wiring.py), and [recovery](../../tests/test_key_recovery.py).
- Historical designs: [C1](../superpowers/specs/2026-10-05-c1-ssh-turns-design.md), [C2](../superpowers/specs/2026-10-06-c2-key-busy-turns-design.md), and [fingerprint addendum](../superpowers/plans/2026-10-07-c2-fingerprint-addendum.md). Their unchecked task lists do not describe current source completion.
- Verified: 2026-11-07 through source and test inspection. The later precommit review ran the project gate and automated tests; its results are recorded in the [review report](../context/2026-11-07-documentation-review.md). No hardware probes or PAM changes ran during this migration.

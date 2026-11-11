---
kind: plan
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-11-07
---

# Authentication delivery roadmap

Complete acceptance of ordinary SSH remote root approval next. Main-to-Legion repeated requests, post-PIN cancellation and a following fresh approval passed in a surviving shell. Concurrent queue progression, disconnect, expiry, locked-seat behavior and the wider physical matrix remain open. Then finish broader recovery acceptance and remaining failure cases.

The [protocol architecture](../docs/architecture/remote-privilege.md), [UI architecture](../docs/architecture/authentication-ui.md) and [deployment architecture](../docs/architecture/remote-privilege-deployment.md) own completed behavior. The [current-state digest](../docs/context/current-state.md) is the short operational entry point. Older checkbox plans are evidence for their scope, not a competing priority list.

## What is built and installed

| Area | Current state | Remaining limit |
| --- | --- | --- |
| Local queue and Polkit integration | Shared turns, SSH gate, PAM waiter and companion are implemented. | Arbitrary FIDO clients do not automatically cooperate. |
| Shared authentication card | Polkit, SSH and remote root share short titles, keyboard controls and inline Details. | Confirm cached local UI reload and appearance on basement/Asus. |
| Delegated SSH signing | Implemented; main-to-Legion and delegated Legion-to-main demonstrations passed. | Complete its [physical runbook](ssh-seat-signing-live-validation.md). |
| Direct remote root | Four targets, three seats and twelve enrolled direct routes. Main is generation three; other installations retain generation two. Main approved Legion and basement `id -u` through the normal CLI before the repair. | Other physical seat/key/target combinations remain unverified. |
| Fresh requester startup | Missing lock directory now created safely on all four installations. | Boot and broader recovery acceptance remain open. |
| Root upgrade source | Historical source and bounded guest evidence exist. | Superseded as a delivery prerequisite. No new upgrader/reinstall tool. |

## 1. Complete ordinary SSH acceptance

The implemented flow is ordinary `ssh ntw@target`, a root request on that target, and approval on the enrolled source seat. Supported enrolled calls need no manual `privilege-seat open`. SSH authentication remains separate from root authorization.

The [implementation design](../docs/specs/2026-11-06-ordinary-ssh-root-approval-design.md) selects the enrolled source seat and opens approval only for a root request. The ordinary login shell stays outside the approval scope. The [implementation plan](../docs/plans/2026-11-06-ordinary-ssh-entry-implementation.md) tracks source and target work. Existing enrollment, broker, scope, inbox and command approval remain authoritative; no second authority service or installation framework is being added.

Done means a fresh ordinary SSH session can request an approved command through `pkexec-queued`. At the selected seat, it shows the correct target and invocation, then returns output and exit status to the original SSH caller. Test repeated requests, cancellation, expiry, disconnect and a locked seat. SSH reuse grants no root permission. After remote routing is selected, failure must not silently fall back to local authentication or another seat.

The reviewed executable/action policy still applies. Automatic session entry does not approve arbitrary root commands or widen that policy. Any needed policy extension must be explicit and separately reviewed.

Source `679c7a2` implements this path; `a754a36` fixes identity selection for the independent carrier when an ordinary SSH master already exists. The later repaired main and Legion versions are recorded in the [deployment architecture](../docs/architecture/remote-privilege-deployment.md#current-artifact-identity); basement and Asus retain the earlier release.

Ordinary SSH from main completed a laptop root `/usr/bin/true` request with exit zero and no manual route opening. The route closed and queue emptied. Automated integration and real software-key reverse-forwarding checks passed.

Post-PIN cancellation and a fresh approved request now pass on main-to-Legion with key 0407. Concurrent queue progression and the wider seat/key and failure matrix still need live acceptance. The existing blocking cold connection/key dialog lacks a cancellation handle and can continue to its timeout after disconnect. See the [candidate evidence](../docs/architecture/remote-privilege-deployment.md#ordinary-ssh-candidate).

The first November 7 tests exposed a missing-popup report and a native cancellation endpoint that closed after PIN consumption. Installed repairs now preserve cancellation through signing and propagate it to the target. They also repair maintenance recovery, independent seat/target generations and source-listener failure handling. The [acceptance record](../docs/proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) preserves both the uncertain earlier chronology and the later successful post-PIN cancellation. The [repair plan](../docs/plans/2026-11-07-post-pin-cancellation.md) keeps the untested cases explicit.

## 2. Finish the live machine and UI checks

First prove Asus as a target through the current installed CLI. Then prove physical root approval from Legion and from Asus with the key at that seat. Verify a fresh ordinary local password request on Legion. Confirm cached local Polkit/SSH UI reload and appearance on basement and Asus while their queues are idle and screens available.

Record seat, target, physical key, command, output, exit status and cancellation in a coverage table. Expand to key 0406 and remaining route combinations before claiming full physical acceptance. Keep delegated SSH and root tests separate.

Done means each claimed route has a real result and untested cells remain visible. Administrative root SSH, software-key guests and diagnostic wrappers do not substitute for normal user-path acceptance.

## 3. Make failures and queue behavior clear

Keep the missing-directory regression. Report the failing stage and request ID when available instead of reducing every failure to an unknown command outcome. Preserve confirmed nonexecution versus an unresolved result. Diagnostics must not expose passwords, PINs or secrets.

The safe stage/request-ID diagnostics for uncertain direct/inbox dispatch are committed in `02785aa` and installed on all four machines. Other CLI error paths retain their existing messages.

The two-request controller unit composition passes. Physical queue progression and the remaining failure cases below still need live acceptance.

Verify two queued requests: the first completes or cancels, then the second appears and can finish. Also test SSH authentication followed by root approval, expiry and stale requester cleanup. Basement's earlier failure occurred before queue entry; it does not prove queue advancement itself is fixed or broken.

Done means the user can tell whether a request is waiting, cancelled, expired, refused before execution, or awaiting status for a known request. Never replay an uncertain command automatically.

## 4. Close recovery and release acceptance

Freeze source and installed artifact identities. Exercise controller loss, original-requester loss, terminal/descendant cleanup, status from a replacement process, busy lifecycle refusal, concurrent requests and bounded crash/reboot recovery. Preserve committed jobs, original output, monotonic generations and durable outcomes.

Verify integrated rollback without counter resets or fabricated settlement. Run a complete native-tree gate on the final candidate alongside appropriate Python, JavaScript, shell and Qt checks. Keep the older five-guest direct proof and thirteen-case upgrade matrix tied to their frozen sources.

The recorded native source checkpoint passes the full native gate: formatting, strict build, all 199 clang-tidy translation units and 92 tests. The diagnostics checkpoint passes 4,440 Python tests with 171 skips, JavaScript, shell and eighteen Qt checks. The ordinary-SSH candidate passed 4,474 Python tests with 171 skips, JavaScript, shell and eighteen Qt checks; the carrier fix passed its scoped tests. These results do not establish recovery or complete physical acceptance. The rebuilt native validation fixes are not installed.

Done means checked-in source, packaged release and running versions agree, required live cases have results, and unresolved cases are excluded explicitly. A single successful root command does not close this stage.

## Separate product tracks

These do not block the next normal-SSH task:

- Complete delegated SSH physical cases in its [live runbook](ssh-seat-signing-live-validation.md), including lock, expiry, cancellation and rollback.
- Reconcile authentication profiles, two-key recovery and management in the [key-manager plan](key-manager.md), [key-only investigation](key-only-failures.md) and [PAM proposal](../docs/proposals/omarchy-pam-profiles.md).
- Build M4 after USB-first/PIN decisions and the key-helper scratch-LUKS proof. The [LUKS overview](luks.md) and [boot plan](../docs/superpowers/plans/2026-10-10-m4-boot-unlock.md) do not establish installed boot behavior.
- Verify upstream report and distribution status before treating drafts or root-owned-dialog proposals as delivered. See [pam-u2f](pam-u2f.md) and [lock asymmetry](upstream-lock-asymmetry.md).
- Keep caller reconnect purpose, herdr openers, monitoring and unattended reboot policy in their owning projects. Preserve unrelated dirty worktrees and reconcile overlapping authority proposals selectively.

## Evidence and scope

The [deployment architecture](../docs/architecture/remote-privilege-deployment.md) records exact releases, hashes, repairs and acceptance. The [checkpoint archive](../docs/_archive/context/2026-11-06-remote-privilege-state.md) preserves earlier guest evidence. The [previous roadmap](../docs/_archive/roadmap/2026-11-06-authentication-roadmap.md) preserves branch/worktree integration history and older evidence limits. The [decision log](../docs/context/decisions.md) records why upgrader/reinstall tooling left normal delivery.

This roadmap is delivery order, not a detailed implementation plan for ordinary SSH. This documentation update changes no authentication policy, service or live installation.

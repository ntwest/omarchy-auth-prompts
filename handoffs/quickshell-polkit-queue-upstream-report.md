---
kind: research
status: draft
last_verified: 2026-10-06
---

# Quickshell polkit agent loses overlapping requests: notes for an upstream report

**Unsent. Not paste-ready on purpose.** Quickshell's `CONTRIBUTING.md` (master, 2026-10) says
changes must be submitted by a human who fully understands them, and that **PR descriptions must
not be written by AI**: write the description in your own words. AI context may go in a spoiler
under your own reasoning. The PR template also asks whether you want to take part in review.
These are the technical facts to write it from.

## Summary

`PolkitAgentImpl::initiateAuthentication` (`src/services/polkit/agentimpl.cpp`) activates a new
request when `queuedRequests.size() == 1`. `activateAuthenticationRequest` pops the request it
activates, so while a flow is active the queue is empty, and a second request makes the size 1
and is activated at once. Present in v0.3.1 and in master at `11ca60b` (2026-10).

## Sequence (two overlapping requests A, then B)

1. A arrives: queue `[A]`, size 1, so A is activated and popped. `bActiveFlow = A`.
2. B arrives while A is still running: queue `[B]`, size 1, so B is activated. `bActiveFlow = B`.
   A's `AuthFlow` is orphaned. Its PAM session keeps running with no dialog bound to it, and its
   `isCompletedChanged` is still connected to `finishAuthenticationRequest`.
3. A completes (password, key touch or timeout). `finishAuthenticationRequest` runs for A's signal
   but acts on `bActiveFlow`, which is B, and `deleteLater`s it (on master, after disconnecting
   it; v0.3.1 does not disconnect). B's polkit request is never answered, and its `pkexec` waits
   forever (polkitd's call to the agent has no timeout).

If B is answered first instead (the user sees B's dialog), A is the one that hangs: its flow is
never deleted or cancelled, and its PAM helper keeps running until the shell restarts.

Side effects seen on this machine:

- With `pam_u2f`, the hidden flow A can be waiting for a key touch at the same time, so a touch
  meant for B's dialog can approve A.
- Cancelling the orphaned request logs `the cancelled request was not found in the queue.`

## Reproduction

With a Quickshell `PolkitAgent` registered as the session's agent (for example
`src/services/polkit/test/manual/agent.qml`):

```sh
pkexec /usr/bin/true & sleep 2; pkexec /usr/bin/true & wait
```

Wait until both commands have started before answering anything (a quick key touch can finish
the first request before the second arrives, and then nothing overlaps). Before the fix: one
`pkexec` never returns, and the agent is left with an orphaned flow until the shell restarts.
After the fix: the second dialog appears once the first one is done, and both exit 0.
Script: `handoffs/quickshell-polkit-repro/two-overlapping-pkexec.sh`.

## The patch

Branch `polkit-queue-fix` in `/mnt/work/projects/quickshell`, commit
`service/polkit: don't activate a request while another is active`, on master. It is one file and
four changes:

1. Activate only when no flow is active, not when the queue size is 1: the check moves into
   `activateAuthenticationRequest`'s early return.
2. `finishAuthenticationRequest`: return unless `sender()` is the active flow. With (1) a stale
   flow can no longer exist, so this is a guard against the same class of bug, not the fix itself.
   The slot is only called through the `isCompletedChanged` connection, so `sender()` is always
   set.
3. `activateAuthenticationRequest`: when a request is cancelled for having no supported
   identities, activate the next queued one. Without this, once (1) gates activation on "no
   active flow", requests queued behind it would wait until some new request arrived.

4. `finishAuthenticationRequest`: queue the next activation on the event loop
   (`QMetaObject::invokeMethod(this, &PolkitAgentImpl::activateAuthenticationRequest,
   Qt::QueuedConnection)`), not directly. (1) is a guard at the top of
   `activateAuthenticationRequest` (`queuedRequests.empty() || bActiveFlow`), so every caller
   is covered and `initiateAuthentication` just calls it. Found in testing: activated
   directly, the next request emitted `authenticationRequestStarted` while `PolkitAgent.flow`
   still returned the finished flow, and `flowChanged` arrived only after. Cause (Qt 6.11
   `qproperty.h`): `QObjectBindableProperty` emits its change signal at once inside a property
   update group but defers dependent bindings to the group's end, and the finish slot runs inside
   the finished flow's group (`AuthFlow::completed`).
   A dialog that reads `flow` on `authenticationRequestStarted` showed the previous request's
   message over the next request's key prompt for ~0.6 s, until the next PAM message re-synced
   it, so a touch in that window approved a request other than the one named. Deferred, the
   order matches a fresh request (`isActive`/`flow` go null, then `isActiveChanged`,
   `flowChanged`, `authenticationRequestStarted` with the new flow), and A's reply to polkitd and
   its `authenticationSucceeded` are emitted before B starts.

`cancelAuthentication` needs no change: an active request cancels its flow, and a queued request
is removed from the queue. Once only one flow can be active, its "not found" branch is only
reached for requests polkit has already finished.

Points to decide before submitting: whether to keep (2) and (3) in this PR or send them
separately ("Changes must stand on their own as a unit"); a changelog line for `changelog/next.md`
under Bug Fixes, for example "Fixed polkit agent losing requests that arrive while another
request is in progress."

## Existing upstream work (checked 2026-10-06)

Issues and PRs live on the GitHub mirror (`quickshell-mirror/quickshell`); the forge's issue API
returns 404.

- **PR #800**, "services/polkit: refactor authentication request queueing" (MrAdityaAlok, opened
  2026-05-12, draft then ready; no reviews or comments; `mergeable: CONFLICTING` with master
  since `92cb890`). Same root fix as ours: activate on `!bActiveFlow` instead of `size() == 1`,
  and loop past requests with no supported identities. Differences from ours:
  - It still activates the next request synchronously inside `finishAuthenticationRequest`, so
    it has the stale-`flow` ordering we found live (dialog shows the previous request's header
    over the next request's key prompt for ~0.5 s).
  - No `sender()` guard; based on pre-`92cb890` code (no disconnect before `deleteLater`).
  - Adds a changelog line: "Fixed newer polkit requests overtaking currently active one."
- **Issue #1016**, "Polkit cancellation callback uses freed AuthRequest and crashes in
  `authentication_cancelled_cb`" (open, 2026-08-27, stock Omarchy, Quickshell 0.3.1; a second
  user reports three crashes, "one request completed while another became active"). The
  `GCancellable` handler is connected with the raw `AuthRequest*` and never disconnected. Our
  fix removes the orphaned-flow path that makes it reachable in practice (security review), but
  does not fix the dangling handler itself.
- Unrelated: PR #875 (register the agent with `XDG_SESSION_ID`), issue #1167 (pam_fprintd crash
  in Quickshell's PAM service, not polkit).

**Our fix for #1016** (separate, as upstream wants unrelated changes in separate PRs): branch
`polkit-cancel-uaf` in `/mnt/work/projects/quickshell`, one commit on master,
`service/polkit: disconnect request cancellation handlers on destroy`.

- A small `CancelConnection` member of `AuthRequest` owns the handler: `connect()` takes a
  reference on the cancellable (libpolkit-agent drops its own in `auth_data_free` when the task
  is returned, before a `deleteLater`'d request is deleted), and its destructor disconnects.
  `AuthRequest` stays an aggregate with designated initializers (`.cancelConnection = {}`); the
  class carries `Q_DISABLE_COPY_MOVE`, which upstream's `cppcoreguidelines-special-member-functions`
  needs. The handler itself is unchanged from master.
- The destructor uses `g_signal_handler_disconnect`, not `g_cancellable_disconnect`: a queued
  request is deleted inside its own handler, where `g_cancellable_disconnect` deadlocks (verified
  on GLib 2.88.3); `g_signal_handler_disconnect` is legal during the emission (verified), and
  `g_cancellable_disconnect`'s extra wait only matters for handlers on other threads. polkit
  delivers cancels on the main context (agent registered without `RUN_IN_THREAD`).
- Disconnecting at destruction (not when the task is returned) is what makes it fix #1016 on
  its own: the crashing request was deleted without ever being returned.
- Not fixed (pre-existing, out of scope): the `GTask` is never unreffed (leak per request); a
  cancellable already cancelled at connect runs the handler before the request is queued.
- Reviewed (correctness; security on Fable): no defects; #1016 closed standalone and combined.
  The security review's one finding (with an earlier `forget()` design the handler stayed
  connected to a freed request, reachable only if polkit reset the cancellable) led to the
  `g_signal_handler_disconnect` design above.
- Tested live (20:52 and 21:31 on earlier builds, 21:47 on 1.4, requests killed within 1 s): queued
  request cancelled by polkitd (pkexec killed) → "removing queued authentication request", no
  hang; active request cancelled → flow completed cancelled; no "not found" warnings. Compiles on
  master without warnings; clang-tidy 22 adds no findings over master's baseline (upstream's
  TIDYFOX plugin not available here).

Options for the user: comment on #800 with the ordering finding and a reproduction rather than
open a competing PR; or open ours referencing #800, explaining the deferral. Either way, #1016
can be linked as the crash the orphaned flows cause.

## How it was tested

- Upstream has no automated tests for the polkit service (only `test/manual/agent.qml`), so there
  is no regression test.
- Built from master `11ca60b` plus both commits as the local Arch package `quickshell
  0.3.1-1.4`, no compiler warnings from the polkit sources. (Runs before 20:50 below used a
  v0.3.1 backport build, `0.3.1-1.1`, with the polkit hunk of `92cb890`; same polkit code.)
- Runtime check on omarchy-main, 2026-10-06, with `pam_u2f` (YubiKey touch) and the repro script:
  - **0.3.1-1:** FAIL. A started 14:50:45 and B at 14:50:47 (B took the dialog). The user's
    touch for the visible dialog at 14:50:49.8 approved **A**, the hidden request (helper 24
    succeeded; A's `pkexec` ran). B's dialog went away; its helper 25 then waited on the key
    with no dialog until 14:51:19.7 and failed (`pam_unix ... conversation failed`). B's `pkexec`
    never returned and was killed by `timeout` at 14:53:47, when the shell logged
    `the cancelled request was not found in the queue.` A exit 0, B exit 124.
  - **0.3.1-1.1, first build** (changes 1-3): PASS on exit codes (14:54), but with FIRST
    approved by password the dialog showed SECOND's key prompt under FIRST's header for ~0.5 s
    (screenshots at ~10 fps, 15:00:46.47-46.90). Temporary QML logging showed `beginFlow`
    reading `flow` = FIRST, then `flowChanged` to SECOND 1 ms later.
  - **0.3.1-1.1, rebuilt with change 4** (15:05): PASS. QML log order: FIRST → null → SECOND
    before `beginFlow`. Screenshots: FIRST's "Checking...", then SECOND's header, then the key
    under SECOND's header.
  - **0.3.1-1.1, guard folded into `activateAuthenticationRequest`** (20:43; refactor, no
    behaviour change intended): timeout path on the intermediate build (15:22) and the touch path
    on this one (20:44:38): FIRST's key, FIRST fading, SECOND's header at .47, SECOND's key at
    .91; both exit 0.
  - **0.3.1-1.3 / 1.4, master `11ca60b` + both commits** (21:31; 1.4 at 21:47 for the cancel paths): two requests killed (queued, then
    active) with no hang; two approved in turn: FIRST's key to 55.76, fade at 55.87, SECOND's
    header at 55.99, SECOND's key at 56.45; both exit 0.
- Formatting: upstream CI runs `clang-format -Werror --dry-run` from the nix dev shell, i.e.
  clang-format 21.1.7 (nixpkgs `ffbc9f8` in `flake.lock`). With 21.1.7 every `src/` file on
  master is unchanged, and so are the patched files. (clang-format 22 reflows unrelated lines.)

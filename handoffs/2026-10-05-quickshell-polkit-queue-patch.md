# Handoff: patch Quickshell's polkit agent to queue requests (local only)

For a separate coding agent. Written 2026-10-05 on omarchy-main.

## HARD LIMITS (read first)

- **Nothing goes upstream.** No pull request, issue, comment, email, Matrix/Discord/IRC message,
  or push to any remote you do not own. Draft the upstream report into this repo; the user
  decides if and when it is sent.
- **Do not install anything** (no `pacman -U`, no `makepkg -i`, no replacing `/usr/bin/quickshell`).
  Build the package; the user installs it.
- **Do not run `pkexec`, `sudo`, or `omarchy-restart-shell`** without the user present and
  agreeing. The polkit agent lives in the running shell; restarting it with a request pending
  loses the request. Read `skills/security-keys/SKILL.md` before any test that authenticates,
  and never run a libfido2 tool (`ykman`, `fido2-*`, `ssh` with a security key) while a `pkexec`
  may be waiting.
- No dev container.

## The bug

Quickshell **0.3.1** (Arch `extra`, `quickshell 0.3.1-1`, upstream
<https://git.outfoxxed.me/quickshell/quickshell>, GitHub mirror `quickshell-mirror/quickshell`),
`src/services/polkit/agentimpl.cpp`:

```cpp
void PolkitAgentImpl::initiateAuthentication(AuthRequest* request) {
	this->queuedRequests.emplace_back(request);
	if (this->queuedRequests.size() == 1) {
		this->activateAuthenticationRequest();
	}
}

void PolkitAgentImpl::activateAuthenticationRequest() {
	if (this->queuedRequests.empty()) return;
	AuthRequest* req = this->queuedRequests.front();
	this->queuedRequests.pop_front();              // <-- queue is now empty while the flow is live
	...
	this->bActiveFlow = new AuthFlow(req, std::move(identities));
	QObject::connect(this->bActiveFlow.value(), &AuthFlow::isCompletedChanged,
	                 this, &PolkitAgentImpl::finishAuthenticationRequest);
	emit this->qmlAgent->authenticationRequestStarted();
}

void PolkitAgentImpl::finishAuthenticationRequest() {
	if (!this->bActiveFlow.value()) return;
	QObject::disconnect(this->bActiveFlow.value(), nullptr, this, nullptr);
	this->bActiveFlow.value()->deleteLater();      // <-- deletes whatever is active NOW
	this->bActiveFlow = nullptr;
	if (!this->queuedRequests.empty()) this->activateAuthenticationRequest();
}
```

Sequence with two overlapping requests A then B:

1. A arrives: queue `[A]`, size 1 → activate; pop → queue `[]`; `bActiveFlow = A`.
2. B arrives while A is live: queue `[B]`, size 1 → activate at once; `bActiveFlow = B`. A's flow
   object is orphaned but its PAM session keeps running, with no dialog bound to it (the dialog
   follows `polkitAgent.flow`, now B). A's `isCompletedChanged` is still connected.
3. A completes (touch, password, timeout): `finishAuthenticationRequest` runs **for A's signal**
   but disconnects and `deleteLater`s `bActiveFlow`, which is **B**. B's request is never answered:
   its `pkexec` hangs (polkitd's agent call uses no timeout).

Also: while A runs hidden, its `pam_u2f` may be waiting for a touch; a touch meant for B's dialog
can approve A. And `cancelAuthentication` for a request no longer in the queue logs
`the cancelled request was not found in the queue.` (seen in the user's journal, 2026-10-03
15:28:41, omarchy-shell).

Related ordering (fine, but keep it): in `AuthFlow::completed(true)` (`flow.cpp`) `bIsCompleted`
is set, which triggers `finishAuthenticationRequest`, **before** `mRequest->complete()` replies to
polkitd. Our `pkexec-queued` relies on the flow being finished by the time `pkexec` returns.

## Second anomaly, seen once (2026-10-05 08:39), not reproduced

Two `pkexec-queued` requests, both cancelled with Escape (A, then B 2 s later), no deliberate touch.
Helpers from the shell's agent (pid 11593): #6 = A (08:39:13.9, ended 08:39:24 after A's cancel),
#7 = B (08:39:22.7; took the key when #6 let go; reported **success** at 08:39:35.5 (the user thinks they touched the key then) → polkitd
`No session for cookie`; exit 1), then **#8**: a third `polkit-agent-helper@8-…-11593_…`
instance with no visible dialog, holding the key ~08:39:36–08:40:06 and ending in `pam_unix
conversation failed`. `AuthFlow::cancelAuthenticationRequest` sets `bIsCancelled` before
`currentSession->cancel()`, and `completed(false)` only calls `setupSession()` when not cancelled,
so neither cancelled flow should restart. Unexplained. A rerun at 08:42 (Escape A, wait 5 s, B
approved) did not show it. Investigate with `QT_LOGGING_RULES="quickshell.service.polkit*.debug=true"`
on the shell (the user restarts it), and check whether the helper #7 success path (a late touch
on a cancelled flow) can re-enter `setupSession()`.

## The task

1. Clone upstream into `/mnt/workspace/workspaces/quickshell` (check the 0.3.1 tag and `master`;
   the bug is present in both per the 2026-10-05 review; re-confirm on current `master`).
2. Fix:
   - `initiateAuthentication`: enqueue; activate only when **no flow is active**
     (`!this->bActiveFlow.value()`), not on `size() == 1`.
   - `finishAuthenticationRequest`: act on the flow that **emitted** the signal (`sender()` or a
     captured pointer in the connection lambda), never blindly on `bActiveFlow`; only clear
     `bActiveFlow` / activate the next if the finished flow is the active one.
   - `cancelAuthentication`: unchanged logic should then be correct (active → cancel flow;
     queued → remove); confirm.
   - Keep the commit minimal and in upstream's style.
3. Test. If upstream has a test harness for the polkit service, add a regression test (two
   requests, first completes, second must still be pending and then become active). If not,
   write the reproduction as a script in this repo (`handoffs/quickshell-polkit-repro/`) that the
   user runs with you: two overlapping `pkexec /usr/bin/true` (plain `pkexec`, deliberately not
   `pkexec-queued`), expected before: one hangs; after: both prompt in turn and both exit 0.
4. Build a local Arch package: take Arch's packaging (`pkgctl repo clone --protocol=https
   quickshell`, or the GitLab `archlinux/packaging/packages/quickshell` repo), add the patch,
   bump `pkgrel` to `1.1` so the next official release replaces it. `makepkg` only; leave the
   `.pkg.tar.zst` in the workspace and tell the user the path and how to install and roll back
   (`pacman -U` the official `0.3.1-1` from the cache).
5. Draft `handoffs/quickshell-polkit-queue-upstream-report.md`: summary, the sequence above,
   reproduction, the patch, and how it was tested. **Unsent.**

## Context

- The user's dialog is a clone of Omarchy's `omarchy.polkit` plugin: `polkit-dialog/` here,
  installed at `~/.config/omarchy/plugins/ntw.polkit/`. It binds to `polkitAgent.flow` and
  `polkitAgent.isActive`; the fix should not need dialog changes.
- Workaround in place: `bin/pkexec-queued` serialises our own callers (lock held for the
  authentication only). D-Bus polkit clients (udisks, systemctl, GUI apps) can still overlap.
- Bigger picture and the other findings: `docs/superpowers/specs/2026-10-05-auth-prompt-queue-review.md`.

## Done means

- Patch on a branch in `/mnt/workspace/workspaces/quickshell`, builds clean.
- Regression test or reproduction script.
- Built package plus install and rollback instructions for the user.
- Unsent upstream report draft in this repo.
- A short note appended here: what was done, what was verified, what was not.

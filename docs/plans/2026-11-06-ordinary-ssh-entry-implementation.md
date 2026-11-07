---
kind: plan
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-11-06
---

# Ordinary SSH root approval implementation plan

> **For agentic workers:** Use superpowers:subagent-driven-development. Steps use checkbox syntax. The controller owns integration and one combined review.

**Goal:** Use ordinary SSH and per-command root approval without manually opening a route or shortening the login shell's lifetime.

**Architecture:** A user-side SSH launcher supplies a private reverse control socket. The target creates a transient existing approval scope only around `pkexec-queued`. Existing root enrollment, broker, PIF, and hardware signature remain authoritative.

**Tech Stack:** System Python 3.14+, standard library Unix sockets, OpenSSH and existing native broker.

**Spec:** [Ordinary SSH design](../specs/2026-11-06-ordinary-ssh-root-approval-design.md). The on-demand default is an engineering choice under the owner's approved roadmap. The owner may still steer this optional choice.

## Global Constraints

- No new root protocol, authority, keys, policy grants, upgrader or reinstall tool.
- Never enumerate or read `privilege/native/build/`. Search individually named source files only.
- Preserve normal SSH stdout, stderr, lifetime, and supported argument semantics. Private checked passengers keep forwarding disabled.
- A hint nominates a route. Existing root enrollment and native checks supply authority. Once a request selects remote handling, failures never reach local Polkit.
- Preserve existing local authentication when no hint selects remote handling. Do not claim a mandatory policy for every SSH descendant.
- Unknown outcomes are never replayed. Close only owned routes after valid completion; unresolved work keeps existing bounded cleanup/status behavior.
- Workers do not stage, commit, install, run the full suite, or launch reviewers. The controller runs integration checks and a combined review.

## Review Focus

- Malformed, removed, stale or substituted session hints and endpoints.
- Terminal callers with stderr redirection and closed root-command stdin.
- Parallel SSH sessions sharing a route, plus unrelated targets.
- Carrier/control disconnect before submission, during approval and after commitment.
- Known nonzero results, incomplete output and native status disagreement at release.

## Task 1: Source launcher, shared wire and source coordination

**Own:** `lib/privilege_ssh_session.py`, `lib/privilege_ssh_client.py`, `tests/test_privilege_ssh_session.py`, `tests/test_privilege_ssh_client.py`.

**Interfaces:** The shared module defines `SessionHint(seat, target, key_label, generation, route_id, session_nonce, control_socket)`. Its route ID is 16 nonzero bytes, nonce is 32 nonzero bytes, and generation is positive. `encode_hint(hint) -> str` and `decode_hint(text) -> SessionHint` use strict bounded encoding.

`CompletionObservation(attempt_nonce, request_id, kind, code, output_complete)` uses a 16-byte attempt nonce, an optional 16-byte root ID, fixed kinds `unknown/not_submitted/not_started/exited/signaled`, and no program text. `ControlClient(hint).acquire(attempt_nonce)` opens one bounded session and validates ready bindings. `.finish(observation)` reports completion; `.close()` only closes its owned control transport. Source coordination uses the same records, existing paired route APIs, and independently verified native status for terminal release.

- [ ] Add failing codec, peer/path, ownership, no-adoption, disconnect and argument tests.
- [x] Implement bounded control frames and private source listener with fixed public selectors. No commands or credentials enter that control channel.
- [x] Implement supported ordinary SSH forms, private reverse forwarding, target login-helper framing, preserved terminal behavior and owned cleanup. Unsupported forms pass to `/usr/bin/ssh` unchanged.
- [x] Run project gate and scoped tests. Freeze interface and bytes for target integration.

## Task 2: Target login and per-request entry

**Own:** `lib/privilege_ssh_entry.py`, `tests/test_privilege_ssh_entry.py`, and the minimal optional I/O observer seam in `lib/privilege_interactive_runtime.py` with its tests.

**Consumes:** Task 1 interfaces. Public entry points are `main(argv) -> int`, `classify_wrapper_entry() -> Literal[local, remote, ssh, refuse]`, and `run_ssh_root(argv) -> int`. Main supports fixed login and queued-child modes. Selectors are bounded records, not shell code. The controller supplies thin launchers and the Bash dispatch branch.

- [ ] Add failing tests for hinted/unhinted classification, rejection without local fallback, PIPES, redirection, transient scope lifetime and fixed completion metadata.
- [x] Validate root enrollment and socket/session bindings. Keep the normal shell outside the scope; select the target's actual passwd shell and preserve ordinary command-operand shell semantics.
- [x] Run a fixed helper inside existing target-local `enter()` with `/dev/null` stdin and separate stdout/stderr. Report typed queued outcome through a private local endpoint, never program streams.
- [x] Observe the existing proxy's actual completion/drain before sending release metadata. Keep native status authoritative and uncertain work unresolved.
- [x] Run project gate and scoped tests, then freeze.

## Task 3: Wrapper and packaging integration

**Controller owns:** `bin/privilege-ssh`, `bin/privilege-ssh-entry`, `bin/pkexec-queued`, `install.py`, `lib/privilege_install.py`, packaging tests and wrapper tests.

- [x] Add thin launchers and the `ssh`/`privilege-ssh-entry` user launchers with existing installer backup/rollback behavior.
- [x] Add the `ssh` classification branch before local Polkit. Preserve test isolation, original remote dispatch and unchanged no-hint local behavior.
- [x] Register every new user module/launcher in the production catalogue. Prove isolated candidate imports.
- [x] Run full Python/JS/shell/Qt integration serially after scoped work. Run one combined implementation review and fix findings.

## Task 4: Acceptance and release

- [x] Exercise real reverse Unix forwarding with disposable software SSH credentials where available; no hardware probes or host-root changes in fixture tests.
- [x] Package an immutable release from the committed source, retaining native SEAT and unrelated artifacts.
- [ ] On available screens, test actual normal SSH elevation, two separate requests, cancellation and return to a still-running ordinary shell.
- [ ] Complete missing Asus target and Legion/Asus approval-seat/key cases. Record untested cells honestly.
- [x] Update architecture and context with source, artifact and runtime evidence. Keep broader crash/reboot and rollback acceptance separate until tested.

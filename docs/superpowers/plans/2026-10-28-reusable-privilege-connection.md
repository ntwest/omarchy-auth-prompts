---
kind: plan
status: active
last_verified: 2026-10-28
---

# Reusable privilege SSH connection implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Authenticate one checked SSH connection as ntw, reuse it across separately approved commands, and expose connect, status and disconnect controls.

**Architecture:** Retain only the existing private SSH transport in a bounded per-user runtime record. Recheck its enrolled host, selected key, boot, process identity, private files and socket before reuse. Each command still opens its own finite root broker routes, obtains a fresh signature and closes its routes.

**Tech Stack:** System Python 3.14+, standard library, existing OpenSSH control master and pidfd deadline reaper, pytest, Ruff and basedpyright.

**Spec:** [Remote privilege approval design](../../../plans/remote-privilege-approval-design.md), plus the owner's request to keep a standard-user SSH connection open across pkexec requests. The owner chose the checked, dedicated connection approach and requested implementation.

## Global Constraints

- Connection lifetime defaults to 3600 seconds and is explicitly bounded to 86400 seconds. Reuse never silently renews it.
- Ordinary user ntw, enrolled host and broker pins, selected key, no forwarding, no proxy fallback and no authentication in passengers remain unchanged.
- The direct test's per-command route lifetime remains 120 seconds. Native root policy and native binaries do not change.
- A cached connection with insufficient remaining lifetime refuses clearly rather than extending its deadline. Missing or expired connections need a separately announced SSH login.
- Status may run a no-authentication SSH control check, but never opens a master or prompts. Disconnect signals only the verified owned master and does not claim to undo a committed command.
- Runtime records use a private directory, exclusive bounded locks, bounded strict JSON, atomic writes and boot/process/socket identity checks. Unsafe records refuse before authentication.
- Normal disconnect and expired-connection replacement reclaim only dead manager-owned runtime trees whose directory, files and socket match captured identities. Unknown or changed entries remain untouched and cause a clear refusal.
- Use the existing isolated worktree. Preserve the pre-existing untracked native build directory. Install only through install.py after gates, review and commit.

## Review Focus

- Concurrent connect requests must not create overlapping hardware prompts or duplicate masters; test an already-held session lock.
- PID reuse, changed sockets or enrollment changes must not reuse or terminate another process; test each identity mismatch.
- Expiry after opening and restart of the CLI must preserve the original deadline; test with a controlled clock and two manager instances.
- Losing the master between validation and a passenger must refuse without cold fallback; retain existing transport tests and add manager coverage.
- Two successive commands must share only SSH, with distinct approvals and root routes; verify this in fixtures and the live direct true test.

## Task 1: Retain and validate the finite SSH connection

**Files:** `lib/privilege_connection.py`, `lib/privilege_master_provider.py`, `lib/privilege_ssh.py`, and their focused tests.

**Interfaces:**
- `PrivateMasterProvider.open_connection(*, plan: PrivateRoutePlan, lifetime_seconds: int) -> PrivilegeSshLease` opens an explicitly bounded transport up to 86400 seconds. Its startup context has a short admission deadline separate from session expiry.
- `PrivateMasterProvider.close_connection(*, plan: PrivateRoutePlan, lease: PrivilegeSshLease) -> None` stops only the still-bound owned connection; ordinary `ensure` and `verify` remain compatible.
- `ConnectionStatus` has `state` (`connected`, `disconnected`, `expired`, `unavailable`), `remaining_seconds: int`, `lease: PrivilegeSshLease | None`, and `reason: str | None`.
- `ManagedMasterProvider(*, selected_route: SelectedRoute, askpass: str, ...)` exposes `connect(*, lifetime_seconds: int = 3600) -> ConnectionStatus`, `status() -> ConnectionStatus`, `disconnect() -> ConnectionStatus`, and the existing `ensure`/`verify` provider interface.
- Production runtime uses `settings.runtime_dir()`; dependencies for clocks, storage, inspection and the underlying provider are injectable for tests.

- [x] Write and observe failing tests for cross-process reuse, expiry, enrollment/identity mismatch, private-file validation, unsafe records, concurrent connection attempts, exact disconnect and repeated-cycle cleanup with changed-leftover refusal.
- [x] Implement the smallest registry and provider changes that satisfy those tests. Retain root broker authorization per command.
- [x] Run focused tests, Ruff and basedpyright. Do not run the full suite from a worker or touch hardware.

## Task 2: Expose controls and reuse the connection in the working command path

**Files:** `bin/privilege-connection`, `lib/privilege_connection_cli.py`, `lib/privilege_test_remote.py`, `install.py`, `pyproject.toml`, and matching CLI, direct-test and installer tests.

**Interfaces:**
- `privilege-connection connect --on laptop --key 0407 [--ttl 1h]` explicitly connects or reports the existing expiry without renewal.
- `privilege-connection status --on laptop --key 0407 [--json]` shows connection state, ordinary user, key and remaining lifetime without a prompt.
- `privilege-connection disconnect --on laptop --key 0407` closes only this checked SSH connection.
- Human output names the host, user, selected key and expiry. It does not show internal job IDs. JSON may include the bound master identity for diagnostics.
- The direct remote launcher uses `ManagedMasterProvider` by default. It continues to obtain a distinct request ID and hardware approval for each invocation.

- [x] Write and observe failing parser, status, disconnect, installer inclusion and two-invocation reuse tests.
- [x] Implement the CLI and integration without activating unfinished normal-wrapper dispatch.
- [x] Add concise usage documentation and a link to this plan. Run focused tests and the project Python gate.

## Task 3: Verify, review and install the complete feature

- [ ] Run one full `make test` from the controller and the final `make gate`.
- [ ] Obtain independent Python review of the complete feature. Fix material findings, rerun the affected gate and request focused rechecks.
- [ ] Commit the reviewed source and install the user release through `install.py install --session-env --ssh-config --no-restart`.
- [ ] Announce and open one connection, record its checked master identity, then run two separately approved true requests. Require the same master, distinct request IDs, signed and root-confirmed EXITED 0 results, and empty broker route lists after each.
- [ ] Disconnect explicitly; verify no checked master remains and status does not authenticate. Record the installed state and update the scoped handoff.

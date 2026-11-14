---
kind: plan
status: active
owner: ntw
created: 2026-11-13
last_verified: 2026-11-13
---

# Unified SSH Touch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Preserve ordinary touch-only SSH login and connection reuse while carrying remote root approval over that connection.

**Architecture:** The SSH launcher borrows the configured ordinary control master and adds one session-specific reverse forwarding. A transport provider checks that connection without authenticating or reconnecting. Existing broker routes and signed root authorization remain independent of the SSH login credential.

**Tech Stack:** System OpenSSH, C++23, Python standard library, existing Bash desktop helper and pytest.

**Spec:** [Unified SSH design](../specs/2026-11-13-unified-ssh-touch-design.md).

## Global Constraints

- Use the configured login identity. Do not force the enrolled root signing identity into SSH login.
- Preserve ordinary persistent masters. Cancel only the forwarding created for this session.
- Root invocation must never reconnect or authenticate SSH.
- Preserve root enrollment, command binding, hardware approval, expiry, target signatures and verified outcomes.
- Preserve unrelated work and installed rollback releases. Serialize live hardware-key and root-approval checks.

## Review Focus

- Existing and newly created persistent masters must both support approval without a second authentication.
- Lost or replaced master sockets must refuse approval without reconnecting.
- Concurrent sessions must cancel only their own unique forwarding.
- Root cancellation and uncertain outcomes must not replay commands or close unrelated routes.
- Shell and desktop entry paths must select the same integration without changing unrelated command lookup.

## Task 1: Borrow the ordinary connection

**Files:** `lib/privilege_ssh_client.py`, `lib/privilege_ssh.py`, a separate borrowed-provider module if needed, `privilege/native/seat_inbox_master_backend.cpp`, its header, `privilege/native/seat_inbox_master_verifier.hpp`, and corresponding Python and native tests.

**Interfaces:** The client resolves ordinary SSH hostname, port and control path. A borrowed connection carries the checked control socket and process lifetime. It exposes the existing no-auth passenger operations without claiming exclusive ownership of the ordinary master.

- [x] Add failing tests for configured identity selection, existing-master reuse, cold persistent login, exact forwarding cancellation and master replacement. Include a crashed login whose persistent master survives, and recover only that session's forwarding.
- [x] Run the new tests and confirm the existing implementation fails them.
- [x] Replace forced enrollment identity and disabled sharing with normal configuration. Add and cancel the unique reverse forwarding with OpenSSH control operations.
- [x] Bind a borrowed transport to checked runtime witnesses. Refuse missing, changed or expired transports without authentication fallback.
- [x] Write version-two records with `transport:"borrowed"` and absolute `borrowed_control`. Keep version-one parsing and verification unchanged. Add native checks for non-writable path parents, private socket permissions, matching socket device/inode, kernel peer user, installed SSH executable, process start identity and fixed no-authentication control check. Bind the live master descriptor to the unique listening socket in the kernel table, including inherited listeners after a fork.
- [x] Test malformed borrowed records, socket replacement, non-SSH peers and expired records. Run the full native format, strict build, clang-tidy and test gate before commit.
- [x] Run scoped tests and a local software-key OpenSSH test proving reuse and forwarding cleanup.

## Task 2: Use the borrowed connection throughout root approval

**Files:** `lib/privilege_cli_runtime.py`, `lib/privilege_status_runtime.py`, `lib/privilege_ssh_client.py`, and their corresponding tests.

**Interfaces:** Inject the borrowed provider into the source coordinator's runtime and status resolver. Default CLI callers retain their existing private connection behavior.

- [x] Add failing tests proving open, close and completion verification use the borrowed transport and cannot cold-authenticate. Prove that missing or invalid root signed authorization refuses execution despite successful SSH login.
- [x] Inject the provider into all ordinary-session lifecycle and status operations.
- [x] Preserve broker pin checks, selected root signing identity and signed outcome verification. Refuse changed targets and uncertain outcomes.
- [x] Run the scoped tests, `make gate` and `make test`. Obtain a focused transport review and fix accepted findings.

## Task 3: Select the integration from the desktop and shell

**Files:** The configuration repository's `ssh/desktop-ssh`, plus the smallest managed shell selection change justified by inspection.

**Interfaces:** Desktop SSH selects the executable installed user launcher when present, otherwise system SSH. Interactive selection must preserve Omarchy reconnect handling.

- [x] Change the desktop helper and verify executable selection, fallback, argument boundaries and exit status with a fake systemd runner.
- [x] Verify ordinary interactive `ssh` resolves the integration. Correct managed selection without changing unrelated command lookup.
- [x] Run Bash syntax, formatting and ShellCheck gates for changed scripts.
- [x] Run `make gate` and `make test` again after integration changes. Review the final changes, commit explicit paths, stage an inactive release and verify its manifest before activation.
- [ ] Complete live login and root-approval checks only with no pending authentication. Retain the previous release and report exactly which machine paths were tested.

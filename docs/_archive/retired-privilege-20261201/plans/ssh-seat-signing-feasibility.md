---
kind: research
status: retired
last_verified: 2026-11-02
---

# A small OpenSSH hook can carry verified signing context

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

The private proof is feasible: a narrow agent patch preserves verified requester and destination context through confirmation, PIN and touch. It also refuses a signature after its deadline. This establishes the integration approach, not a usable or installed remote-login feature.

This is the retained historical feasibility report. The phase and subsequent production/reuse plans are complete; their durable behavior now lives in the [architecture](../docs/_archive/retired-privilege-20261201/architecture/seat-signing.md). The exact source pins, measured counts, and deferred findings below describe this experiment, not current product readiness. The [approved design](ssh-seat-signing-design.md) remains the requirements authority.

## Source and patch scope

The proof uses OpenSSH portable 10.6p1. The installed Arch package reports `10.6p1-2`. Arch's inspected packaging preparation changes default configuration and extracts licenses; it does not patch the agent's C code.

| Source fact | Value |
|---|---|
| Upstream tag | `V_10_6_P1` |
| Resolved upstream commit | `a8c72b842423f0774f542d3c2197247c3dd28d74` |
| Release archive SHA256 | `a9dc9565dffe8640f64d863cd29a32bc4a3dbdec0566a7fc44c5d6ee767d5f39` |
| Extracted source tree digest | `47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e` |
| Verified release-signing fingerprint | `7168B983815A5EEF59A4ADFD2A3F414E736060BA` |
| Agent patch | 187 added and 4 removed lines in `ssh-agent.c` |
| Separate test-provider patch | 13 added lines in upstream `regress/misc/sk-dummy/sk-dummy.c` |

The archive and release key came from the OpenBSD distribution server over HTTPS. GPG verified the archive signature. The signer fingerprint also matches the inspected Arch PKGBUILD. This verification uses the published fingerprint; it does not claim a pre-existing personal web of trust.

The agent patch adds local context and bounded callback helpers, modifies `process_sign_request2`, and adds foreground-only hook setup in `main`. It leaves upstream session parsing, host-key verification, destination restriction checks and SSH transport unchanged. The private agent requires the local hook and refuses unconstrained keys, root, missing bindings and chains other than one forwarded hop plus the destination.

The callback carries host-key fingerprints and the signed authentication username. It carries no PIN. Each request gets a fresh random ID, and each event carries the agent PID/start identity and its random instance token. The future launcher must map fingerprints to pinned machine names and its submitted job. The current fake UI only proves the context is available; it does not display the owner's final dialogs.

## Reproduce the isolated proof

Download `openssh-10.6p1.tar.gz`, its `.asc` signature and `OpenSSH/RELEASE_KEY.asc` from `https://cdn.openbsd.org/pub/OpenBSD/`. Verify the signature with the fingerprint above in a private GPG home. Extract the archive to `.seat-agent-build/upstream/openssh-10.6p1` inside this worktree.

Run these commands from the worktree:

```sh
make test-seat-agent
make gate
make test
```

The builder verifies the extracted tree digest, copies it under `.seat-agent-build/agent`, applies the two reviewable patches and builds the private agent, key-generation helper, signing helper and dummy provider. It never calls `make install`. Its options are `--without-pam --without-libedit --without-security-key-builtin`; the built helper cannot use built-in FIDO hardware support.

A changed build recipe requires a fresh output directory. Preserve an old build under another name before rebuilding; never delete another agent's worktree artifacts. Downloaded sources and binaries are ignored by Git. The source lock and patches are committed inputs.

## Tests and measured limits

The explicit proof target passes 27 tests with no skips. The normal repo suite passes 976 Python tests and skips 25 opt-in compiled-agent cases; those cases run through the explicit proof target. Its JavaScript model and shell tests also pass. Ruff and basedpyright pass with zero errors or warnings.

The tests establish these behaviors:

- A real S → R → D forwarded-agent connection supplies ordered, verified host bindings. The return-to-seat destination works in the disposable lab.
- Different concurrent destinations retain separate request IDs and immutable context through each request.
- Simulated security-key signing passes through confirmation, touch, PIN, touch and final admission. A wrong PIN does not contaminate the next request.
- Wrong users, root, missing bindings, unlisted hosts and an extra forwarded hop fail before the approval hook or key call, as applicable.
- Broken callbacks, wrong request IDs, oversized replies, timeouts, stale start times and mismatched PIDs prevent simulated key use.
- Agent death while approval is pending prevents signing.
- Expiry during confirmation, a delayed dummy-provider signing call, final approval and notifier cleanup prevents a returned signature. The delayed-final-reply and delayed-notifier tests failed before their agent-side deadline checks were added.
- Signature budgets remain consumed if the destination rejects authentication. Budget exhaustion prevents further simulated key calls.
- Wrong source digests and build outputs outside the worktree are rejected.

The dummy provider proves prompt sequencing and failure handling, not real FIDO verification. No YubiKey operation ran. No installed SSH/sshd configuration, existing agent, existing master connection or basement root restriction changed. The temporary SSH servers used explicit private configs, disposable keys and dedicated temporary forwarded-socket directories.

## Production decisions exposed by the proof

OpenSSH disables forwarding when `IdentityAgent none` removes the authentication socket, even if `ForwardAgent` names a separate socket. The proof uses a distinct disposable outer-login key with `IdentitiesOnly yes`. That does not prove separation when the same physical key authenticates both the outer and onward connections.

The next plan therefore tests a keyless temporary authentication agent for the forwarding connection. The client's direct identity file signs the outer login; a different, explicitly selected socket forwards the constrained job agent. The empty agent holds no credentials. If this separation fails, stop before real-key testing and revise the client profile.

The agent counts returned signatures, not successful logins. The launcher must explain that a failed login may consume its one-signature default budget. An explicit finite larger budget remains available. Expiry stays configurable per job, with a 600-second default and no automatic renewal.

The proof's callback protocol is local and synchronous. Production still needs bounded cleanup on every failure, prompt cancellation, seat-lock cancellation, auth-turn ownership, peer-checked askpass lookup, release packaging and version compatibility checks. Failure completion currently relies on the agent returning failure and clearing its local context; the supervisor does not receive a separate failure-completion event. The next phase must add that event before holding a shared queue turn across requests.

Maintaining the patch means rebasing it against OpenSSH updates, inspecting upstream signing-path changes and rerunning the proof. It is not a broad OpenSSH fork today. Do not silently run an old private agent after the installed OpenSSH version changes; require a reviewed compatibility update.

The two outstanding direct laptop logins and physical PIN/touch tests remain unexecuted. The owner must be at the laptop for those tests. Real file-transfer routing, desktop labels on both outer connections, lock behavior and installed rollback also remain unproven. The next phase covers them; this report does not authorize rollout.

## Deferred review findings

The wrong-user and root tests prove end-to-end rejection before approval or simulated key access. They do not isolate the agent's username guard: sshd can reject the account or key before sending an agent signing request. A direct bound-request test remains part of production validation.

The proof's compact reply parser accepts some noncanonical decimal forms and an embedded-NUL suffix after a valid object. The callback is a private local channel owned by the supervisor, so this does not establish a remote signing bypass. It does mean malformed-frame rejection is incomplete. Full-frame canonical validation is required before production; the current proof must not be installed as the feature.

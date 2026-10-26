---
kind: archive
status: retired
created_at: "2026-10-25T10:48:39Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "3c53d6e9fb45ae9ea589a31121773a3969100796"
handoff_reason: "user_requested"
host: "codex"
created: "2026-10-25"
last_verified: "2026-10-26"
---

> **Retired — superseded by `docs/handoff/2026-10-26-194454-remote-privilege-approval.md`.**


# Remote privilege approval: paused before production signing

The approved remote pkexec feature is still inactive. The owner paused the goal and asked for this handoff. Resume implementation only after the owner resumes it. The next useful work is to connect the root-owned seat popup to one native PAP2 signature and then to the command path.

## Agent Index

- Goal: Finish the approved remote privilege approval feature as reviewed, tested, inactive artifacts.
- State: Goal paused; source branch at `3c53d6e`; no live rollout.
- Next: Build the root-owned approval signing path, then the seat and command composition.
- Safety: No live SSH, polkit, root configuration, or physical YubiKey use before separate rollout approval.

## Goal

Approve a root command on main, laptop, or basement with one labelled PIN and touch on the owner's current machine. Either existing key, 0406 or 0407, must work at either seat. Support laptop approval of a main request onward to basement. Keep stock pkexec and polkit, preserve local authentication, and never fall back from a failed remote scope to local authentication. The approved design and implementation plan are the authorities; the plan's checkboxes are stale and do not prove completion.

## Done

- The isolated worktree has typed root-broker routes, scoped relays, target exchanges, origin proofs, status records, seat admission, seat boot proofs, freshness observations, and their native or Python tests. These are source artifacts, not an installed feature.
- Commit `713932e` added the typed seat-signing client. `2825cae` serialized exchanges on the target SSH relay. `5bb9e30` kept freshness observations live through approval. `1461949` made the wrapper recheck current root authority before accepting remote scope classification.
- Commit `3c53d6e` added an injected route lifecycle client for `open`, `list`, and `close`. It checks the root broker before cold SSH, requires a live finite no-agent master from its provider, distinguishes explicit refusal from uncertain results, and compensates known partial opens. It deliberately refuses `run`, `launch`, `status`, and `--replace`.
- The last client checkpoint passed `make gate`, 31 focused tests in `tests/test_privilege_client.py`, `git diff --check`, and a focused Python reviewer recheck with no findings. Earlier work passed `make gate-privilege`, 51 native CTests, and the `authority-admission` guest suite. These results do not cover an end-to-end remote pkexec command.

## Not done

- `bin/privilege-seat` still calls `lib/privilege_cli.py` with `UnsupportedTransport` by default. The injected route client is not installed or connected to that command.
- `bin/pkexec-queued` classifies a remote scope but then prints `remote privilege dispatcher is unavailable` and exits 69. No remote command runs through this wrapper.
- The root seat service can admit the popup and `RootSeatAdmissionController::claim_pin()` can take its one-use PIN. Nothing in `seat_service_main.cpp` calls that method or passes its PIN to the native `privilege-sign --purpose approval-v2` helper. The service has no finished PAP2 signing response for the seat client.
- `SeatControllerV2` and the current `PrivilegePopupAdapter` are test or inactive boundaries. The Python popup adapter receives PIN data itself, which does not satisfy the approved production rule that the root service retain the PIN. Do not enable that shortcut.
- The user-side session does not yet compose target admission proof, root popup admission, root signing, freshness, target approval, signed result, and status recovery into a production command. The root-owned signer also needs a reviewed binding from each selected fingerprint to its local enrolled handle.
- `lib/privilege_install.py` still treats the production bundle as incomplete. Full guest acceptance, packaging, all eight seat/key/target cases, onward scope tests, and separate live rollout remain.

## Decisions and failed approaches

- Preserve the approved root-broker and stock-polkit design. Existing root SSH is available for administration but does not implement per-invocation pkexec approval.
- Earlier plain SSH agent forwarding produced an unlabelled `unknown` prompt and `agent refused operation`. It was reverted. Do not repeat it or forward a general agent by default.
- Keep cold SSH authentication separate and announced. A warm privilege invocation should need one combined approval PIN submission and one touch. Do not make an inactive adapter look like a working command.
- The root signing helper already accepts a canonical PAP2 record, an admission FD, and a PIN FD. It was tested with a dummy provider; no physical key test is authorized by this handoff.

## Current state

- Branch and worktree are recorded in the frontmatter. `git status --short` showed only the pre-existing untracked `privilege/native/build/`; leave it intact. The interrupted goal turn after `3c53d6e` made read-only inspections only.
- The goal status is paused. This handoff's own `status: active` only means it is the current handoff.
- No live SSH or sshd settings, polkit or PAM files, root service, or YubiKey were changed during these checkpoints. Basement root SSH must remain restricted to main's `100.64.0.10`.
- The repo's `CLAUDE.md` requires reading `skills/security-keys/SKILL.md` before working near authentication. User-level instructions require `pkexec-queued` for root commands and an advance dialog announcement. No root command is needed to read or build this worktree.
- This repo has no `DOCGRAPH.md` or `docgraph.toml`. The docgraph MCP handoff call failed because its transport closed, so this handoff used the local `docgraph` CLI.

## Pointers

- `plans/remote-privilege-approval-design.md` — approved behavior and safety constraints.
- `docs/superpowers/plans/2026-10-23-remote-privilege-approval.md` — detailed implementation and acceptance plan; verify actual source rather than trusting checkboxes.
- `machines/polkit-policy-audit-2026-10-23.md` — stock-polkit policy evidence and limits.
- `privilege/native/seat_service_main.cpp` — root seat service startup and loop.
- `privilege/native/root_seat_admission_controller.cpp` — retained admission and one-use PIN claim.
- `privilege/crypto/approval-helper.c` — native PAP2 signing helper interface.
- `lib/privilege_seat_approval_session.py` — live seat observation pump around approval.
- `lib/privilege_run_session.py` — typed preparation, approval, and target result sequence.
- `lib/privilege_client.py` — committed route lifecycle client.
- `lib/privilege_cli.py` — still-default unsupported command transport.
- `bin/pkexec-queued` — remote dispatcher stub.
- `lib/privilege_install.py` — deliberately incomplete production bundle.
- `skills/security-keys/SKILL.md` — hardware and pending-authentication rules.

## Resume steps

1. Confirm the owner has resumed the paused goal. Read the approved design, implementation plan, security-key rules, current Git status, and the relevant service and helper code. Check commit drift and every pointer before relying on this handoff.
2. Prioritize an executable root-owned signing path: derive the exact PAP2 record and selected key from the retained verified target challenge, claim one admitted PIN, bind the local handle to the enrolled fingerprint, invoke the native helper once, wipe PIN storage, and return only the signature or a bound refusal. Write a failing test before code. Never run a physical key or root service on the host for this build.
3. Compose the target admission probe, root popup admission, signing response, and freshness chain into the seat-side run. Connect that to the root broker's owned job and signed result. Then replace the command stubs without enabling a fallback to local authentication for remote scopes.
4. Run the Python and native gates, focused tests, and isolated guest acceptance. Record what each result proves. Keep artifacts inactive, review the implementation, and seek separate approval only when a concrete rollout is ready.

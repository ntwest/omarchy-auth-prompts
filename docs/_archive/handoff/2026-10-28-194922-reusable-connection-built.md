---
kind: archive
status: retired
created_at: "2026-10-28T19:51:36Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "58f43f5d65d0b01adb611e04024c5221c55220fe"
supersedes: "2026-10-28-113500-remote-privilege-approval.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-10-28"
last_verified: "2026-10-29"
---

> **Retired — superseded by `docs/handoff/2026-10-29-085836-reusable-connection-live-verified.md`.**


# Reusable SSH connection built; installation and physical acceptance remain

Commit `58f43f5` adds a dedicated checked SSH connection as ordinary user ntw.

The inactive release is built and verified. The installed user release remains `c5b7904`, without drift.

No hardware authentication or live privileged command ran for this feature.

## Agent Index

- Goal: Authenticate SSH once and reuse that connection across separately approved remote privileged commands.
- State: Source and inactive release complete; installation and physical acceptance pending.
- Next: Install the reviewed user release when rollout is authorized, then prove two independently approved commands use one SSH master.
- Safety: Keep each command's fresh signature and finite root routes. Inspect authoritative outcomes before retrying any request that reached approval.

## Goal

The owner requested a long-lived SSH connection under a standard user identity. Build that transport reuse with explicit Connect, Status and Disconnect controls.

UI consistency and unhelpful Job IDs were also raised. A general graphical UI redesign remains separate work.

## Done

- Added `privilege-connection connect/status/disconnect --on laptop --key 0407`. Connect defaults to one hour and permits at most 24 hours. Reuse preserves the original expiry.
- Added private runtime records bound to enrollment, boot, process start, socket and private files. Unsafe records refuse before authentication. Status may run a no-authentication control check.
- Added verified owned-master disconnect and identity-checked runtime cleanup. PID reuse, socket replacement, changed files and unknown children have regression coverage.
- Integrated reuse into the working direct remote true launcher. Each invocation still obtains its own request ID, signature and 120-second root routes.
- Packaged the CLI and modules in both release inventories. Human connection output names host, user, key and expiry; internal master identity appears only in diagnostic JSON.
- Committed reviewed source as `58f43f5` and built the inactive release at `/home/ntw/.local/share/omarchy-auth-prompts/releases/58f43f5`. Its CLI reports version `58f43f5`; installer status still reports active release `c5b7904` with no drift.

## Not done

Installation, physical connection reuse and live Disconnect acceptance remain pending.

Unit tests prove separate request lifecycles using a shared fixture transport. They do not prove two real commands used the same live SSH process.

Normal remote dispatch through `privilege-seat` and `pkexec-queued` remains unfinished. Broader key, seat, target and onward-route acceptance, general UI consistency, and permanent root maintenance recovery remain unfinished.

## Decisions and failed approaches

Keep a dedicated checked connection rather than adopting an arbitrary ordinary SSH socket.

Reuse authenticates the user transport only. It never reuses command approval or silently extends expiry.

The first full suite exposed overlong fake socket paths under parallel workers and missing production catalogue entries. The test double now constructs inert paths without weakening the real OpenSSH bound. Both production and test release catalogues now include the executable and modules. Final full verification passed after these fixes.

Independent Python review found a missing executable role in the installation test fixture. It was fixed and rechecked. Plan and usage prose received substantive review and final readability passes without unresolved findings.

## Current state

The worktree contains only the preserved pre-existing untracked `privilege/native/build/` after the feature commit, apart from this handoff update.

No root native binaries, root policy, machine generation, enrollment or running plugins changed.

The last established live success remains request `9db8f0d9eace418096b220dd1fd9c333`. It was signed and root-confirmed EXITED 0 with both routes absent. Do not replay it.

Main generation remains 2; laptop generation remains 1.

Exact prior runtime pins and recovery limits are in the predecessor archive and machine notes.

## Verification

- `make gate`: Ruff passed; basedpyright reported zero errors, warnings or notes.
- Final `make test`: 2780 passed, 169 skipped, five existing fork deprecation warnings; JavaScript and shell checks passed.
- Focused core and installation catalogue tests passed. Independent complete Python review and focused fixture recheck returned no actionable findings.
- Docgraph retained the same 19 baseline issues and introduced none. MCP had failed with Transport closed; CLI fallback was used.
- Inactive build verified its launchers. Direct artifact CLI version and help succeeded without authentication.

## Pointers

- `docs/superpowers/plans/2026-10-28-reusable-privilege-connection.md` — implementation details and pending rollout checklist.
- `README.md` — connection usage.
- `lib/privilege_connection.py` and `lib/privilege_connection_cli.py` — registry, checked reuse and operator controls.
- `.privilege-build/reusable-connection-gate.log`, `.privilege-build/reusable-connection-verified-tests.log`, `.privilege-build/reusable-connection-build.log` — final evidence.
- `docs/_archive/handoff/2026-10-28-113500-remote-privilege-approval.md` — prior live success and root recovery history.
- `machines/omarchy-main.md` and `machines/omarchy-legion-laptop.md` — installed machine state.

## Resume steps

1. Check repository drift and the installed release. Preserve `privilege/native/build/`. Read the security-key skill before any physical test.
2. If rollout is authorized, install through `/usr/bin/python3 -I install.py install --session-env --ssh-config --no-restart`. A documentation commit may give that release a newer version than the inactive artifact above.
3. Check `auth-turn list` and `pgrep -x pkexec`. Announce the SSH PIN/touch phase, then connect once with the new CLI. Record status JSON's master PID and process start.
4. Announce and run two direct remote true requests sequentially with distinct request IDs and fresh approvals. Require signed EXITED 0, matching root outcomes and empty authenticated route lists after each. Verify the same master PID and process start throughout.
5. Disconnect, prove the owned master stopped and its runtime was reclaimed, and check status without authentication. Update machine notes and this scope's handoff with actual rollout evidence.

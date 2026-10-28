---
kind: archive
status: retired
created_at: "2026-10-28T11:35:00Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "c5b7904f5f516c7368d2421da6eac87e52598509"
supersedes: "2026-10-26-194454-remote-privilege-approval.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-10-28"
last_verified: "2026-10-28"
---

> **Retired — superseded by `docs/handoff/2026-10-28-194922-reusable-connection-built.md`.**


# Remote true succeeds with signed exit zero and confirmed route closure

The laptop ran stock pkexec with `/usr/bin/true`, approved on main with key 0407. The final run returned a verified signed exit status of zero without cleanup warnings. Independent root-outcome and authenticated route-list checks confirmed execution and closure.

## Agent Index

- Goal: Make the basic laptop-to-main approval demo work before broader integration.
- State: Clean live success for request `9db8f0d9eace418096b220dd1fd9c333`; main user release `c5b7904`; main policy generation 2; laptop generation 1.
- Next: Choose the next unfinished integration slice; normal remote wrappers and permanent maintenance recovery remain unfinished.
- Safety: No pending authentication or active route remained after verification. Inspect authoritative outcomes before retrying any request that reached approval.

## Goal

The immediate demo is proven. Existing authorization covers live rollout and physical tests; the owner did not pause or cancel that work. New tests still need an announcement and the owner available for separate SSH and command PIN/touch interactions.

Broader acceptance still includes normal wrappers, status recovery, both keys, multiple seats and targets, and onward routes. This session does not establish those results.

## Done

- Recovered main after the overnight package hook disabled approval and advanced its epoch from 1 to 2. The broker had closed admission and scopes with zero committed jobs.
- Compared the complete old and new policy inventories. Every policy file and its metadata matched. Only five absent-directory records changed because activation had created empty directories numbered 0, 2, 3, 4 and 5.
- Built a new reviewed profile through the existing pinned builder. Native inspection passed. The reviewed root recovery tool preserved epoch 2, backed up old state, updated the profile and generation, and verified service sockets and loaded executables.
- Fixed the seat verifier's comparison of the target generation with its own local generation. The target signs its generation; independent host counters need not match. Canonical records, signatures, broker pins, caller/key restrictions and the fresh target probe remain checked.
- Proved the generation regression failed against the old comparison and passed with the fix. Corrected three pre-existing native lint issues without suppressions or configuration changes.
- Deployed only main's approval-seat binary from the new native candidate. The reviewed updater confirmed protected state and the broker executable did not change.
- Fixed two client cleanup races. A signed, fully bound target commitment now ends the matching observation chain before another observation goes on the wire. Generic earlier failures remain errors. A refused route close now succeeds only after an authenticated list proves that exact route absent.
- Installed user release `c5b7904` through `install.py`, preserving SSH configuration and session environment without restarting the shell. Installer status reports no drift.
- Completed a clean live run for request `9db8f0d9eace418096b220dd1fd9c333`. The launcher verified a signed EXITED result with code 0 and printed no cleanup warning. The laptop's root-owned OAPR v3 record independently contained state 4 and code 0 for the same request. Both root brokers returned canonical empty route lists.
- Identified unrelated repeated SSH notifications as Herdr's retries to unreachable `omarchy-asus-l203m`. Disabled only saved machine `l-asus`; basement and Legion stayed enabled.

## Not done

- Normal remote dispatch through `privilege-seat` or `pkexec-queued`, broader status handling, and default-wrapper integration remain unfinished. Use the installed narrow test launcher.
- Permanent maintenance recovery is still missing. The installed general activation command accepts only initial epoch 1. The new tool is pinned to this one main recovery and must not be reused by resetting epochs or changing its preconditions casually.
- Key 0406, reverse direction, basement, other seats and targets, and onward routing were not tested here. Policy still permits both keys and selects 0407 for the demo.
- The guest VM acceptance suite was not rerun for these final changes.
- Cold SSH startup's zombie wait and misleading card expiry remain unresolved.
- The repository still has its existing docgraph link and orphan findings. It has no `DOCGRAPH.md`, `docgraph.toml`, context set or local handoff template.

## Decisions and failed approaches

- The first resumed test failed before a request was prepared because main was disabled. The package hook had run at 03:00 on October 28. Native profile capture then refused the old enrollment because empty source directories now existed. No policy file contents had changed.
- Do not reset policy epochs. Main remains at 2 and laptop at 1; the clean live result proves that topology works.
- Request `35a0a8c152e855540e8dc6d6bfeee496` failed seat admission before the generation fix. The authoritative outcome was cancelled, state 2; both routes were confirmed absent before the next test.
- Request `e65e0ad2429af68e838b6551742e0beb` already executed successfully with signed and root-confirmed exit 0. It exposed two cleanup warnings. Both routes were independently confirmed absent before a separately approved new test. Never replay that request.
- An early cleanup draft ignored all stored observer failures after a final result. Review rejected it. The final code uses an exact signed-commit boundary and retains generic failures. Review also caught a missing nonce comparison; the final marker compares request, route and target nonce.
- Early native logs include failed whole-tree lint and a wrong-directory preset command. They are not passing gate evidence. The final native log ends with `final-gate-exit=0`.

## Current state

Source commits are `643a942` for pinned main recovery, `5798087` for independent target generations and native lint fixes, and `c5b7904` for client cleanup. Main's installed user release is `c5b7904`. The pre-existing untracked `privilege/native/build/` remains untouched.

Main remains enabled at profile epoch and policy generation 2. Its current profile is recorded in the epoch-2 manifest and the recovery log. The new approval-seat binary has SHA-256 `490434c97cc99675c24611c2515a7ae772897322d2469fa319ce26a8f7b48ae8`.

The main seat came from candidate `2cfd3b89a81f1e9b278bdc2c6fb04867d91f6a042ba95fc2c5c8f22f9fd4f384`. Main's broker remains `0fa500ae35c76661b3c76867e26a6dd6db7b126fc21cb92e7d59a458d9be1091`. Other native and crypto roles retain their earlier installed artifacts. Neither host is wholly deployed from the latest source.

Laptop remains enabled at epoch and generation 1. Its broker and scoped relay retain the predecessor's pinned deployments. The October 26 machine snapshots are historical; this handoff records the October 28 changes.

The last request is `9db8f0d9eace418096b220dd1fd9c333`. Its authoritative target file is `/var/lib/omarchy-privilege/outcomes/o-9db8f0d9eace418096b220dd1fd9c333` on laptop. The queue was empty after the final check. No cleanup action remains for this request.

Warm administrative root SSH to laptop remained available. Recheck with `ssh -O check -o ProxyCommand=false laptop-root`; use `ProxyCommand=false` and `BatchMode=yes` for administrative reads so failure cannot start cold hardware authentication. This channel is not a substitute for command approval.

The docgraph MCP connection closed during the final handoff work. CLI fallback works. The pre-edit baseline had 9 dangling links and 10 orphan advisories.

## Verification

- Final native format, strict build and whole-tree lint passed; 58/58 native tests passed. Suppression and diff checks passed. An independent reviewer reported no remaining findings.
- Final Python lint and type checking passed with zero errors, warnings or notes. All 54 focused client cleanup tests passed after the final nonce fix. Independent review findings were fixed and rechecked.
- The final full-source Python suite passed 2735 tests with 169 skipped and 5 warnings. JavaScript and shell queue tests passed. The earlier run passed 2734 tests before the final nonce regression was added.
- Live verification proves a signed exit-zero result, matching root outcome, empty authenticated route lists on both hosts, no cleanup warnings, and an installed user release without drift.

## Pointers

- `skills/security-keys/SKILL.md` — read before authentication; never overlap hardware access or probe which key is inserted.
- `plans/remote-privilege-approval-design.md` and `docs/superpowers/plans/2026-10-23-remote-privilege-approval.md` — broader feature authorities; checkboxes are not acceptance evidence.
- `tools/recover_main_approval.py` and `tests/test_recover_main_approval.py` — pinned, already-consumed main epoch-2 recovery.
- `machines/omarchy-main.md` and `machines/omarchy-legion-laptop.md` — dated October 28 deployment and live-test snapshots.
- `privilege/native/seat_popup_request_verifier.cpp` and `tests/native/privilege/seat_popup_request_verifier_test.cpp` — independent target generations and binding regressions.
- `lib/privilege_target_client.py`, `lib/privilege_seat_approval_session.py` and `lib/privilege_remote_broker.py` — signed commitment boundary and authenticated cleanup.
- `.privilege-build/main-policy-inventory.json`, `.privilege-build/main-policy-inventory-epoch2.json` and `.privilege-build/main-profile-manifest-epoch2.json` — policy comparison and current profile.
- `.privilege-build/main-recovery-live.log` and `.privilege-build/main-seat-independent-generations-update.log` — reviewed recovery and one-role deployment results.
- `.privilege-build/update-independent-generation-main-seat.py` — exact reviewed updater; root-owned copy is inside the new candidate staging directory.
- `.privilege-build/seat-independent-generations-final-gate.log` — successful full native gate.
- `.privilege-build/cleanup-final-gate.log`, `.privilege-build/cleanup-final-scoped-tests.log` and `.privilege-build/cleanup-c5b7904-full-tests.log` — final client verification.
- `.privilege-build/cleanup-client-install.log` — main user release installation.
- `.privilege-build/remote-true-cleanup-final.log` and `.privilege-build/remote-true-cleanup-final-outcome.json` — clean launcher and independent root outcome.
- `.privilege-build/remote-true-cleanup-final-main-routes.log` and `.privilege-build/remote-true-cleanup-final-laptop-routes.log` — both exact route lists empty.

## Resume steps

1. Read the security-key skill and check source, installed state and handoff drift. The basic demo now works; do not repeat its completed requests to diagnose unrelated work.
2. Confirm the owner's next priority among normal wrappers, status integration and permanent maintenance recovery. Broader directions and key combinations still need their own acceptance tests.
3. Before any new physical test, check `auth-turn list` and `pgrep -x pkexec`, confirm the owner is available and announce both PIN/touch phases. Do not probe hardware.
4. Use the installed narrow launcher when another explicit demo is needed:

   ```sh
   /usr/bin/python3 -I /home/ntw/.local/share/omarchy-auth-prompts/releases/c5b7904/bin/privilege-test-remote --on laptop --key 0407
   ```

5. If a new request reaches approval, require its verified signed terminal result and inspect its authoritative target outcome before retrying. OAPR v3 byte 5 is state; state 2 is cancelled, 3 committed, 4 exited and 5 signalled. Inspect exact route closure too. A closed card alone proves neither execution nor cleanup.
6. Keep main and laptop generations independent. Future maintenance must preserve monotonic epochs and use a reviewed recovery path. Preserve the basement address restriction and unchanged broker/key enrollment.

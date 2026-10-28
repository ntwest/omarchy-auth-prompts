---
kind: archive
status: retired
created_at: "2026-10-26T19:44:54Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "495ab32c8a34f260953ff400832e0471c13925ee"
supersedes: "2026-10-25-104810-remote-privilege-approval.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-10-26"
last_verified: "2026-10-28"
---

> **Retired — superseded by `docs/handoff/2026-10-28-113500-remote-privilege-approval.md`.**


# Remote approval: key signing works; command execution still needs a live test

The real 0407 command approval signature verifies, and touch now closes the card. Remote stock pkexec running true has not yet succeeded. The last installed broker fix passed preparation and cancellation without a key, but the next live attempt timed out during SSH login.

## Agent Index

- Goal: Test stock remote pkexec running true on laptop, approved by key 0407 on main.
- State: Live experimental deployment; source at `495ab32`; main user release `0d4d3e9`; command execution unproven.
- Next: Reopen the narrow test when the owner is at the desk; complete SSH PIN, then command PIN and touch.
- Safety: Serialize authentication; inspect the authoritative target outcome before retrying any request that reached approval.

## Goal

The owner resumed the old paused work and explicitly authorized live rollout and physical tests. The immediate priority is a working basic remote true test. Broader authentication modes may wait. Do not reapply the predecessor's inactive-only or paused instructions.

The full feature still includes both keys, multiple seats and targets, onward routes, status recovery, and ordinary command wrappers. Those are not acceptance results for this session. The owner is frustrated by the time spent; take action and do not promise that the next step is the last.

## Done

- Real dedicated SSH logins to laptop succeeded with 0407. Login remains a separate PIN/touch interaction from command approval.
- Real target inspection, scoped origin activation, requester proofs, target preparation, seat boot proofs, unlocked observations, popup admission, and command display worked.
- The owner touched the key for request `3d12c2f2babcb7ffc1cc29689f890db3`. Its captured PAP2 signature passed the native verifier with exit 0, including required user-presence and user-verification flags. This proves hardware approval, not command execution.
- The root reply receiver formerly rejected a valid sender after the sender exited. A root-only check reproduced old sender exit 0 followed by receiver denial. The new sender waits for exact ASCII `PRA1`; the actual native receiver/new Python sender check passed with child exit 0 and receiver result 0. The reply transport authenticates its root endpoint. Diagnostics never log PIN bytes.
- The real card ignored bound close messages while open. QML now handles matching compact close messages before the open-verification gate. The owner confirmed that touch closed the card for request `d6a0a517a4916c84199637dc33095085`.
- Production lacked the target authentication-turn FD handoff that the lab fixture called manually. The scoped relay now attaches one held remote user lock through separate local `TATQ`/`TATA` control messages before forwarding successful preparation. PTX remains FD-free. Native caller, route, request, scope, process, cgroup, and lock checks remain intact.
- The launcher still refused because ordinary verifier reservations started a persistent cleanup thread. The real broker had two threads; its single-thread fork guard correctly refused. The final fix starts the bounded reaper only when it must adopt an unreaped helper. Worker-start failure retains the child and refuses later helper reservations without blocking or dropping ownership. The fork guard remains intact.
- A root-only held-process startup check passed on laptop. It killed the processes before sending the `G` barrier byte. It did not execute pkexec or true.
- After installing the final broker, the no-key diagnostic passed fresh preparation, FD attachment, typed NOT_STARTED cancellation, relay exit, and route close. The broker then had one thread.

## Not done

- No successful remote pkexec true result exists. Do not claim the basic demo works yet.
- The live attempt after the final broker update did not establish SSH, so it did not test the repaired launch path after a new hardware approval.
- Normal `privilege-seat`/`pkexec-queued` remote dispatch and broader status/default-wrapper integration remain unfinished. Use the narrow test launcher.
- Other key/topology combinations, reverse direction, basement, and onward routing are not verified. The only enrolled demo topology is laptop requester/target with main seat. Policy allows keys 0406 and 0407, with 0407 selected/default.
- Installed native roles intentionally differ from source HEAD. Main's broker and several laptop helpers are older. Crypto verifier, broker signer, and installed crypto manifest remain from `36f86ec`; main's signer is newer. Do not describe either machine as wholly deployed from the latest candidate.
- Cold SSH startup waits until its timeout even after a child becomes a zombie. Its displayed card expiry can exceed that startup timeout. Do not open repeated overlapping dialogs to compensate.

## Decisions and failed approaches

- Keep ordinary SSH transport, stock pkexec/polkit, and a signature bound to the displayed command. Do not substitute blind agent forwarding or weaken remote scope checks.
- Fixes included binary digest/boot codecs, machine identity versus signing-key separation, scope/job distinction, UWSM session checks, fixed probe locale, trailing JSON whitespace, and real v3 popup capability checks. Follow source and tests rather than the old plan checkboxes.
- Production signing needed both the installed external SK-helper path and OpenSSH provider name `internal`. Dummy-provider tests had missed the empty production provider.
- Inspect actual linked binaries before inferring helper behavior. A temporary claim that production linked FIDO directly was wrong; the actual signer uses the external helper. The accidental dummy-PIN diagnostic stopped on a two-byte admission value before reading that PIN or accessing hardware.
- Test admission must be one byte `A`. A shell here-string adds a newline and caused false diagnostic conclusions.
- The receipt is ASCII `PRA1`, not a binary version byte. The real sender/receiver check caught that mismatch before deployment.
- Do not remove `Launcher::one_thread_only()` or fabricate an authentication turn to make the demo pass. The missing FD and unwanted normal-path thread were separate production defects.

## Current state

The owner has not paused or cancelled the goal. The latest SSH PIN window appeared on compositor display `FALLBACK`, timed out, and closed. `auth-turn list` was empty afterwards. Wait for the owner to be at the desk before opening the next prompt.

Machine snapshots contain exact installed artifact hashes and candidate identities:

- `machines/omarchy-main.md`, dated remote approval snapshot: user release `0d4d3e9`; v3 privilege plugin enabled and ready; root seat/signer/reply from candidate `cb6d05c88860b58ab97c91755d2d5e50b0bc53b3d9068bbca4b42ef16f1dbdac`.
- `machines/omarchy-legion-laptop.md`, dated snapshot: broker from candidate `4b57fed5109bae80f837288ed2a8c9274d5b42d8def7452c39843565d930075d`; scoped relay from candidate `3f0e2a63f4b21b257d937d17f1cc1e45805b03d810feb1b71c6296ce8e0f69b8`.
- Both machines retain enabled mode, profile epoch 1, and root-policy generation 1. Reviewed updaters checked protected state before and after replacement. No reboot occurred during these checks.
- Last target request was `d6a0a517a4916c84199637dc33095085`, cancelled with outcome state 2 before the lazy-reaper update. The latest timeout created no target request ID.
- Source is committed through `495ab32`. Before these documentation edits, the only untracked path was pre-existing `privilege/native/build/`; preserve it. Diagnostic files and candidate directories under `.privilege-build/` are ignored but needed for continuity.
- Warm administrative root SSH to laptop was available through ControlMaster PID 2807711. Recheck it; never rely on that numeric PID alone. Use `ProxyCommand=false` for administration over the existing master so failure cannot start cold hardware authentication.
- The repo has no `DOCGRAPH.md`, `docgraph.toml`, context set, issue templates, or local docgraph-engine template. This handoff follows the scoped handoff skill and predecessor structure. MCP works. Baseline docgraph check reported 9 dangling directory links and 10 orphan advisories; it did not report a clean strict repository.

## Verification

- Final source Python gate passed: ruff clean; basedpyright 0 errors, warnings, or notes.
- Full Python suite: 2711 passed, 169 skipped, 5 warnings. JavaScript and shell queue tests all passed.
- Native format, whole strict lint across 116 files, and 58/58 tests passed. Suppression and diff checks passed.
- Crypto protocol/proof tests passed 71/71 at the diagnostic-signing checkpoint. Actual PAP2 also passed native offline verification.
- Native, Python, QML, and updater reviews were completed. Worker-start exception findings were resolved before the final broker rollout.
- The latest whole guest VM acceptance suite was not rerun for this final source. Older VM results are not final-source acceptance.

## Pointers

- `skills/security-keys/SKILL.md` — read before authentication. Never overlap libfido tools with pending authentication; never probe which physical key is inserted.
- `plans/remote-privilege-approval-design.md` and `docs/superpowers/plans/2026-10-23-remote-privilege-approval.md` — feature authorities; completion checkboxes are not evidence.
- `lib/privilege_test_remote.py` — deliberately narrow direct true launcher.
- `privilege/native/target_authentication_turn_wire.cpp`, `privilege/native/broker_server.cpp`, `lib/privilege_scoped_relay.py` — local one-FD handoff.
- `privilege/native/seat_challenge_verifier.cpp`, `tests/native/privilege/seat_challenge_verifier_test.cpp`, `privilege/native/launcher.cpp` — reaper lifecycle and fork/startup guards.
- `.privilege-build/hardware-approval-3d12c2f2babcb7ffc1cc29689f890db3.json` — public record/signature, mode 0600, native offline verify exit 0. Contains no PIN or private key.
- `.privilege-build/root-popup-reply-lifetime-check.log` and `.privilege-build/root-popup-reply-ack-check-final.log` — actual negative/positive receipt checks.
- `.privilege-build/laptop-held-startup-probe.log` — held pair startup without barrier release.
- `.privilege-build/remote-prepare-diagnostic.py` — no-key preparation/cancellation diagnostic; SHA-256 `aa4c9c898835f3a174f48d512d6cbfc03324d2eadb542f1b9ec38e00585a9a75`.
- `.privilege-build/lazy-reaper-prepare-smoke.log` — post-update preparation/cancellation success.
- `.privilege-build/lazy-reaper-full-gate.log` and `.privilege-build/lazy-reaper-full-tests.log` — final source gate evidence.
- `.privilege-build/laptop-lazy-reaper-update.log` — final one-role deployment success.
- `.privilege-build/update-lazy-reaper-laptop-broker.py` — reviewed updater; its fixed root-owned copy is under the final broker candidate's staging directory.
- `.privilege-build/remote-true-after-lazy-reaper.log` — last SSH-timeout attempt, no target request.

## Resume steps

1. Read the security-key skill, check source drift, and confirm the owner is at the desk. Existing authorization covers the live direct test; do not seek rollout permission again. Check `auth-turn list` and `pgrep -x pkexec` before opening a prompt. Announce it. Never overlap requests or run hardware probes.
2. Run the installed narrow launcher from main. It is not on PATH:

   ```sh
   /usr/bin/python3 -I /home/ntw/.local/share/omarchy-auth-prompts/releases/0d4d3e9/bin/privilege-test-remote --on laptop --key 0407
   ```

3. Complete the separate SSH PIN/touch, then the displayed true approval PIN/touch. The card should close after receipt/signing. A closed card alone does not prove remote command execution.
4. If the command fails after a request ID appears, inspect laptop broker journal stages and the authoritative root outcome before any retry. Outcome files are under `/var/lib/omarchy-privilege/outcomes/o-REQUESTID`; current OAPR v3 uses byte 5 for state. State 2 is cancelled; state 3 is committed; states 4/5 are exited/signalled. Never treat committed/unknown as permission to repeat a command.
5. Require a verified signed EXITED result with code 0 for the same request, route, nonce, and challenge digest. Check the root outcome too. Also require successful closure of both exact routes owned by the launcher. A close warning means the command may have run with cleanup incomplete. Inspect the outcome and close those exact routes before any retry. Report command execution and route cleanup separately.
6. If more changes are needed, freeze source and metadata before candidate creation. Run the relevant gates and independent review, commit, then build from that head. Install user tools only through `install.py`; use reviewed pinned root staging/updaters. Administrative root SSH is not a substitute for per-command approval.
7. Broader wrapper, status, direction, and key work follows the first successful demo. Preserve root-policy/profile state and the basement restriction to main's existing address.

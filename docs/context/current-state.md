---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-07
---

# Current authentication delivery state

Remote root approval is installed on main, Legion, basement, and Asus. Main has approved normal installed CLI root requests on Legion and basement with key 0407. Ordinary-SSH support is active on all four machines.

Main-to-laptop root `/usr/bin/true` completed with exit zero and no manual route opening. The temporary route closed and the queue emptied.

## Four-machine rollout

All four machines select user release `20261107-ordinary-ssh-a754a36` and have enabled generation-two root brokers. Main, Legion and Asus are approval seats; basement is a target only. Enrollment has twelve direct routes. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns artifact hashes, retained history, startup fixes and the acceptance table.

The final main-to-basement retry used ordinary installed `privilege-seat open` and `run`. `/usr/bin/id -u` returned `0` with exit zero after approval on main. The route was closed and main's queue was empty. This supersedes the earlier unresolved basement-test checkpoint. Earlier uncertain attempts were not replayed.

The missing requester runtime directory caused the basement pre-queue failure. The installed fix creates only the missing final directory and preserves owner, mode and no-follow checks. Installed cold-directory checks and complete release-manifest verification passed on all four machines. These checks did not reboot the machines.

Asus root-command acceptance and physical approval from Legion or Asus remain untested in this rollout. Main's local root check passed. A fresh ordinary local password dialog on Legion remains unchecked. The wider physical-key matrix, repeated/cancelled ordinary-SSH requests, onward execution and crash/reboot acceptance remain open.

## Shared authentication UI

The [UI architecture](../architecture/authentication-ui.md) owns short process/action titles, icon-led touch states, Escape/Enter controls and inline Details. SSH and root approval retain separate controllers and accents. Optional agent text is application-provided and never an authorization requirement. Full agent metadata has not been added to the remote root protocol.

Main and Legion loaded the shared UI after shell restarts. Later releases retained those UI bytes. The three root approval panels are enabled; a full cached local Polkit/SSH reload and visual check on basement and Asus remains unconfirmed. Main-to-Legion and delegated Legion-to-main SSH `true` demonstrations passed. The complete SSH-signing physical matrix remains separate.

## Verification state

The committed diagnostics checkpoint passed 4,440 Python tests with 171 skips, JavaScript and shell checks, eighteen Qt checks, the project gate and focused review. The full native source gate passed formatting, strict build, all 199 clang-tidy translation units and 92 tests. The native validation fixes remain uninstalled; root artifact identity is unchanged.

The ordinary-SSH candidate `20261106-ordinary-ssh-679c7a2` passed 4,474 Python tests with 171 skips, JavaScript, shell, eighteen Qt checks, the project gate, and focused implementation reviews. All four staged manifests and isolated imports verified. A real software-key OpenSSH forwarding test passed with fake route callbacks.

The first candidate failed SSH login because existing-master configuration skipped key selection. It was rolled back on all four machines. The carrier identity fix passed the project gate, 18 source tests, 31 combined source/packaging tests, and focused review.

Corrected release `20261107-ordinary-ssh-a754a36` has verified active manifests on all four machines and passed ordinary-SSH root approval from main to laptop. An owner-requested retry followed one failed SSH signing attempt; no root request was submitted by the failed attempt.

The existing cold connection/key dialog can continue to its timeout after a carrier disconnect. The [deployment architecture](../architecture/remote-privilege-deployment.md) records this limit and the exact candidate identity.

For uncertain direct/inbox dispatch, installed diagnostics retain safe stage labels and a validated request ID when available. Other CLI error paths retain their existing messages. Known native results stay intact, and uncertain commands are not replayed.

A two-request unit composition test passed. Physical queue progression remains a separate live check.

November 7 ordinary-SSH testing completed two root requests in one surviving Legion shell. A later cancellation returned status 69. The owner reported no approval popup on a subsequent request, so cancellation recovery remains unaccepted despite later zero exits. Source review confirmed a separate post-PIN cancellation gap: the installed reply endpoint closes before hardware-touch signing completes. The [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) and [repair plan](../plans/2026-11-07-post-pin-cancellation.md) retain the evidence and open cases. Source repairs passed review and automated checks; installed artifacts are unchanged.

The five accepted software-seat guests belong to proof source `982306a7b43d096fc28d775c78c94888e4164117`. Their [proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md) does not establish acceptance of every later installed change. The [historical checkpoint archive](../_archive/context/2026-11-06-remote-privilege-state.md) preserves earlier gate counts, upgrade matrices, candidate hashes and failed attempts.

## Next work and boundaries

Follow the [roadmap](../../plans/README.md): repeated/cancelled ordinary-SSH acceptance, missing live machine/UI checks, precise failure and queue diagnostics, then recovery and release acceptance.

The owner rejected further upgrader and reinstall-tool development for normal operation. Existing source and historical evidence remain available. Manual installation, ordinary restart and policy replacement are separate operations. Never reset counters, fabricate settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing.

Work remains in `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design`. Preserve unrelated dirty source and the user's `privilege/native/build/`. This documentation migration changes no live service or authentication policy.

The [November 7 documentation review](2026-11-07-documentation-review.md) records the isolated review branch, architecture promotions and remaining lifecycle-governance debt.

---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-13
---

# Current authentication delivery state

## Ordinary SSH rollout, November 13

User release `fb7fe4a` and root controller `cf2c66b` are installed on all four machines. All user manifests show no drift. The final root installer verified all 42 root hashes and loaded service hashes. Main, Legion and Asus remain approval seats; basement remains a target only.

Ordinary SSH now keeps the configured login identity and borrows the persistent connection for root approval. Desktop and new Bash shells select the installed integration. The final Python gate and 4,711 Python tests passed, together with JavaScript, shell and 20 Qt checks. The native gate passed 199 clang-tidy inputs and 92 tests.

Policy generations are main 4, Legion 3, basement 2 and Asus 2. Live ordinary-SSH root-command acceptance is blocked before the approval card appears. Authenticated recovery proved the supported Bash test did not start. A later test reached main's seat service, which cancelled at `claim_pin` because the card never claimed its verifier context. User release `fb7fe4a` fixes the 0644 runtime lock and logs the failing card step; its root diagnostics are built but not installed. The [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns exact artifacts, retained backups, startup failures and remaining acceptance.

The remaining sections preserve the November 7 checkpoint. The November 13 record above supplies the latest installed versions and verification results.

## November 7 operational checkpoint

Remote root approval is installed on main, Legion, basement, and Asus. Main was restored to enabled generation three after package maintenance exposed a recovery failure. Its broker and seat service are running. Main-to-Legion cancellation after PIN submission returned promptly, and a fresh approved request succeeded in the same ordinary SSH shell. Routes and authentication turns were empty after both.

Before that maintenance transition, main-to-laptop root `/usr/bin/true` completed with exit zero and no manual route opening. The temporary route closed and the queue emptied. Main has also approved installed CLI requests on Legion and basement with key 0407. Those earlier results do not establish acceptance of the repaired generation-three runtime.

## Four-machine rollout

Main now uses policy generation three; Legion, basement and Asus retain generation two. User release versions also differ after the repair. Main, Legion and Asus are approval seats; basement is a target only. Enrollment has twelve direct routes. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns current artifact versions, hashes, retained history and the acceptance table.

The final main-to-basement retry used ordinary installed `privilege-seat open` and `run`. `/usr/bin/id -u` returned `0` with exit zero after approval on main. The route was closed and main's queue was empty. This supersedes the earlier unresolved basement-test checkpoint. Earlier uncertain attempts were not replayed.

The missing requester runtime directory caused the basement pre-queue failure. The installed fix creates only the missing final directory and preserves owner, mode and no-follow checks. Installed cold-directory checks and complete release-manifest verification passed on all four machines. These checks did not reboot the machines.

Asus root-command acceptance and physical approval from Legion or Asus remain untested in this rollout. Main's local root check passed. A fresh ordinary local password dialog on Legion remains unchecked. The wider physical-key matrix, repeated/cancelled ordinary-SSH requests, onward execution and crash/reboot acceptance remain open.

## Shared authentication UI

The [UI architecture](../architecture/authentication-ui.md) owns short process/action titles, icon-led touch states, Escape/Enter controls and inline Details. SSH and root approval retain separate controllers and accents. Optional agent text is application-provided and never an authorization requirement. Full agent metadata has not been added to the remote root protocol.

Main and Legion loaded the shared UI after shell restarts. Later releases retained those UI bytes. The three root approval panels are enabled; a full cached local Polkit/SSH reload and visual check on basement and Asus remains unconfirmed. Main-to-Legion and delegated Legion-to-main SSH `true` demonstrations passed. The complete SSH-signing physical matrix remains separate.

## Verification state

The current source checkpoint passed 4,487 Python tests with 187 skips and five existing warnings, plus JavaScript, shell and 20 Qt checks. The native gate passed formatting, strict build, all 199 clang-tidy inputs and 92 tests. Python and native reviews found no remaining actionable findings. Main's installed seat, sealed helper and recovery artifacts changed; the [deployment architecture](../architecture/remote-privilege-deployment.md#current-artifact-identity) records their exact identities.

The earlier diagnostics checkpoint passed 4,440 Python tests with 171 skips, JavaScript and shell checks, eighteen Qt checks, the project gate and focused review. Those historical counts are not the current source result.

The ordinary-SSH candidate `20261106-ordinary-ssh-679c7a2` passed 4,474 Python tests with 171 skips, JavaScript, shell, eighteen Qt checks, the project gate, and focused implementation reviews. All four staged manifests and isolated imports verified. A real software-key OpenSSH forwarding test passed with fake route callbacks.

The first candidate failed SSH login because existing-master configuration skipped key selection. It was rolled back on all four machines. The carrier identity fix passed the project gate, 18 source tests, 31 combined source/packaging tests, and focused review.

At its activation, corrected release `20261107-ordinary-ssh-a754a36` had verified manifests on all four machines and passed ordinary-SSH root approval from main to laptop. An owner-requested retry followed one failed SSH signing attempt; no root request was submitted by the failed attempt.

The existing cold connection/key dialog can continue to its timeout after a carrier disconnect. The [deployment architecture](../architecture/remote-privilege-deployment.md) records this limit and the exact candidate identity.

For uncertain direct/inbox dispatch, installed diagnostics retain safe stage labels and a validated request ID when available. Other CLI error paths retain their existing messages. Known native results stay intact, and uncertain commands are not replayed.

A two-request unit composition test passed. Physical queue progression remains a separate live check.

The initial November 7 ordinary-SSH tests completed two root requests in one surviving Legion shell, then exposed uncertain cancellation and a missing-popup report. Source review confirmed a post-PIN endpoint defect. The installed repair later passed post-PIN cancellation and a fresh approval in the same shell. The [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) preserves both checkpoints; the [repair plan](../plans/2026-11-07-post-pin-cancellation.md) keeps wider cases open.

The five accepted software-seat guests belong to proof source `982306a7b43d096fc28d775c78c94888e4164117`. Their [proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md) does not establish acceptance of every later installed change. The [historical checkpoint archive](../_archive/context/2026-11-06-remote-privilege-state.md) preserves earlier gate counts, upgrade matrices, candidate hashes and failed attempts.

## Next work and boundaries

Follow the [roadmap](../../plans/README.md): concurrent queue and wider ordinary-SSH acceptance, missing live machine/UI checks, precise failure and queue diagnostics, then recovery and release acceptance.

The owner rejected further upgrader and reinstall-tool development for normal operation. Existing source and historical evidence remain available. Manual installation, ordinary restart and policy replacement are separate operations. Never reset counters, fabricate settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing.

Work remains in `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design`. Preserve unrelated dirty source and the user's `privilege/native/build/`. This documentation migration changes no live service or authentication policy.

The [November 7 documentation review](2026-11-07-documentation-review.md) records the isolated review branch, architecture promotions and remaining lifecycle-governance debt.

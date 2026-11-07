---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-06
---

# Current authentication delivery state

Remote root approval is installed on main, Legion, basement and Asus. Main has approved normal installed CLI root requests on Legion and basement with key 0407. Normal SSH still needs separate route setup to use remote root approval. Removing that extra step is the next product task.

## Four-machine rollout

All four machines select user release `20261106-turn-runtime-17c82a26ffc2` and have enabled generation-two root brokers. Main, Legion and Asus are approval seats; basement is a target only. Enrollment has twelve direct routes. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns artifact hashes, retained history, startup fixes and the acceptance table.

The final main-to-basement retry used ordinary installed `privilege-seat open` and `run`. `/usr/bin/id -u` returned `0` with exit zero after approval on main. The route was closed and main's queue was empty. This supersedes the earlier unresolved basement-test checkpoint. Earlier uncertain attempts were not replayed.

The missing requester runtime directory caused the basement pre-queue failure. The installed fix creates only the missing final directory and preserves owner, mode and no-follow checks. Installed cold-directory checks and complete release-manifest verification passed on all four machines. These checks did not reboot the machines.

Asus root-command acceptance and physical approval from Legion or Asus remain untested in this rollout. Main's local root check passed. A fresh ordinary local password dialog on Legion remains unchecked. The wider physical-key matrix, ordinary-SSH integration, onward execution and crash/reboot acceptance remain open.

## Shared authentication UI

The [UI architecture](../architecture/authentication-ui.md) owns short process/action titles, icon-led touch states, Escape/Enter controls and inline Details. SSH and root approval retain separate controllers and accents. Optional agent text is application-provided and never an authorization requirement. Full agent metadata has not been added to the remote root protocol.

Main and Legion loaded the shared UI after shell restarts. Later releases retained those UI bytes. The three root approval panels are enabled; a full cached local Polkit/SSH reload and visual check on basement and Asus remains unconfirmed. Main-to-Legion and delegated Legion-to-main SSH `true` demonstrations passed. The complete SSH-signing physical matrix remains separate.

## Verification state

The four-host integration checkpoint passed 4,432 Python tests with 171 skips, JavaScript and shell checks, and eighteen Qt checks. The later lock-directory fix passed 42 scoped relay tests, Ruff, basedpyright, the project gate and review. The native multi-seat fix passed targeted build, formatting, touched-file tidy, its scoped test and review. A complete native-tree rerun after that fix is not claimed.

The five accepted software-seat guests belong to proof source `982306a7b43d096fc28d775c78c94888e4164117`. Their [proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md) does not establish acceptance of every later installed change. The [historical checkpoint archive](../_archive/context/2026-11-06-remote-privilege-state.md) preserves earlier gate counts, upgrade matrices, candidate hashes and failed attempts.

## Next work and boundaries

Follow the [roadmap](../../plans/README.md): normal SSH entry, missing live machine/UI checks, precise failure and queue diagnostics, then recovery and release acceptance.

The owner rejected further upgrader and reinstall-tool development for normal operation. Existing source and historical evidence remain available. Manual installation, ordinary restart and policy replacement are separate operations. Never reset counters, fabricate settlement, replay an uncertain command, or fall back to local authentication after selecting remote routing.

Work remains in `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design`. Preserve unrelated dirty source and the user's `privilege/native/build/`. This documentation migration changes no live service or authentication policy.

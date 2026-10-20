---
kind: plan
status: implemented
---

# SSH seat signing feasibility Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove that a small OpenSSH agent patch can carry verified request context through confirmation, PIN and touch without changing live authentication.

**Architecture:** Build a separately named agent from pinned OpenSSH source in the isolated worktree. Add a request-scoped local hook after upstream destination validation. Test it with disposable software keys, simulated security-key calls and private localhost servers. This phase produces a feasibility decision, not an installed SSH feature.

**Tech Stack:** OpenSSH portable 10.6p1, C, shell, Python 3.14 test harness, existing pytest and strict Python gates.

**Spec:** [Approved seat-signing design](ssh-seat-signing-design.md). Owner approved proceeding on 2026-10-20 after requiring configurable expiry. The owner approved this phase plan for native execution on 2026-10-20.

## Global Constraints

- Work only in the `ssh-seat-signing-design` worktree. Preserve changes in the original checkout.
- No live SSH or sshd config changes, installed binaries, real agents, desktop prompts, root operations or YubiKey access in this phase.
- Keep agent forwarding disabled by default. Only disposable test clients may opt into forwarding to their private test servers.
- Preserve the upstream host-key/session binding checks. Do not implement replacement cryptographic verification.
- Every confirmation, PIN and touch phase must share one verified requester, destination user/host, job and request identity.
- Expiry is configurable per job, defaults to 600 seconds, has no automatic renewal, and is checked before returning a signature.
- The proof permits one signature response by default, consumed before returning it even if the server later rejects authentication. A larger budget must be explicit and finite. The production plan must define this conservative accounting for the owner; the agent cannot observe login success.
- Root destinations are forbidden. Basement root remains restricted to main's `100.64.0.10`; never modify that policy.
- Runtime Python uses `/usr/bin/python3`, stdlib only. New Python passes the writing-python skill and repository gate.
- Announce any later YubiKey operation and never run it while pkexec may be waiting. No credential creation is proposed.

## Review Focus

- Two concurrent requests must never borrow each other's label or approval.
- A callback timeout, broken channel or stale process identity must deny before a security-key call.
- A request expiring during confirmation or signing must never return a usable signature afterward.
- Invalid session bindings, user mismatches and extra forwarding hops must never reach the approval hook.
- Both outer S → R connections need their own labels; an onward-agent proof does not establish those labels work.

## Files and ownership

The executor owns the following new files and the minimal Makefile additions. Existing askpass, auth-turn, installer and live profiles remain untouched during this phase.

| File | Responsibility |
|---|---|
| `ssh/seat-agent/upstream.lock` | Exact upstream tag, resolved commit, source digest and required build options. |
| `ssh/seat-agent/build.sh` | Verify source, apply patch and build into an ignored worktree-local directory. |
| `ssh/seat-agent/context.patch` | Minimal C changes to expose validated signing context and completion. |
| `ssh/seat-agent/hook-protocol.json` | Versioned local request/response contract for the proof. |
| `tests/test_seat_agent_build.py` | Source pin, patch applicability and build-path isolation. |
| `tests/test_seat_agent_context.py` | Hook sequencing, request identity and all prompt phases with simulated hardware. |
| `tests/test_seat_agent_bindings.py` | Real localhost SSH binding and destination-constraint tests with throwaway software keys. |
| `plans/ssh-seat-signing-feasibility.md` | Measured result, patch scope, limitations and next implementation boundary. |

Do not commit downloaded OpenSSH sources or binaries. Add their exact build directory to `.gitignore`. Keep the patch and upstream license attribution reviewable.

## Task 1: Reproduce a private agent build

**Files:** Create `ssh/seat-agent/upstream.lock`, `ssh/seat-agent/build.sh`, `tests/test_seat_agent_build.py`; modify `.gitignore` and `Makefile`.

**Interfaces:** `build.sh --source <verified-source-dir> --output <absolute-worktree-build-dir>` produces a separately named `omarchy-seat-agent`, never overwrites `/usr/bin/ssh-agent`, and exits nonzero on pin mismatch. The lock records upstream commit and source digest, not a mutable URL alone.

- [x] **Step 1:** Write failing tests named `test_rejects_source_digest_mismatch`, `test_rejects_output_outside_worktree`, and `test_build_does_not_install`. Assert mismatched input fails before compilation and no HOME/system path is written.
- [x] **Step 2:** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_build.py`; confirm failures identify the missing builder.
- [x] **Step 3:** Obtain the tagged source, verify its release authenticity and record its exact commit/digest. Implement the builder and an opt-in `make test-seat-agent` target. The target must fail clearly if required local build dependencies are absent; do not install packages silently.
- [x] **Step 4:** Run the tests and compile the unmodified private agent. Record compiler/build options and upstream version. Build only the required agent and test dependencies.
- [x] **Step 5:** Run `make gate` and `make test`, then commit only this task's sources and configuration.

Current read-only evidence: `pacman -Q openssh` reports `10.6p1-2`; `/usr/bin/ssh -V` reports `OpenSSH_10.6p1`. The matching [tagged agent source](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh-agent.c) and [protocol extensions](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/PROTOCOL.agent) are available. Inspect Arch packaging patches before assuming a stock tagged build matches the installed package. No agent was started for this inspection.

## Task 2: Prove the validated context hook

**Files:** Create `ssh/seat-agent/context.patch`, `ssh/seat-agent/hook-protocol.json`, `tests/test_seat_agent_context.py`, `tests/test_seat_agent_bindings.py`.

**Interfaces:** Use a private inherited socketpair between the proof supervisor and its child agent. Define protocol version 1 as length-prefixed JSON with a 16 KiB message limit. Each message carries an unpredictable request ID, job ID and agent PID/start identity. The supervisor owns the command description, selected key and monotonic deadline; the agent supplies the validated forwarding host-key chain, destination host key and authentication username. Display names come from the supervisor's pinned mapping. No remote environment string supplies an authoritative label.

The agent emits `prepare` only after upstream request validation. The supervisor replies `allow` or `deny` for the same request ID. A denied, malformed, missing or late reply prevents signing. An allowed request emits `phase` events for confirmation, PIN and touch, then a `finish` event with outcome. The proof uses a fake UI and fake SK provider; it must never invoke the installed askpass or real hardware. The hook needs a final acknowledgement before the agent queues a signature response, allowing the supervisor to enforce expiry and budget at that point.

- [x] **Step 1:** Write failing tests `test_prompt_phases_keep_one_request_context`, `test_concurrent_requests_do_not_swap_labels`, `test_hook_failure_prevents_sk_call`, `test_wrong_request_id_is_denied`, and `test_expiry_during_signing_discards_signature`. Assert identical structured context throughout each request, zero fake SK calls after admission failure, and no signature after expiry. Simulate PID reuse and agent death; neither may resume an old request.
- [x] **Step 2:** Run `make test-seat-agent`; confirm failures exercise the missing hook, rather than skip because a build artifact is absent.
- [x] **Step 3:** Patch the existing signing path after its destination checks, without replacing its session parser or crypto checks. Extend upstream `regress/misc/sk-dummy/sk-dummy.c` with test-only simulation of PIN-required, wrong-PIN and touch behavior without opening devices. Keep test-only provider selection out of any future installed artifact. Verify cancellation interrupts blocked approval and clears request context and request-local PIN state on every exit.
- [x] **Step 4:** Extend disposable localhost-server fixtures from `tests/test_integration_sshd.py`, always with explicit private client configs and host pins. Start two private SSH servers representing R and D. Authenticate S → R using a separate disposable key and enable standard agent forwarding only on that connection. Run the actual onward SSH on R with its forwarded socket; assert the ordered R → D bindings reach the agent. Repeat with D representing the seated host and its pinned identity to prove the return-to-seat path. Write tests `test_allowed_return_to_seat_destination`, `test_wrong_user_rejected_before_prepare`, `test_missing_binding_rejected_before_prepare`, `test_extra_hop_rejected_before_prepare`, and `test_unlisted_host_key_rejected_before_prepare`. Assert the callback log is empty on each invalid authentication. Add `test_signature_budget_counts_returned_signatures`: after one returned signature, deny a second request even when the destination rejected the first login. Reject root at supervisor admission even in the test lab.
- [x] **Step 5:** Run `make test-seat-agent`, `make gate` and `make test`. Audit the diff against upstream. Confirm the patch touches only context admission, prompt context, completion and their necessary local IPC. If changes spread into SSH transport, crypto verification or a new remote signing protocol, stop and report that the design's small-patch assumption failed.
- [x] **Step 6:** Commit the reviewed proof after the language-required review gates. Do not install it or label it production-ready.

The ordinary software-key integration tests prove binding behavior, not FIDO verification. Simulated SK tests prove hook sequencing, not a physical PIN/touch login. Keep both limits explicit in the result.

## Task 3: Decide feasibility and define the production phase

**Files:** Create `plans/ssh-seat-signing-feasibility.md`; update this plan's completed checkboxes only after verifying the recorded evidence.

**Interfaces:** The report states `feasible` or `needs redesign`, with source pin, build command, patch size and changed upstream functions, test results, hardware-test gaps and expected ongoing patch maintenance. Link it from this plan. Preserve the owner-approved design as the authority.

- [x] **Step 1:** Review the proof against all five Review Focus cases. List any unproven requirement rather than inferring success from simulated hardware.
- [x] **Step 2:** Write the report. A `feasible` result requires an independently reviewable narrow patch, all proof tests passing and no bypass of upstream destination checks. Missing build dependencies or inconclusive tests mean feasibility remains unproven; they are not evidence of an architectural failure.
- [x] **Step 3:** If feasible, write the next concrete implementation plan around the proven hook. It must cover job CLI and configurable expiry, signature budgets, seat queue admission, agent-aware askpass, both outer connections' labels, remote per-invocation profiles, lock cancellation, installer packaging and rollback. It must also cover every acceptance test in the approved spec, including direct laptop logins and direct file transfer. Do not invent final hook interfaces before the proof establishes them.
- [x] **Step 4:** The proof remains a narrow patch; the broad-fork stop condition did not trigger. Do not fall back to unrestricted forwarding.
- [x] **Step 5:** Durable-document review and checks are complete. The feasibility report and next plan are ready. Live installation and hardware tests remain separate from this proof.

## Verification and rollback

Required proof commands are `make test-seat-agent`, `make gate`, and `make test`. Tests use isolated HOME/runtime directories, private server configs and disposable software keys. Inspect subprocess environments to confirm no desktop askpass, real agent socket or real key provider is inherited. A test skip is an unexecuted check, never a pass.

Rollback removes only the disposable lab processes, sockets and worktree-local build directory. No installed configuration needs rollback because this phase changes none. Never stop the owner's existing SSH masters or agents to make a test pass.

## Review before execution

Use native execution in this session unless the owner chooses another method. The proof is sequential and depends on one evolving upstream patch. Python implementation and review dispatch remain governed by the standing writing-python authorization.

The writing-plans workflow requires owner review of this concrete plan before implementation. This is a separate review from the approved design. After approval, run Tasks 1–3 in order and return the feasibility decision before any live rollout.

## Feasibility result

The [measured result](ssh-seat-signing-feasibility.md) supports a narrow agent hook. The [next implementation plan](ssh-seat-signing-production-implementation.md) covers the owner-facing feature and awaits review. Physical-key and installed acceptance tests remain unexecuted.

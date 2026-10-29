---
kind: plan
status: proposed
last_verified: 2026-10-29
---

# Attach command output before approval

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a released output adapter attach after verified preparation and before seat approval.

**Architecture:** Add an optional preparation observer to the existing run session. A factory injects that observer through the existing driver session-factory seam. The observer records the independently verified challenge binding, then starts the separate output pump. A wrapper closes request-owned output after failure. Neither component supplies native authority or activates production dispatch.

**Tech Stack:** System Python, standard library, pytest, ruff, basedpyright.

**Spec:** [Parallel delivery](2026-10-29-remote-privilege-parallel-delivery.md), Task F; [entry runtime](2026-10-29-privilege-entry-runtime.md).

## Global Constraints

- The observer runs only after `TargetExchangeClient.prepare` verifies the target challenge, before `seat.open`.
- Preparation and output attachment cannot approve, submit again, open or close parent routes, authenticate SSH, or query detached status.
- A callback failure stops before seat approval and preserves the existing unknown-result behavior. It does not claim confirmed nonexecution.
- Version-one root stdin remains closed. Output uses separate authenticated native endpoints; Python values cannot authorize endpoint attachment.
- Missing or substituted bindings fail closed. Expected nonce and digest come from preparation, never from a terminal result.
- Signed terminal outcomes survive output completion and cleanup failures. Losing output does not imply a command failed or permit replay.
- Native endpoint implementation and CLI activation remain separate Task F dependencies.

## Review Focus

Prove the ordering with events and a rejected native attachment. Verify that no approval follows a failed hook. Verify that signed outcomes remain available when output completion or teardown fails. Existing callers without an observer must retain their current behavior.

### Task 1: Expose the verified preparation hook

**Files:** Modify `lib/privilege_run_session.py` and `tests/test_privilege_run_session.py`.

**Interfaces:**

```python
class RunPreparationObserver(Protocol):
    def prepared(
        self, *, challenge: SignedTargetChallenge, invocation_digest: bytes
    ) -> None: ...
```

Add keyword `prepared_observer: RunPreparationObserver | None = None` to `PrivilegeRunSession.__init__`. Call it after successful preparation, inside a dedicated observer boundary that converts every `Exception` into `RunSessionUnknownOutcome`. Preserve `BaseException` process-control behavior. Preserve the original digest and exact signed challenge. The hook cannot replace either value.

- [ ] Add failing tests for verified preparation → hook → seat opening, and for both `ValueError` and `RuntimeError` hook refusals. Each refusal must produce unknown with no seat opening or target approval.
- [ ] Add a test proving a rejected target challenge never reaches the hook.
- [ ] Implement the optional hook and run `uv run pytest -q tests/test_privilege_run_session.py`.

### Task 2: Bind an output observer through the existing factory seam

**Files:** Create `lib/privilege_prepared_output.py` and `tests/test_privilege_prepared_output.py`; modify `lib/privilege_entry_contracts.py`, `lib/privilege_entry_runtime.py`, `tests/test_privilege_entry_runtime.py`, and `lib/privilege_install.py`.

**Interfaces:** `PreparedOutputObserver` implements `RunPreparationObserver` and `ReleasedOutputObserver`. `PreparedOutputSessionFactory` implements the existing `PrivilegeRunSessionFactory`. Add idempotent `close() -> None` to `ReleasedOutputObserver` and `ExecutionOutputPump`. The entry runtime closes its observer on every path after a successful factory return, including validation failure and process interruption. The factory closes partial resources when it fails before returning. Closing affects output resources only; it cannot cancel execution or change borrowed routes.

The observer accepts one scope, capability, two sinks, and an absolute local deadline. It accepts preparation once. It validates request and route identifiers, canonical challenge bytes, invocation digest, and all returned `ExecutionOutputBinding` fields. It records `ExpectedExecutionBinding` from the verified challenge before calling the capability. It starts the pump before returning to the session. The capability remains responsible for validating the opaque native context and starting concurrent bounded draining.

On the successful path, the runtime calls `completion()` before `close()` so the pump can drain through EOF before descriptor teardown. Tests assert that exact event order. Completion accepts only the same request and terminal-result binding. It calls the pump once and retains the returned completion. Closing is idempotent. Closing or completion failures produce an incomplete-output diagnostic and cannot replace a verified result or an existing unknown-result exception. Cleanup preserves an active process-control exception. A close failure after a verified terminal result sets incomplete output while retaining that signed result and command exit status. Diagnostics use fixed text, never exception content from an untrusted output endpoint.

- [ ] Add failing tests for exact binding, duplicate preparation, substituted native correlation fields, canonical challenge mismatch, start failure, wrong completion binding, and output loss after a signed terminal result. Require separate `bind_prepared()` and `start()` rejection integration tests. Each asserts zero `seat.open`, hardware approval, and target APPROVE calls.
- [ ] Add a factory integration fixture proving output starts before seat opening and every post-factory path closes only request-owned output exactly once. Include successful completion, terminal-binding rejection, driver failure, `KeyboardInterrupt`, and close failure after a signed terminal result.
- [ ] Implement the adapter without a production native capability or default CLI factory.
- [ ] Add the module's production catalogue role. Run `make gate` and focused session, driver, output-adapter, entry-runtime, and installation-inventory tests. Save exact logs.
- [ ] Obtain independent Python review before accepting this component. Production activation still requires native endpoint and isolated integration proof.

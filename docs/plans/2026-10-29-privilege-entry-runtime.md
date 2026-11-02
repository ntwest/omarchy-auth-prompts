---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Privilege entry runtime implementation plan

The entry adapter and ordinary CLI composition are implemented and component-reviewed. [Current architecture](../architecture/remote-privilege.md) records classification-before-preparation, borrowed parent routes, signed-result preservation, and output-loss handling. The [November 2 build](2026-11-02-inbox-cli-integration.md) supplies the default enrolled runtime and original-requester wrapper. Fresh runtime acceptance remains open in [Task F](2026-10-29-remote-privilege-parallel-delivery.md#task-f-integrate-validate-and-release). The checklist below retains requirements; unchecked boxes do not prove missing source. The bounded native guest proof does not establish this general adapter's complete product path.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Borrow one authenticated finite remote scope to compose an arbitrary enrolled, noninteractive root command, preserve the direct `/usr/bin/true` demo as a separate regression path, and render verified execution and output-completion facts.

**Architecture:** `PrivilegeEntryRuntime` receives an authenticated `CheckedCommandScope` containing the root-selected route, plan, and current finite parent leases created by F. It validates that borrowed scope and its remaining transport lifetime but never opens, renews, or closes a parent route. Each invocation still has a fresh request, challenge, request-owned relay, and approval. F's released driver factory owns the prepared-challenge observer that attaches the live output pump before `seat.open()`, so output is concurrent with execution and cannot deadlock a large command output behind terminal-result polling.

**Tech Stack:** System Python 3.14+ standard library, existing checked OpenSSH master, signed target exchange, pytest, Ruff, and basedpyright.

**Spec:** [Remote privilege approval design](../../plans/remote-privilege-approval-design.md) and [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md).

## Global Constraints

- The installed main release `df471d8` is the working baseline. Only the direct laptop true path has live acceptance, with main approval and key 0407.
- Transport authentication remains separate from command approval: one-hour default transport lifetime, 24-hour maximum, original expiry unchanged, and a fresh request/signature/120-second approval route per command.
- Ordinary SSH uses only an explicit approval-enabled command tree. Existing sibling processes and ordinary SSH sockets never become checked scope.
- A normal scoped command borrows F-created parent root-route leases. A verifies them but never opens, renews, replaces, or closes them. F's released driver owns request-owned relay/session/pump closure.
- A bare `privilege-seat run --on` path uses an F-created ephemeral requester scope. F owns that parent scope's creation and closure before and after the A adapter call.
- Root broker records and kernel process/cgroup membership are authoritative. Environment variables, copied descriptors, and display labels establish nothing.
- Unknown outcomes never resubmit a command or fall back to local authentication.
- Runtime Python is standard-library only. This task performs no install, service restart, hardware authentication, pin change, SSH/live probe, or full suite.
- Preserve basement root SSH restrictions, existing keys, and local authentication. Keep the fixed direct demo unchanged as a regression.
- Shared CLI/wrapper, route-classification codec, native dispatch and wire/build files, installer, and release composition are integrator-owned. F owns native/relay I/O.
- Workers use fixture malformed-input and wrong-PIN cases only. The integrator runs the serial full suite.

## Review Focus

- Absent, malformed, unavailable, expired, or uncertain scope classification refuses before verification, inspection, turn, driver, or local authentication path.
- Two commands in one borrowed parent scope retain that parent unchanged, use distinct request IDs and approvals, and cause zero parent-route open/close operations in A.
- A missing F-owned authenticated output capability refuses before preparation; it cannot silently run a command whose output would be lost or misrouted.
- A signed `EXITED` outcome preserves code 0 through 255. A signed `SIGNALED` outcome preserves signal 1 through 64 and maps to `128 + signal` only at the shared CLI process boundary.
- Loss after commitment remains unknown, preserves its request ID, and triggers no retry, local fallback, or automatic status query.
- A signed `EXITED` or `SIGNALED` result survives output loss: retain its command exit status, set `output_complete=False`, include a diagnostic, and return client exit status 74.
- A signed `NOT_STARTED` result is confirmed nonexecution, not unknown: expose it with client exit status 69. Cleanup or I/O loss never changes a known terminal result into execution-unknown.

## Baseline findings and F dependency

The current direct composition in `lib/privilege_test_remote.py` opens a 120-second root route and its exact remote counterpart, calls `TargetInvocationInspector.inspect()`, reports a fresh 16-byte ID, and calls `PrivilegeRunDriver.run()`. It accepts only signed `EXITED` 0. That demo retains its owned open/close lifecycle. The general path does not extract that lifecycle: the native broker denies reopening a route already in its lease set, so a scoped command must borrow the F-created parent scope instead.

`Invocation` fixes the cwd to `/`, uses the stock-pkexec environment policy, and records the output machine and output UID. It has no stdin or output descriptors.

`SignedTargetExecutionResult` binds the request ID, route ID, target nonce, challenge digest, outcome kind, and optional exit or signal code. It has no stream identity, bytes, length, or digest.

The native launcher forces command stdin to `/dev/null`. It inherits stdout and stderr into its broker context.

This is the approved version-1 rule: there is no interactive root command or forwarded stdin. It does not make output available to the Python entry path.

`TargetExchangeSshChannel` uses SSH stdin and stdout only for framed control traffic. It redirects SSH stderr to `/dev/null`, and its synchronous `exchange()` cannot receive output events. Existing driver, session, and result code therefore does not carry command output.

Task A owns only `lib/privilege_entry_runtime.py` and its focused tests. It owns no driver/session observer code, native code, relay-I/O implementation, or output protocol implementation.

F supplies `lib/privilege_entry_contracts.py`. That module holds the shared scope/output contracts, so A and F do not create circular imports or duplicate protocol declarations.

General execution is refused before `TargetInvocationInspector.inspect()` until F releases a compatible authenticated separate dataplane. F retains committed outcomes when that dataplane drops.

A later signed terminal result remains known even when output is incomplete. Execution is unknown only when no verified terminal result exists.

## Proposed Task 0 contract — awaiting controller acceptance

The following is a proposal, not an instruction to implement a native transport. Task 0 must freeze its version, packet/descriptor bounds, output authenticity (including whether a terminal signature binds sizes/digests), and F's released factory before A enables a production command. F owns a separate output stream; it never reuses the PTX control stream.

```python
from dataclasses import dataclass
from typing import Literal

from privilege_entry_contracts import (
    AuthenticatedStdioCapability,
    ByteSink,
    CheckedCommandScope,
    CommandScopeClassifier,
    ExecutionOutputBinding,
    OutputCompletion,
    ReleasedEntryDriver,
    ReleasedEntryDriverFactory,
    ReleasedOutputObserver,
    VerifiedRootOutputContext,
)


@dataclass(frozen=True, slots=True)
class PrivilegeEntryResult:
    request_id: bytes
    result: SignedTargetExecutionResult
    command_exit_status: int | None
    client_exit_status: int
    output_complete: bool
    diagnostic: str | None


class EntryRefused(ValueError):
    request_id: Literal[None]


class PrivilegeEntryUnknownOutcome(RunSessionUnknownOutcome):
    request_id: bytes | None


class PrivilegeEntryRuntime:
    def run(
        self,
        *,
        selected_route: SelectedRoute,
        argv: tuple[bytes, ...],
        stdout: ByteSink,
        stderr: ByteSink,
        report_request_id: Callable[[bytes], None],
    ) -> PrivilegeEntryResult: ...
```

F creates `lib/privilege_entry_contracts.py` with the shared `CheckedCommandScope` (including `checked_at_monotonic: float`), `CommandScopeClassifier`, `ByteSink`, `ExecutionOutputBinding`, `OutputCompletion`, `VerifiedRootOutputContext`, `AuthenticatedStdioCapability`, `ReleasedEntryDriver`, `ReleasedOutputObserver`, and `ReleasedEntryDriverFactory` definitions. A imports and re-exports those exact names from `lib/privilege_entry_runtime.py`; it defines only `EntryRefused`, `PrivilegeEntryUnknownOutcome`, `PrivilegeEntryResult`, and `PrivilegeEntryRuntime` there. This is a placement decision only: it changes none of the contracts or behavior above.

`CheckedCommandScope.route_id`, `local_parent_lease.route_id`, and `remote_parent_lease.route_id` each equal `selected_route.route_id`; `plan` equals `PrivateRoutePlan.from_selected_route(selected_route)`; `scope_id` is nonempty and opaque. F records `checked_at_monotonic` on the local machine before it queries either parent lease. A reads its injected local monotonic clock, rejects a nonfinite or future `checked_at_monotonic`, and converts positive elapsed time to nanoseconds by rounding up. It subtracts that value from both parent `remaining_lifetime_ns` values, rejects a negative adjusted budget, and requires each adjusted budget to be at least `120_000_000_000`. It never compares target monotonic time with local time. Classification raises `EntryRefused` with `request_id=None` for missing, expired, disconnected, malformed, stale, or uncertain state. It runs first.

`preflight()` statically verifies the released, route-bound F capability before lease verification, inspection, or any request preparation. Its absence, incompatibility, unsafe descriptor state, or failure raises `EntryRefused` with `request_id=None`. A calls `ManagedMasterProvider.verify(plan=scope.plan, lease=scope.ssh_lease, minimum_lifetime_seconds=120)` and refuses if the borrowed scope has under 120 seconds remaining. It never calls `ensure()`. F's driver/session observer calls `bind_prepared()` after verified PREPARE and before `seat.open()`, then calls `start()` with that returned binding. `verified_root_context` is opaque to Python and is F/root-issued only after root validates the original caller UID, PID, start identity, cgroup and pidfd; I/O-helper identity; root-instance identity, epoch and deadline; and every descriptor's role, device, and inode. The matching Python-visible fields are correlation values, never authority. F pumps stdout and stderr concurrently on the separate stream, with stdin closed, and `finished(result)` drains bounded EOF after a signed terminal result.

The runtime generates one nonzero 16-byte request ID after classification and capability preflight. It calls `report_request_id()` once before the driver runs. Every possible-execution failure without a signed terminal result raises `PrivilegeEntryUnknownOutcome` with that ID; Task A neither submits status nor retries. Signed `EXITED` and `SIGNALED` set `command_exit_status` to the exit code or `128 + signal` and normally use it as `client_exit_status`. If F's `observer.completion()` reports incomplete output, retain `command_exit_status`, set `output_complete=False`, retain its diagnostic, and set `client_exit_status=74`. Signed `NOT_STARTED` has `command_exit_status=None`, `client_exit_status=69`, and is exposed as confirmed nonexecution. `UNKNOWN`, `COMMITTED`, invalid status, or changed binding is execution-unknown.

## File Structure

| File | Responsibility |
| --- | --- |
| `lib/privilege_entry_contracts.py` | F-owned shared dataclasses and protocols for checked scope, output capability, opaque root context, and released driver/observer factory. |
| `lib/privilege_entry_runtime.py` | Scope/classification-first composition, parent-lease validation, F-driver construction, request reporting, and signed terminal mapping. |
| `tests/test_privilege_entry_runtime.py` | Fixture-only scope/capability refusal, borrowed-parent preservation, fresh-ID, exit/signal, and unknown tests. |

F owns `lib/privilege_entry_contracts.py`, `lib/privilege_run_driver.py`, `lib/privilege_run_session.py`, their tests, observer hooks, fixture matrix, and the actual dataplane. No Task A edit may touch those files, shared CLI/wrapper/client/router/route-client, installer, target-exchange wire, native dispatch/build, or packaging files.

### Task 1: Refuse before preparation without authoritative scope and I/O capability

**Files:**

- Create: `lib/privilege_entry_runtime.py`
- Create: `tests/test_privilege_entry_runtime.py`

**Interfaces:**

- Consumes: `CommandScopeClassifier.require_remote_command_scope`, proposed `AuthenticatedStdioCapability.preflight`, root-selected `SelectedRoute`.
- Produces: scope/capability-first refusal through `EntryRefused` with no request ID.

- [ ] **Step 1: Write failing order and freshness tests.** Add `test_missing_scope_refuses_before_verification_or_local_authentication` and `test_missing_stdio_capability_refuses_before_inspection_or_request_preparation`. Use fixtures that append `verify`, `inspect`, `turn`, `driver`, and `local-auth` when called. Assert `EntryRefused.request_id is None` and the list remains empty. Add malformed scope fixtures with a different route ID, a different plan, an empty scope ID, an expired parent lease, and a transport lease below 120 seconds. Add `test_stale_checked_scope_refuses_after_elapsed_parent_budget`: with a controlled local clock, both parent leases at `120_000_000_000` ns, `checked_at_monotonic=100.0`, and current clock `100.000000001`, assert the one-nanosecond elapsed budget makes both adjusted leases too short and no verifier or driver runs. Parametrize nonfinite, future, and elapsed-greater-than-remaining timestamps; each must refuse before inspection or request preparation.

- [ ] **Step 2: Run the refusal tests and observe failure.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py -k 'scope or stdio_capability'`

Expected: FAIL because the runtime does not exist.

- [ ] **Step 3: Implement the injected preflight boundary.** Validate route IDs, plan, finite parent leases, scope, and freshness before creating a verifier. Use only the injected local monotonic clock; subtract local elapsed time from both parent remaining-nanosecond values before the 120-second guard, and reject nonfinite, future, or negative-budget inputs. Require a supplied capability and call static `preflight(plan=...)` before lease verification or `TargetInvocationInspector.inspect()`. Do not call `ensure()`, an open/close parent-route lifecycle, `pkexec-queued`, native I/O, interactive stdin, or a local fallback.

- [ ] **Step 4: Rerun the refusal tests.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py -k 'scope or stdio_capability'`

Expected: PASS.

### Task 2: Compose a fresh approval through one borrowed parent scope

**Files:**

- Modify: `lib/privilege_entry_runtime.py`
- Modify: `tests/test_privilege_entry_runtime.py`

**Interfaces:**

- Consumes: `ManagedMasterProvider.verify`, `CheckedCommandScope`, `TargetInvocationInspector.inspect(argv: tuple[bytes, ...]) -> Invocation`, `ReleasedEntryDriverFactory`, and `PrivilegeRunDriver.run(*, request_id: bytes, invocation: Invocation) -> SignedTargetExecutionResult`.
- Produces: one inspected invocation, one fresh request ID/challenge/approval, and one `PrivilegeEntryResult`, while preserving the parent scope.

- [ ] **Step 1: Write a failing borrowed-scope composition test.** `test_two_commands_borrow_one_parent_scope_without_parent_lifecycle` uses `(b"/usr/bin/printf", b"%s", b"hello")` twice. Assert the exact A order per command: classification, capability preflight, transport verify, inspection, request report, F driver-factory/turn/seat construction, and driver run. The F fake records a fresh request-owned relay/session/pump and its closure for each call. Assert exact argv, distinct nonzero 16-byte IDs, challenges, relays, and approvals, no `ensure()` call, and zero local/remote parent-route open, renew, replace, or close calls by A.

- [ ] **Step 2: Run the composition test and observe failure.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py::test_two_commands_borrow_one_parent_scope_without_parent_lifecycle`

Expected: FAIL until the general composition exists.

- [ ] **Step 3: Implement the borrowed-scope adapter.** After the freshness guard, verify the existing transport has at least 120 seconds remaining. Inspect only the supplied argv and create a fresh request/approval through F's released driver factory each call. F creates and closes the fresh request-owned challenge/relay/session/pump. A never calls `ensure()` and never opens, renews, replaces, or closes `local_parent_lease` or `remote_parent_lease`. Do not choose a route/key/seat in this module.

- [ ] **Step 4: Keep the direct demo as regression.** Preserve `BasicRemoteTestRuntime`, its true-only parser, and its independent owned open/close behavior. Prove the borrowed-scope runtime does not call that parser or its lifecycle factories.

- [ ] **Step 5: Run focused composition tests.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py tests/test_privilege_test_remote.py -k 'entry_runtime or direct'`

Expected: PASS.

### Task 3: Render only signed terminal outcomes and preserve unknowns

**Files:**

- Modify: `lib/privilege_entry_runtime.py`
- Modify: `tests/test_privilege_entry_runtime.py`

**Interfaces:**

- Consumes: signed terminal `SignedTargetExecutionResult` and `RunSessionUnknownOutcome`.
- Produces: `PrivilegeEntryResult.command_exit_status`/`client_exit_status`, confirmed `NOT_STARTED`, or `PrivilegeEntryUnknownOutcome` with the reported ID.

- [ ] **Step 1: Write failing result tests.** `test_signed_nonzero_exit_is_returned_unchanged` uses `EXITED` 17 and asserts command/client status 17. `test_signed_signal_maps_only_at_process_boundary` uses `SIGNALED` 15 and asserts 143. `test_signed_not_started_is_confirmed_nonexecution` asserts `command_exit_status is None` and client status 69. Parametrize `UNKNOWN`, `COMMITTED`, wrong bindings, and driver-raised unknown; each raises `PrivilegeEntryUnknownOutcome` with the reported ID.

- [ ] **Step 2: Run the result tests and observe failure.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py -k 'nonzero or signal or unknown'`

Expected: FAIL until mapping exists.

- [ ] **Step 3: Implement strict mapping.** Read only verified signed state. Do not parse stdout/stderr/diagnostics or a local process code. The integrator-owned CLI prints human text; it uses `client_exit_status` and may show the retained command status when output is incomplete.

- [ ] **Step 4: Prove no action follows loss after commitment.** `test_lost_result_after_commitment_never_retries_or_falls_back` asserts one reported request, one driver call, no second route, no automatic status, and no local authentication call.

- [ ] **Step 5: Rerun result tests.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py -k 'nonzero or signal or unknown or lost_result'`

Expected: PASS.

### Task 4: Consume F's released observer through the entry factory

**Files:**

- Modify: `lib/privilege_entry_runtime.py`
- Modify: `tests/test_privilege_entry_runtime.py`

**Interfaces:**

- Consumes: controller-approved contracts from `lib/privilege_entry_contracts.py`, including `AuthenticatedStdioCapability`, `ReleasedEntryDriverFactory`, and F's `ExecutionOutputBinding`/pump implementation.
- Produces: a general runtime that passes checked scope, capability, and exact byte sinks to F's released driver factory, then receives `OutputCompletion` only from its released observer after `run()` returns; F owns output, request-owned relay/session/pump closure, and their tests.

- [ ] **Step 1: Stop if F's released contract is absent.** Do not implement a relay, wire framing, descriptor passing, polling scheme, buffer policy, observer, or authenticity rule in A. Leave Task 1's preflight refusal in place and report the missing release to the controller.

- [ ] **Step 2: Require F's release evidence before consuming it.** F's test matrix must reject every substituted original-caller UID, PID/start identity, cgroup, pidfd, I/O-helper identity, root-instance identity, epoch, deadline, descriptor role, descriptor device, and descriptor inode. It must prove that its opaque `VerifiedRootOutputContext` is root-issued only; Python-provided `ExecutionOutputBinding` fields are never authority. It must also prove `bind_prepared()` runs after verified PREPARE and before `seat.open()`, `start()` pumps separate output concurrently, and I/O loss after commitment preserves any later signed terminal result. A records this evidence as a dependency; F owns these tests.

- [ ] **Step 3: Write entry-factory fakes and consume only the approved seam.** Assert `ReleasedEntryDriverFactory` receives the exact checked scope, capability object, stdout sink, stderr sink, and seat session, then returns a driver plus `ReleasedOutputObserver`. Assert A calls `observer.completion(request_id=..., result=...)` only after signed `run()` completion, and uses its returned `OutputCompletion` to populate `PrivilegeEntryResult`. Keep `PrivilegeRunDriver.run(*, request_id, invocation)` unchanged. Do not derive, inspect, substitute, serialize, or validate `VerifiedRootOutputContext` in A; do not create an alternate SSH passenger or native substitute.

- [ ] **Step 4: Run A's released-factory tests.**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py -k 'output or stdio or released_factory'`

Expected: PASS only after F's reviewed fixture contract is released. F runs its own driver/session tests.

### Task 5: Preserve terminal results through cleanup and verify the adapter

**Files:**

- Modify: `tests/test_privilege_entry_runtime.py`

**Interfaces:**

- Consumes: completed Tasks 1–4, F's released factory, and its request-owned cleanup outcome.
- Produces: a reviewable entry-runtime commit and the F contract evidence; no shared integration edit.

- [ ] **Step 1: Write failing borrowed-parent and result-preservation tests.** Make the F fake report request-owned relay/session/pump closure trouble after signed `EXITED`; assert terminal status survives with the F diagnostic and client status 74. Make the fake fail before any signed terminal result and assert unknown retains the request ID without retry. In both cases assert all local/remote parent lifecycle close counters remain zero.

- [ ] **Step 2: Implement result preservation without parent cleanup.** A does not close parent routes. F closes request-owned relay/session/pump resources. Preserve the first unknown or process-control exception only until a signed terminal result exists. F-reported output or request-resource failure after terminal verification is diagnostic only; it cannot erase a known `EXITED`, `SIGNALED`, or `NOT_STARTED` result. Assert parent lifecycle close counters remain zero even on every failure branch.

- [ ] **Step 3: Run the scoped gate and focused tests.**

Run: `make gate`

Expected: Ruff and basedpyright PASS.

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_entry_runtime.py tests/test_privilege_test_remote.py`

Expected: PASS. Do not run a full suite, SSH/live test, install, hardware, or native lab.

- [ ] **Step 4: Request controller review and commit after F contract approval.** Supply the capability version and fixture vectors, precise outcome/cleanup evidence, and proof classification failure cannot reach local authentication.

## Self-Review: coverage and checkpoint

- Arbitrary supported argv, root-selected route use, fresh request/approval state, and the direct-demo regression are covered by Tasks 1–2.
- Transport lifetime/default/max, a distinct 120-second approval route, exact exit/signal mapping, and no-retry unknown behavior are covered by Tasks 2–3.
- Closed stdin is fixed for version 1. Separate concurrent output, opaque root context validation, and request-owned relay/session/pump closure are explicitly F-owned. Task 4 consumes them only after F's release.
- Parent leases are never closed by A. Task 5 covers zero parent lifecycle closures and terminal-result preservation.

The original Task 0 checkpoint has passed for component source. Production general-command composition still requires F's authoritative classifier and authenticated output path. The component adapter alone cannot activate that path.

## Execution Handoff

Resume at Task F's remaining production composition and acceptance. Preserve the accepted adapter and its tests. Shared CLI, wrapper, classification, native wire, and release work remain with the integrator; do not redispatch completed component tasks.

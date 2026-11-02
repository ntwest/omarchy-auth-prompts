---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Privilege lifecycle recovery Implementation Plan

Lifecycle source and activation prerequisites are substantially integrated. The [architecture](../architecture/remote-privilege.md#authentication-and-lifecycle-records-preserve-uncertainty) records later-epoch reactivation, settlement, pending/acknowledged admission, startup, and rollback ordering. Five isolated lifecycle guests passed their bounded activation/drift/reply-failure cases. Concurrent handoffs, successful-reply dispatch, crash/reboot, committed-job replacement, complete rollback, fresh-onboarding order, and supervised release acceptance remain open. Historical unchecked steps below do not establish missing implementation.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make remote privilege maintenance, reactivation, and rollback durable, monotonic, and recoverable without a running remote-privilege broker.

**Architecture:** Keep `lib/privilege_root_lifecycle.py` pure and fail closed. The installed root lifecycle helper performs fixed transitions after a native settlement boundary has closed routes and recorded every authentication and outcome. Reactivation records a root-owned, boot-bound pending transaction before it publishes `enabled`; the native broker turns that record into a durable acknowledgement before it opens admission. A broker-independent native recovery socket first proves that its direct kernel peer is outside every persisted managed scope; only then does it ask stock polkit for a new, dedicated recovery authorization and run the fixed `recover-to-disabled` operation.

**Tech Stack:** Python 3.14 standard library, existing root-owned packaging helpers, systemd, stock polkit, native broker maintenance wire, pytest, and the isolated privilege VM fixture.

**Spec:** [Remote privilege approval design](../../plans/remote-privilege-approval-design.md) and [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md).

## Global Constraints

- Preserve `pkexec-queued` classification: `MAINTENANCE`, malformed state, a missing broker, and an unknown scope still refuse before local authentication. The recovery socket accepts only a directly observed, positively unscoped kernel peer; managed, expired, closed, unreadable, or unknown scope state refuses before it asks polkit to prompt.
- Keep transport authentication separate from command approval. Do not reuse an approval, create a local PAM fallback for remote execution, or resubmit an unknown command outcome.
- The current boot hash, positive profile epoch, active-instance generation, root-policy generation, reviewed profile image and verity hashes, and authoritative broker pins must each match their own authoritative source before reactivation. Read each field from its named authority. Existing native production checks additionally require profile epoch, authority-record generation, active-instance generation, root-policy generation, and route generation to agree. Preserve those checks; retaining separate serialized fields does not permit unequal production values. No operation resets either generation or accepts `1` merely because it was the initial value.
- A transition stays in `maintenance` on every validation, preparation, policy, service, or settlement failure. Only a completed disable, rollback, or `recover-to-disabled` can publish `disabled`.
- `enabled` is not proof that admission was opened. A root-owned activation transaction must be `acknowledged` and match the current boot and complete witness before reactivation succeeds. A pending, missing, malformed, stale-boot, or mismatched transaction forces maintenance with admission closed and does not itself advance the profile epoch.
- Every rollback closes routes and settles authentication/outcomes before it unbinds the policy snapshot and restores stock polkit. It writes `disabled` next and removes `/etc/omarchy-privilege/installed` last.
- The recovery protocol is inputless apart from a fixed request frame. It uses a new stock-polkit action with `AUTH_ADMIN`, never passwordless access, `sudo`, plain `pkexec`, systemd unit management, a generic router fallback, or an arbitrary command.
- Task E changes only its reserved lifecycle, packaging, policy-transition, broker-control, hook, and focused lifecycle tests. Task F owns native broker/server changes, recovery client/server artifacts, manifests, `install-root.py`, installation tests, and router changes.
- Use fake transports, fake root backends, and the isolated VM only. Do not install, restart a live service, touch a hardware key, open SSH, or use a real PIN.

## Review Focus

- A broker that died after it created state must not be treated as an empty runtime. The recovery settler must return a terminal or durable unknown result for every authentication and outcome before policy changes continue.
- A reactivation after epoch 1 must bind the current profile epoch into the active instance and independently validate the root-policy generation against the policy record. A stale boot hash, profile, image digest, verity digest, either generation, or pin must leave maintenance in force.
- A failed policy restart or failed native settlement must leave the installed marker and maintenance refusal intact; it must not make local routing available.
- The recovery socket must reject extra bytes, descriptors, and a peer that is managed or cannot be proved unscoped from root-owned scope records. That refusal must happen before a stock-polkit authorization request, so a same-UID managed process cannot obtain local recovery authority.
- Rollback failures at each stage must preserve the marker until stock-policy restoration and the disabled write have both succeeded. A reboot during any failed stage must return to maintenance refusal.

## New assets and frozen cross-track contract

Task E names these packaging assets before code is written. Task F owns their installed-artifact catalogue and native executables:

- `privilege/packaging/omarchy-privilege-recovery.socket`, installed as `/usr/lib/systemd/system/omarchy-privilege-recovery.socket`.
- `privilege/packaging/omarchy-privilege-recovery.service`, installed as `/usr/lib/systemd/system/omarchy-privilege-recovery.service`.
- `privilege/packaging/org.omarchy.privilege.recovery.policy`, installed as `/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy`.

The socket activates a root-only native service at `/usr/libexec/omarchy-privilege/privilege-recovery-service`. The only user entry is F's fixed client `/usr/bin/privilege-recover`, which sends exactly the five bytes `PRCR` plus `0x01`, with no arguments, environment-selected paths, or transferred descriptors. It is not a `systemctl start` operation; no `org.freedesktop.systemd1.manage-units` exception is added.

F must provide these native contracts before recovery is executable:

```text
/usr/libexec/omarchy-privilege/privilege-maintenance-settle
```

It accepts no arguments, reads only root-owned broker records, closes admission and every scope, settles each pending authentication, and records every committed outcome as terminal or durable `unknown`. On success it writes exactly one line:

```text
settlement=complete active_committed_jobs=<decimal>\n
```

`<decimal>` is an unsigned decimal count with no leading zero except `0`. Any other output, nonzero exit, timeout, missing executable, or unreadable root state is refusal. The operation does not execute, retry, or authorize an invocation.

F also provides this root-only, no-argument reactivation quiescer before any policy authority is prepared:

```text
/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce
```

It first closes the old broker's admission and scopes, settles its authentication and outcome records, and reads the durable committed-job count. It never kills, cancels, retries, or reauthorizes a running root job. If the count is zero, it stops the old broker and seat, waits for the fixed broker endpoint to be absent and the old broker authority binding to be released, and returns exactly `reactivation_quiesce=ready active_committed_jobs=0\n`. If the count is positive, it leaves the jobs running and returns exactly `reactivation_quiesce=blocked active_committed_jobs=<positive decimal>\n`; `<positive decimal>` has no leading zero. Both specified records exit zero; any other output, nonzero exit, timeout, missing executable, unsafe record, or failure to prove endpoint/authority release is refusal. A blocked result is an intentional reactivation refusal: lifecycle remains maintenance and does not call `prepare_activate()`, restart polkit, replace the authority, or start a new broker. The quiescer is the only permitted replacement boundary; a later `systemctl start` is not assumed to replace an already-running broker.

F also provides the root-only, argument-free post-publish handoff:

```text
/usr/libexec/omarchy-privilege/privilege-admission-handoff
```

It may run only after durable `enabled` publication and only against a matching pending activation transaction. It reopens the fixed root broker endpoint, revalidates the complete current-policy witness against root-owned policy, enrollment, prepared authority instance, current boot, enabled mode, and that transaction, then durably acknowledges and opens admission exactly once. On success it writes exactly `admission=opened\n`; every other output, exit, timeout, missing executable, stale witness, changed policy, transaction mismatch, or already-open admission is refusal. It does not accept a route, scope, command, caller identity, or approval. Task E treats reactivation as incomplete until this acknowledgement arrives and it has reread the durable acknowledgement.

F also owns the native writer for the persistent activation transaction at:

```text
/var/lib/omarchy-privilege/activation-transaction-v1
```

The root-owned parent `/var/lib/omarchy-privilege` stays mode `0755` so the ordinary-user wrapper can read its lifecycle controls. It permits no group or other write access. The transaction remains private through its file mode `0600`; changing the parent to `0700` would block those wrapper reads. The record is a root-owned, non-symlink regular file, at most 4096 bytes, and has exactly these canonical lines in this order:

```text
version=1
state=pending|acknowledged
profile_id=<128 lowercase hex>
profile_epoch=<positive unsigned decimal>
active_instance_generation=<positive unsigned decimal>
root_policy_generation=<positive unsigned decimal>
boot_sha256=<64 lowercase hex>
root_policy_sha256=<64 lowercase hex>
public_enrollment_sha256=<64 lowercase hex>
authority_instance_sha256=<64 lowercase hex>
```

`profile_epoch` and `active_instance_generation` must match each other because the existing transition binds those two values; `root_policy_generation` is read separately and must match root policy and witness. Existing native guards also require it to equal profile epoch and active-instance generation. The 128-character profile field is the existing 64-byte `ProfileId` encoding used by `lifecycle.py`, `policy-transition`, and native `decode_hex(..., 64U)`; every remaining `*_sha256` field is 64 lowercase hex characters. F adds `privilege/native/activation_transaction.hpp`, `privilege/native/activation_transaction.cpp`, `privilege/native/reactivation_quiesce.cpp`, `tests/native/privilege/activation_transaction_test.cpp`, `tests/native/privilege/reactivation_quiesce_test.cpp`, `tests/fixtures/privilege/activation-transaction-v1.json`, and `tests/fixtures/privilege/reactivation-quiesce-v1.json`. The quiesce fixture has exact rows `ready-live-old-broker`, `ready-dead-broker-durable-state`, `blocked-one-active-job`, `blocked-many-active-jobs`, `unsafe-state`, and `timeout`; each records either the fixed stdout and exit or the expected timeout, plus whether the broker/seat stop was attempted, whether the endpoint and authority release were proved, and whether a job kill/cancel was attempted. Only the two `ready-*` rows may expect replacement readiness, and every row requires `job_kill_attempted=false`. F also installs this root-only, no-argument native producer:

```text
/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin
```

It may run only while lifecycle mode is `maintenance`, the prepared authority and current witness are secure and mutually matching, and the broker endpoint is running with admission closed. It obtains all record fields from those root-owned sources, not Python arguments or environment, and atomically replaces a prior transaction only under those prerequisites. It writes `state=pending`, then returns exactly `activation=pending\n`. The writer must use a root-owned no-follow directory descriptor, make a same-directory `0600` temporary file, write the complete canonical record, `fsync` it, verify ownership and mode, atomically rename it into place, and `fsync` the directory. It never updates the file in place.

The handoff performs a serialized transaction with the broker admission gate closed: it validates a current-boot `pending` record against the full witness and durable enabled mode; atomically rewrites only `state=acknowledged` using the same writer; opens the broker gate only after that durable rewrite; then emits `admission=opened\n`. The route gate must require both its own open state and the matching durable `acknowledged` record, so it cannot admit during a pending transaction. If opening the gate or reporting completion fails, F closes the gate and atomically restores `pending`; if that restoration cannot be proved, it returns refusal and Task E writes maintenance. The native gate and writer share one root-side serialization lock, so two handoffs cannot race. The acknowledgement is durable before the success reply, but an acknowledgement is never accepted blindly after a boot.

F updates the installed boot guard contract, currently reached through `omarchy-privilege-boot-disable.service`, to call the fixed `boot-guard` lifecycle operation before login. It secure-reads the marker, mode, transaction, policy, and current boot. With a valid retained `disabled\n` mode it returns without route closure, settlement, or epoch mutation. If the guard is reinvoked within the same boot, it may retain `enabled` only when it finds a current-boot `acknowledged` transaction, a matching live witness, and an already-open broker gate; it does not rerun the pending-only handoff. Any pending, missing, malformed, mismatched, stale-boot, or gate-closed transaction writes `maintenance`, keeps admission closed, and performs no native maintenance transition or profile-epoch change. A real reboot always changes `/proc/sys/kernel/random/boot_id`, so an old acknowledgement is stale and the boot guard always selects maintenance rather than accepting the old enabled activation. A later explicit `reactivate()` creates a new pending record using that new boot and obtains a new acknowledgement.

F also adds `privilege/native/recovery_admission.hpp`, `privilege/native/recovery_admission.cpp`, `privilege/native/recovery_service_main.cpp`, `privilege/native/recovery_client_main.cpp`, `tests/native/privilege/recovery_admission_test.cpp`, and `tests/fixtures/privilege/recovery-admission-v1.json`. The native API is fixed as follows:

```cpp
enum class RecoveryAdmission : std::uint8_t { admit, refuse };

[[nodiscard]] auto classify_recovery_peer(const KernelPeer &peer)
    -> Result<RecoveryAdmission>;
[[nodiscard]] auto serve_recovery_connection(KernelPeer &peer)
    -> Result<Bytes>;
```

`classify_recovery_peer` reads only fixed root-owned state and never accepts a PID, UID, cgroup, route, request, or record path parameter. It first reads the root-owned administrator enrollment, derives its sole permitted recovery identity `ntw` and UID, and refuses unless that identity equals the captured peer's real UID before it reads scope state or asks polkit. `serve_recovery_connection` accepts only the five-byte request above, calls `classify_recovery_peer` first, and returns a fixed reply without transferring descriptors. The native server must capture its own direct `KernelPeer` with `SO_PASSCRED` and `SO_PASSPIDFD`; it must derive UID, PID/start identity, pidfd, and cgroup from that peer, then inspect the root-owned 0600 scope records. The record format already persists requester, launcher, cgroup identity, profile epoch, and policy generation. Only a positive unscoped result may proceed. A matching active, expired, closed, or malformed record, an unreadable record directory, a dead or changed pidfd, and every ambiguous cgroup result return a fixed refusal before a polkit request. The fixture JSON has named cases `unscoped`, `non-ntw`, `active`, `expired`, `closed`, `missing`, `malformed`, `cgroup-mismatch`, `pid-reuse`, and `broker-down` with expected admission and `polkit_called` booleans.

After that admission check, the native service constructs the `unix-process` authorization subject solely from its captured peer, asks stock polkit for `org.omarchy.privilege.recover` with a fresh interactive `AUTH_ADMIN` request, and on success executes only `/usr/libexec/omarchy-privilege/install-root.py recover-to-disabled` with an empty environment and no arguments. Python receives neither a caller identity nor an authorization result and grants no authority. The native admission boundary, not a subject field in policy JavaScript, limits this service to the root-enrolled `ntw` identity; the custom policy action only requires `AUTH_ADMIN` and has no cached-keep authorization. The service replies with `PRCA` plus `0x01` only after the fixed lifecycle operation succeeds, otherwise `PRCR` plus `0x01` and a typed refusal. F fixture vectors must cover non-`ntw`, unscoped, active scope, expired scope, closed scope, missing record, malformed record, cgroup mismatch, PID reuse, and broker-down settlement.

The Python-facing boundary is frozen as follows:

```python
@dataclass(frozen=True, slots=True)
class BrokerSettlement:
    admission_closed: bool
    scopes_closed: bool
    authentication_settled: bool
    outcomes_settled: bool
    active_committed_jobs: int

@dataclass(frozen=True, slots=True)
class ReactivationQuiescence:
    replacement_ready: bool
    active_committed_jobs: int

@dataclass(frozen=True, slots=True)
class CurrentPolicyWitness:
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str

@dataclass(frozen=True, slots=True)
class PreparedActivation:
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    authority_instance_sha256: str

@dataclass(frozen=True, slots=True)
class ActivationTransaction:
    state: Literal["pending", "acknowledged"]
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str

class Backend(Protocol):
    def settle_broker(self) -> BrokerSettlement: ...
    def quiesce_for_reactivation(self) -> ReactivationQuiescence: ...
    def current_policy_witness(self) -> CurrentPolicyWitness: ...
    def begin_activation_transaction(self) -> ActivationTransaction: ...
    def activation_transaction(self) -> ActivationTransaction: ...
    def admission_handoff(self) -> None: ...

class Lifecycle:
    def reactivate(self) -> None: ...
    def boot_guard(self) -> int: ...
    def maintenance(self) -> int: ...
    def disable(self) -> int: ...
    def rollback(self) -> int: ...
    def recover_to_disabled(self) -> int: ...
```

`CurrentPolicyWitness` is a frozen Python dataclass with `profile_id: str`, `profile_epoch: int`, `active_instance_generation: int`, `root_policy_generation: int`, `boot_sha256: str`, `root_policy_sha256: str`, `public_enrollment_sha256: str`, and `authority_instance_sha256: str`. F's broker creates `/run/omarchy-privilege-broker/current-policy-witness-v1` only after it has loaded the root-owned policy, enrollment, and prepared authority instance while keeping admission closed. The file is a root-owned, non-symlink regular file with mode `0600`, maximum 4096 bytes, and canonical eight-line `key=<value>\n` content in the dataclass field order. Its `profile_id` is exactly 128 lowercase hex characters; every `*_sha256` value is exactly 64 lowercase hex characters. `SystemBackend.current_policy_witness()` opens it no-follow, validates ownership/mode/size/order/hex shapes, and compares it to secure reads of `/etc/omarchy-privilege/root-policy-v1.json`, `/etc/omarchy-privilege/public-enrollment-v2.json`, the prepared instance, and current boot. It rejects any mismatch. `ActivationTransaction` has the same eight witness fields plus its fixed state. `SystemBackend.activation_transaction()` applies the same no-follow checks to the durable record, rejects a noncanonical, unsafe, missing, duplicate, reordered, stale-boot, or nonmatching value, and verifies the record equals the witness. `begin_activation_transaction()` accepts only F's exact `activation=pending\n` reply and then rereads a matching pending record. `admission_handoff()` accepts only F's exact `admission=opened\n` reply, and `reactivate()` then rereads a matching acknowledged record before it succeeds. The handoff independently repeats complete validation after `publish_enabled()` and before opening admission. Tests cover 64-, 127-, and 129-character profile IDs; stale profile, profile epoch, active-instance generation, root-policy generation, boot, either policy digest, authority-instance digest, unsafe file, missing file, duplicate key, and reordered field. A parser fixture may retain unequal serialized values. Production evidence must refuse any inequality between profile epoch, active-instance generation, and root-policy generation, even if each value matches a separate input file.

`settle_broker()` uses the live broker when available and the F-owned fixed settler when it is not. It returns only after all four boolean confirmations are true; otherwise it raises `LifecycleError`. `quiesce_for_reactivation()` accepts only the two exact quiescer records above. It returns `replacement_ready=True, active_committed_jobs=0` only after the old endpoint and authority binding are gone. It returns `replacement_ready=False` only for the positive-count blocked record, leaves those jobs untouched, and makes `reactivate()` refuse while retaining maintenance. Task F alone exposes installed `rollback` and `recover-to-disabled` commands through `install-root.py`; Task E's lifecycle helper accepts the fixed operation values once F wires them. `activate-profile` becomes the F-owned installed spelling for reactivation and must work after the first epoch without erasing any state.

## File structure

- Modify: `lib/privilege_root_lifecycle.py` — model post-maintenance admission evidence and exact pure action order without adding filesystem or service effects.
- Modify: `privilege/packaging/lifecycle.py` — parse the fixed settlement result, validate monotonic reactivation, run ordered maintenance/disable/rollback/recovery transitions, and expose fixed CLI operations.
- Modify: `privilege/packaging/policy-transition` — accept any validated positive current generation, preserve maintenance on failure, and bind the activated instance to that generation.
- Modify: `privilege/packaging/broker-control.py` — parse only the fixed settlement command/result at the Python boundary; retain the existing read-only maintenance-status contract where it is still useful.
- Modify: `privilege/packaging/privilege-policy-maintenance.hook` — enter maintenance before affected package changes and never publish disabled merely because the hook ran.
- Modify: `tests/test_privilege_maintenance.py` — pure lifecycle status/action/order regression coverage.
- Modify: `tests/test_privilege_lifecycle_executor.py` — fake-backend transition, settlement, reactivation, rollback, and recovery-entry coverage.
- Modify: `tests/test_privilege_policy_transition.py` — post-maintenance generation and failure-order coverage.
- Create: `tests/test_privilege_lifecycle_recovery.py` — isolated service and broker-down fixture proof, without systemd, polkit, or hardware access.
- Task F owns `privilege/packaging/install-root.py`, the three named recovery packaging assets, native recovery sources/tests, manifests, `tests/test_privilege_install.py`, and all VM guest/build plumbing. Task E supplies frozen contracts and focused fake-backend evidence to F.

### Task 1: Freeze pure lifecycle states and terminal settlement

**Files:**
- Modify: `lib/privilege_root_lifecycle.py`
- Modify: `tests/test_privilege_maintenance.py`

**Interfaces:**
- Consumes: `LifecycleStatus`, `LifecycleOperation`, and root-owned control-file inspection.
- Produces: `BrokerSettlement`, `LifecycleOperation.REACTIVATE`, `LifecycleOperation.RECOVER_TO_DISABLED`, and pure plans whose action values express settlement before any policy unbind.

- [ ] **Step 1: Write failing pure planner tests for post-maintenance reactivation and broker-down recovery**

```python
assert plan.actions == (
    LifecycleAction.PERSIST_MAINTENANCE_REFUSAL,
    LifecycleAction.CLOSE_SCOPES,
    LifecycleAction.SETTLE_AUTHENTICATION,
    LifecycleAction.SETTLE_OUTCOMES,
    LifecycleAction.UNBIND_POLICY,
    LifecycleAction.RESTORE_STOCK_POLKIT,
    LifecycleAction.WRITE_DISABLED_AFTER_CLOSURE,
    LifecycleAction.REMOVE_INSTALLED_MARKER_LAST,
)
assert refused_reactivation.routing is RoutingDecision.REFUSE
```

Test enabled, maintenance, disabled, malformed, absent-broker, unsafe-control, and epoch-greater-than-one fixture records. Assert that planner calls remain read-only.

- [ ] **Step 2: Run the focused pure lifecycle tests and confirm the new cases fail**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_maintenance.py`

Expected: FAIL because post-maintenance operations and terminal settlement are not modeled.

- [ ] **Step 3: Add the pure states, evidence types, and ordered plans in `lib/privilege_root_lifecycle.py`**

Keep the module mutation-free. Make `REACTIVATE` require maintenance plus verified reactivation evidence; make `RECOVER_TO_DISABLED` and `ROLLBACK` place `CLOSE_SCOPES`, `SETTLE_AUTHENTICATION`, and `SETTLE_OUTCOMES` before `UNBIND_POLICY` and `RESTORE_STOCK_POLKIT`; place the disabled write before marker removal.

- [ ] **Step 4: Re-run the focused pure lifecycle tests**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_maintenance.py`

Expected: PASS.

- [ ] **Step 5: Commit the pure lifecycle contract**

```bash
git add lib/privilege_root_lifecycle.py tests/test_privilege_maintenance.py
git commit -m "feat: model recoverable privilege lifecycle transitions"
```

### Task 2: Implement monotonic reactivation and terminal maintenance settlement

**Files:**
- Modify: `privilege/packaging/lifecycle.py`
- Modify: `privilege/packaging/broker-control.py`
- Modify: `privilege/packaging/policy-transition`
- Modify: `tests/test_privilege_lifecycle_executor.py`
- Modify: `tests/test_privilege_policy_transition.py`

**Interfaces:**
- Consumes: Task 1's `BrokerSettlement`, Task F's `privilege-maintenance-settle`, `privilege-reactivation-quiesce`, `privilege-activation-transaction-begin`, and `privilege-admission-handoff` outputs, plus `ReactivationQuiescence`, `CurrentPolicyWitness`, and `ActivationTransaction`.
- Produces: `Lifecycle.reactivate() -> None`, `Lifecycle.boot_guard() -> int`, `Lifecycle.settle_broker() -> BrokerSettlement`, `Transition.prepare_activate(arguments: Sequence[str]) -> PreparedActivation`, and `Transition.publish_enabled(prepared: PreparedActivation) -> None` with active-instance generation bound to the current profile epoch. `reactivate()` returns only after it has reread the fixed durable admission acknowledgement.

- [ ] **Step 1: Write failing executor tests for an epoch-2 reactivation and each rejected evidence mismatch**

```python
backend.epoch = b"2\n"
backend.active_instance_generation = 2
backend.root_policy_generation = 41
_lifecycle(module, backend).reactivate()
assert backend.mode == b"enabled\n"
assert backend.events.index("reactivation-quiesce") < backend.events.index("prepare-activation")
assert backend.events.index("broker-endpoint-absent") < backend.events.index("prepare-activation")
assert backend.events.index("prepare-activation") < backend.events.index("start:omarchy-privilege-broker.service")
assert backend.events.index("current-policy-witness") < backend.events.index("publish-enabled")
assert backend.events.index("activation-transaction-begin") < backend.events.index("publish-enabled")
assert backend.events.index("publish-enabled") < backend.events.index("admission-handoff")
assert backend.events.index("admission-handoff") < backend.events.index("activation-transaction-ack")
```

Cover mismatched boot hash, profile ID, image hash, verity hash, active-instance generation, root-policy generation, enrolled pin, stale manifest state, an epoch reset, malformed settler output, a missing settler, and a nonterminal settlement. Add quiescer fixtures for a live old broker, a dead broker with durable state, an absent endpoint after a clean stop, an unsafe state record, a timeout, and one or more active committed root jobs. For every positive job count, assert no kill/cancel command, no `prepare_activate()`, no polkit restart, no new broker start, no transaction write, no epoch mutation, and retained maintenance. Include a passing case where root-policy generation differs from profile epoch but matches the policy record expected by the F witness. Prove the authority instance and witness exist while mode remains maintenance; services start ready with admission closed; a matching `pending` transaction is durable before `enabled`; and a matching `acknowledged` transaction is reread before a remote admission succeeds. Test pending/missing/corrupt/reordered/witness-mismatched/stale-boot transactions, handoff refusal, handoff timeout, a handoff reply without a durable acknowledgement, and reboot after each side of publish. Each failure must leave `mode == b"maintenance\n"`, retain closed admission, and start no admitted route service without silently calling a policy-maintenance transition or mutating the epoch.

- [ ] **Step 2: Run the focused lifecycle and policy-transition tests and confirm failure**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lifecycle_executor.py tests/test_privilege_policy_transition.py`

Expected: FAIL because `initial_activate()` requires epoch 1 and the current maintenance status cannot settle a dead broker.

- [ ] **Step 3: Replace epoch-1-only activation with `reactivate()` in `privilege/packaging/lifecycle.py`**

Validate secure root-owned files first. Require `installed\n`, `maintenance\n`, a positive current epoch, a reviewed pending profile, and current boot hash. Require the reviewed image and verity pair to match the policy profile; require root-policy generation to match the root-policy record and F's current-policy witness independently, and require the existing common-generation equality; and require authoritative pins in root policy and public enrollment to match. Before `prepare_activate()`, call `quiesce_for_reactivation()`. A ready result proves the old broker and seat are stopped, their fixed endpoint is absent, their old authority binding is released, and no committed root job is active. A blocked positive count is a terminal refusal for this attempt: leave maintenance and return without killing a job or replacing policy, authority, or broker. Pass the current profile epoch as the active-instance generation to `policy-transition` only after that ready result. Then call `prepare_activate()` to mount/bind/restart stock polkit, create and verify the authority instance, and retain `maintenance`. Prepare the cgroup and start a replacement broker and seat only after the old endpoint was proved absent. Require active services and a new `CurrentPolicyWitness` whose authority-instance digest equals the prepared instance, so `systemctl start` cannot satisfy the check by leaving an old broker running. Then call F's no-argument begin command and reread the matching durable `pending` transaction. Only after all fields match may `publish_enabled()` durably change lifecycle mode. Immediately invoke the fixed F handoff and accept completion only on `admission=opened\n` followed by a matching durable `acknowledged` reread. If any step fails, times out, or finds a malformed, missing, stale, pending, or mismatched transaction, first persist maintenance, then call the fixed settler to close admission/scopes and settle records; do not call the epoch-advancing native maintenance transition. If that settler fails, leave persisted maintenance and return the failure. Never report an enabled phase or permit remote admission until the acknowledged record and handoff both exist. It never starts an admitted route before a verified active authority and acknowledged handoff exist.

- [ ] **Step 4: Make `broker-control.py` decode the fixed settlement and reactivation-quiesce results**

Add no-argument fixed-command parsers for `settlement=complete active_committed_jobs=<decimal>\n` and the two `reactivation_quiesce` records. Reject descriptors, ancillary data, unknown fields, leading-zero counts, duplicate/partial records, timeouts, nonzero exits, and every missing boolean confirmation. The ready record must have exactly zero jobs; the blocked record must have a positive count and return `ReactivationQuiescence(replacement_ready=False, ...)`, not an exception that triggers replacement. Do not turn `active_committed_jobs` into proof that authentication or outcomes settled, and never issue a kill/cancel command from either parser.

- [ ] **Step 5: Preserve the existing active-instance generation binding in `policy-transition`**

Retain its current boot/image/verity/profile/package checks and its existing equality between activation generation and securely read `profile-epoch`. Split its activation into `prepare_activate()` and `publish_enabled()`; the former creates and verifies the active authority instance but leaves `mode` as maintenance, while the latter accepts only that verified prepared instance and writes enabled after the matching pending transaction exists and before the separate F admission handoff. Do not add a root-policy-generation equality rule. Extend tests for epoch 2+, active-instance reset, stale boot, changed profile, failure between prepare and transaction begin, failure between transaction begin and publish, handoff failure after publish, reboot between publish and acknowledgement, and a service that is active but not admission-open. Keep maintenance persisted before any mount, bind, daemon reload, or polkit restart.

- [ ] **Step 6: Re-run the focused lifecycle and policy-transition tests**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lifecycle_executor.py tests/test_privilege_policy_transition.py`

Expected: PASS.

- [ ] **Step 7: Commit the monotonic reactivation boundary**

```bash
git add privilege/packaging/lifecycle.py privilege/packaging/broker-control.py privilege/packaging/policy-transition tests/test_privilege_lifecycle_executor.py tests/test_privilege_policy_transition.py
git commit -m "feat: reactivate privilege policy after maintenance"
```

### Task 3: Make disable and rollback execute the required order

**Files:**
- Modify: `privilege/packaging/lifecycle.py`
- Modify: `tests/test_privilege_lifecycle_executor.py`

**Interfaces:**
- Consumes: Task 2 terminal settlement and the fixed `Lifecycle.rollback() -> int` operation.
- Produces: fixed lifecycle operations for Task F to expose through its installed `install-root.py` boundary.

- [ ] **Step 1: Write failing event-order tests for disable, rollback, and every failed rollback stage**

```python
assert events.index("settle-broker") < events.index("policy-maintenance")
assert events.index("policy-maintenance") < events.index("write-disabled")
assert events.index("write-disabled") < events.index("remove:installed")
```

Inject failures after maintenance persistence, route closure, authentication settlement, outcome settlement, policy unbind, stock-polkit restart, disabled write, and marker removal. Assert a failure before the disabled write leaves maintenance and the marker; a failure after that write cannot remove the marker early. Add reboot guard and recovery fixtures where a secure existing `disabled\n` mode with a retained marker returns success before route closure, settlement, native maintenance, or epoch mutation.

- [ ] **Step 2: Run executor tests and confirm failure**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lifecycle_executor.py`

Expected: FAIL because rollback is listed but not executable and disable does not require durable outcome settlement.

- [ ] **Step 3: Implement `disable()`, `rollback()`, and `recover_to_disabled()` as fixed transitions**

For `disable()` and `recover_to_disabled()`, first secure-read lifecycle controls. If the installed marker is valid and mode is already `disabled\n`, return zero jobs immediately: do not write maintenance, close routes, settle, invoke native maintenance, or advance the profile epoch. Otherwise all three transitions persist maintenance, stop the seat, call `settle_broker()`, enter native maintenance to unbind policy and restore stock polkit, then write disabled. Only `rollback()` removes the installed marker, and it does so last. `recover_to_disabled()` uses the non-idempotent order only when it must reach disabled and preserves the marker so a later reviewed reactivation remains possible. Do not stop a committed job, infer its outcome, or treat a missing broker as empty runtime.

- [ ] **Step 4: Hand F the installed-entry contract without editing its files**

Provide Task F the exact helper operation values `reactivate`, `boot-guard`, `rollback`, and `recover-to-disabled`; require its `install-root.py` bridge to keep the real/effective-root check, marker validation, fixed helper path, empty environment, null stdin, bounded timeout, and rejection of every extra argument. `boot-guard` must call Task E's no-epoch-mutation guard rather than `disable()` or `maintenance()`. Task E does not edit `install-root.py` or its tests.

- [ ] **Step 5: Re-run executor tests**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lifecycle_executor.py`

Expected: PASS.

- [ ] **Step 6: Commit executable rollback ordering**

```bash
git add privilege/packaging/lifecycle.py tests/test_privilege_lifecycle_executor.py
git commit -m "feat: execute ordered privilege rollback"
```

### Task 4: Package the broker-independent fixed recovery entry

**Files:**
- Modify: `privilege/packaging/privilege-policy-maintenance.hook`
- Create: `tests/test_privilege_lifecycle_recovery.py`

**Interfaces:**
- Consumes: Task 3's lifecycle contract and Task F's direct-peer admission, recovery socket, and native settler fixtures.
- Produces: Task E fake-backend proof that recovery starts only after F's positive original-peer admission and fresh stock-polkit authorization; Task F owns the real socket, service, policy action, and installed entry.

- [ ] **Step 1: Write failing recovery-entry fixture tests**

```python
assert admission(peer=managed_scope) is RecoveryAdmission.REFUSE
assert polkit.calls == []
assert admission(peer=unscoped) is RecoveryAdmission.ADMIT
assert polkit.calls == ["org.omarchy.privilege.recover"]
assert recovery_result.route is not RoutingDecision.LOCAL
```

Use an F-provided admission-vector fixture, a fake direct kernel peer, fake stock-polkit boundary, and fake settler. Test broker down after runtime creation, maintenance mode, malformed mode, managed scope, expired scope, closed scope, missing/malformed scope record, cgroup mismatch, PID reuse, non-`ntw` peer, rejected stock authentication, and settler refusal. Each managed or unknown case must prove that no polkit call happened. Assert no test calls `pkexec-queued`, `pkexec`, `sudo`, a shell, systemd unit management, or an execution dispatcher.

- [ ] **Step 2: Run the recovery-entry tests and confirm failure**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lifecycle_recovery.py`

Expected: FAIL because no direct-peer recovery admission contract exists.

- [ ] **Step 3: Add only the Task E lifecycle and hook behavior**

Keep `recover_to_disabled()` inputless and callable only from the installed root helper that F owns. It must retain the required close/settle/unbind/restore/disabled order. Do not add a router exception, environment switch, shell bridge, or argv channel. F alone adds the socket activation, native client/server, custom policy action, and artifact registration.

- [ ] **Step 4: Keep maintenance durable through package transactions**

Change the hook only as needed to call installed `maintenance` before relevant policy/helper/authority writes and abort the transaction on failure. It must not call recovery, reactivate, disable, or rollback automatically. The recovery policy action remains a stock-polkit action during snapshot unbind; F verifies its artifact is included in both reviewed and underlying source views.

- [ ] **Step 5: Re-run the recovery-entry tests**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lifecycle_recovery.py`

Expected: PASS.

- [ ] **Step 6: Commit the fixed recovery packaging**

```bash
git add privilege/packaging/privilege-policy-maintenance.hook tests/test_privilege_lifecycle_recovery.py
git commit -m "feat: add broker-independent privilege recovery"
```

### Task 5: Prove the transition matrix in isolated fixtures

**Files:**
- Modify: focused Task E tests as failures expose gaps

**Interfaces:**
- Consumes: Tasks 1–4 and Task F's real `privilege-maintenance-settle`, direct-peer admission vectors, and VM fixture integration.
- Produces: Task E acceptance assertions and an exact fixture matrix for Task F to run; no live-machine claim.

- [ ] **Step 1: Add failing isolated VM assertions for each transition and interruption point**

Cover epoch 1 to 2 reactivation, epoch 2 to 3 reactivation, stale generation/boot/profile/pin rejection, policy restart failure, broker death after state creation, committed outcome settlement, reboot in maintenance, `recover-to-disabled`, rollback marker-last ordering, and ordinary local authentication only after disabled state. Add a disabled-with-marker reboot-guard fixture and a repeated recovery fixture that both leave profile epoch unchanged. Before each reactivation, prove the old broker was quiesced, its endpoint absent, and its authority released before policy preparation; prove a positive active committed-job count neither kills the job nor starts policy/authority/broker replacement and leaves maintenance. Cover an atomic pending-record write before publish, successful acknowledged-record reread before remote admission, a same-boot guard reinvocation that accepts only a matching acknowledgement and already-open gate, handoff refusal/timeout after durable publish that returns mode to maintenance, and every crash/reboot point: before pending, after pending before publish, after publish before acknowledgement, and after acknowledgement. Reject 64-, 127-, and 129-character profile fields in transaction/witness/policy fixtures and accept only 128 lowercase hex. On a fresh boot all pre-reboot transactions have a different boot hash and must select maintenance with admission closed, even an acknowledged record; no case may reuse that old acknowledgement. Assert each boot guard path has no epoch mutation unless the fixture separately invokes a new planned native-maintenance transition. Assert managed and unknown scope fixture calls remain refusal paths.

- [ ] **Step 2: Run the focused Python fixture suite before VM work**

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_maintenance.py tests/test_privilege_lifecycle_executor.py tests/test_privilege_lifecycle_recovery.py tests/test_privilege_policy_transition.py`

Expected: PASS before enabling the VM opt-in.

- [ ] **Step 3: Hand F the isolated guest phases and expected evidence without editing F-owned files**

Use only the disposable QEMU image and synthetic root state. Do not pass through USB, host SSH credentials, host PAM files, or a real key. Ask F to record `recovery_admission_before_polkit`, `recovery_settler_completed`, `reactivation_old_broker_quiesced`, `reactivation_old_endpoint_absent`, `reactivation_old_authority_released`, `reactivation_active_jobs_not_killed`, `reactivation_active_jobs_refuse_replacement`, `epoch_monotonic`, `generation_equality_preserved`, `profile_id_width_128_only`, `maintenance_survives_reboot`, `disabled_reboot_epoch_unchanged`, `repeated_recovery_epoch_unchanged`, `activation_pending_before_publish`, `activation_ack_durable_before_remote_admission`, `admission_opened_after_handoff_ack`, `handoff_failure_restores_maintenance`, `reboot_pending_keeps_admission_closed`, `reboot_publish_before_ack_keeps_admission_closed`, `reboot_old_ack_keeps_admission_closed`, `boot_guard_epoch_unchanged_without_planned_maintenance`, `stock_polkit_restored_before_disabled`, `installed_marker_removed_last`, and `unknown_scope_never_local` as separate evidence fields.

- [ ] **Step 4: Run the isolated VM lifecycle suite**

Run: `OMARCHY_PRIVILEGE_LAB=1 OMARCHY_AUTH_PROMPTS_TEST=1 make test-privilege-native SUITE=install-disable`

Expected: PASS with only fixture identities and the listed lifecycle evidence. If Task F's native settler or direct-peer admission is not yet integrated, keep this step blocked rather than substituting a live or one-off reset.

- [ ] **Step 5: Run the Task E gate and scoped tests**

Run: `make gate`

Expected: Ruff and basedpyright PASS.

Run: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_maintenance.py tests/test_privilege_lifecycle_executor.py tests/test_privilege_lifecycle_recovery.py tests/test_privilege_policy_transition.py`

Expected: PASS.

- [ ] **Step 6: Commit isolated lifecycle evidence**

```bash
git add tests/test_privilege_maintenance.py tests/test_privilege_lifecycle_executor.py tests/test_privilege_lifecycle_recovery.py tests/test_privilege_policy_transition.py
git commit -m "test: prove privilege lifecycle recovery in fixtures"
```

## Dependency and stop checkpoint

Task E can implement and test the pure lifecycle, parser, hook, fake-backend transaction reader, and fake-backend order now. It cannot claim broker-down recovery, isolated VM acceptance, reactivation, or release readiness until Task F delivers and tests `/usr/libexec/omarchy-privilege/privilege-maintenance-settle`; `/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce` and its no-kill active-job refusal; `/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin` and its atomic root-owned writer; `/usr/libexec/omarchy-privilege/privilege-admission-handoff`; the boot-guard bridge; the direct-peer recovery socket and its native admission vectors; the custom stock-polkit recovery action; installed-artifact wiring; and fixture proof that managed or unknown original callers are rejected before a polkit prompt, an old broker cannot survive replacement, no remote admission occurs before a matching durable acknowledgement, and no old boot acknowledgement is accepted.

That stop gate governed the original plan-review checkpoint. The source prerequisites are now integrated. Continue remaining isolated acceptance through Task F; installation, service restarts, physical authentication, and live rollout remain a separate supervised stage.

## Plan self-review

- **Spec coverage:** Tasks 1–5 cover monotonic profile epoch and active-instance generation validation, independent root-policy generation validation, maintenance refusal, settlement, stock-policy restoration, marker-last rollback, direct-peer recovery admission, and isolated proof.
- **Step scan:** Every task starts with a named failing test, gives fixed signatures or exact values where needed, then names the command that proves the result.
- **Type consistency:** `BrokerSettlement` is the sole settlement result and `ActivationTransaction` is the sole activation-admission evidence; `reactivate`, `boot_guard`, `rollback`, and `recover_to_disabled` use the signatures fixed above.
- **Review Focus:** Task 2 tests stale reactivation evidence, separate generation inputs with equality preserved, and durable activation acknowledgement; Task 3 tests each rollback boundary; Task 4 tests original-peer refusal before authorization; Task 5 tests transaction interruption, reboot, and VM transitions.
- **Proportion:** The plan fixes interfaces and observable behavior without prescribing internal implementation bodies.

## Execution Handoff

The component and native prerequisites are integrated. Resume at the remaining lifecycle fault/reboot, committed-job, fresh-onboarding, and rollback acceptance. The opening status summary and intent map define current scope; earlier planning checkpoints do not require rebuilding accepted source.

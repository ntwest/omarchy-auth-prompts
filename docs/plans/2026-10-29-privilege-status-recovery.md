---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Detached privilege-status recovery implementation plan

Native verification, requester-proof codecs, and separate pinned target/requester relay adapters are implemented and component-tested. Production relay resolution and ordinary CLI result mapping are also implemented and component-tested. Their failures remain Unknown without route creation, implicit authentication, or command resubmission. The resolver takes generation from root-owned v3 enrollment. Replacement-process end-to-end acceptance remains open. See the [intent map](../context/intent-map.md), [November 2 build](2026-11-02-inbox-cli-integration.md), and `lib/privilege_status_runtime.py`. Historical unchecked tasks below preserve requirements, not a missing-source inventory.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover one existing remote root-command result without starting a command, route, SSH authentication, or approval.

**Architecture:** The client sends a bounded two-stage PSRQ/PSRS request through existing pinned fixed relays. It asks the original requester broker, over a distinct PSPQ/PSPA relay, to sign only after its native service checks the replacement process and durable submission. Python validates framing and invokes the native verifier; it never verifies signatures itself.

**Tech Stack:** System Python 3.14+, standard library, existing native C++ status services, fixed OpenSSH relay, pytest, ruff, and basedpyright.

**Spec:** [remote approval design](../../plans/remote-privilege-approval-design.md), especially detached recovery; [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md), Task D.

## Global Constraints

- Recovery may run after execution route or scope expiry. It must not require the old scope, classify it, open or renew a route, resubmit an invocation, or start local authentication.
- Use only an already-open, pinned `RemoteBrokerSshExchange`-compatible relay. Do not call `ensure`, create a master, or start a new SSH authentication flow.
- A query sends at most one PSRQ issue and one PSRQ answer. A malformed, refused, replayed, unavailable, or unverified result is unknown and has no retry.
- The requester proof comes from the original requester broker. A seat-frontdoor client must not infer that its local seat is the requester.
- The enabled native requester-status service remains authoritative for immutable requester UID and machine, durable submission, root policy, and live kernel peer. Do not rebuild its hook or pass those identities in PSPQ.
- Production signature verification uses only `/usr/libexec/omarchy-privilege/privilege-verify` and `/usr/lib/omarchy-privilege/manifest.json`. Runtime code accepts no helper path from arguments, configuration, or environment.
- Every new Python module starts with `from __future__ import annotations`; annotation-only imports stay under `TYPE_CHECKING`. Use concrete types, no `Any`, `cast`, or suppression.
- Tests use fakes and software-only golden bytes. They do not start SSH, contact root, use hardware authentication, install anything, or change services.
- Task D owns the listed status files and tests. F owns CLI, route lookup, router/client composition, install, native build declarations, services, and release.

## Review Focus

- A replacement frontend after the original command or shell exits recovers only when the native requester service finds its immutable requester UID and machine. Task 3 carries success and wrong-owner fixtures.
- An expired or disconnected execution route does not block a query with explicit target and requester relays. Task 3 proves it opens no route or execution path.
- A seat that differs from the original requester cannot obtain a proof by local inference. Task 3 uses separate relays and asserts PSPQ reaches the requester relay.
- A changed pin, altered signature, replay, malformed packet, or unavailable transport returns unknown without a second query. Tasks 1–3 count calls and reject each input.
- A status path cannot submit, approve, or authenticate a command. Task 3 supplies command, route, and authentication fakes that must remain untouched.

## Frozen recovery interfaces

The existing composition point remains unchanged:

```python
class StatusRecoveryClient:
    def __init__(
        self,
        verifier: StatusRecoveryVerifier,
        exchange: StatusExchange,
        signer: RequesterStatusProofService,
    ) -> None: ...

    def recover(self, request: StatusRecoveryRequest) -> RecoveredStatus: ...
```

`StatusRecoveryRoute` binds a full request to an enrolled target pin and nonzero 16-byte route ID. `StatusRecoveryVerifier` binds challenge and outcome to the enrolled requester broker, requester UID, policy generation, target boot identity, route ID, request ID, nonce, and challenge digest.

The normal sequence is one PSRQ issue request and PSRS issue response, one PSPQ requester-proof exchange, then at most one PSRQ answer and PSRS answer response. A signed target `UNKNOWN` remains authenticated; every failed check produces unauthenticated `RecoveredStatus(UNKNOWN, None, False)`.

### Task 1: Add the native-status verification boundary

**Files:**

- Create: `lib/privilege_status_native.py`
- Create: `tests/test_privilege_status_native.py`

**Interfaces:**

- Consumes: `PublicKey`, `StatusSignaturePurpose`, `VerifiedStatusRecord`, and canonical PST bytes.
- Produces: the `NativeStatusRecordVerifier` callable accepted by `StatusRecoveryVerifier`.

```python
class StatusNativeVerificationError(ValueError): ...

class StatusVerifierRunner(Protocol):
    def __call__(
        self,
        argv: Sequence[str],
        *,
        input: bytes,
        capture_output: Literal[True],
        check: Literal[False],
        timeout: float,
        env: Mapping[str, str],
    ) -> CompletedProcess[bytes]: ...

class StatusHelperIdentity(Protocol):
    def require_verified_helper(self) -> Path: ...

@final
class NativeStatusRecordVerifier:
    def __init__(self) -> None: ...

    @classmethod
    def for_test(
        cls,
        *,
        runner: StatusVerifierRunner,
        helper_identity: StatusHelperIdentity,
    ) -> Self: ...

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: StatusSignaturePurpose,
    ) -> VerifiedStatusRecord: ...
```

The production identity checks the fixed helper and manifest. It requires no-follow, regular-file, root-owner, non-group/world-writable, and secure-ancestor checks. It parses the actual installed manifest schema, which contains exactly `schema`, `mode`, `version`, `proof_provider`, `source_tree_sha256`, `archive_sha256`, and `recipe_sha256`. It requires schema 1, mode `production`, `proof_provider: false`, a nonempty version, and canonical 64-hex release identities. It does not invent an `offline_verify` field or a per-helper digest. This follows the fixed root payload paths in `lib/privilege_install.py`. A future versioned manifest upgrade belongs to F.

The production runner invokes only the fixed absolute helper with `--role broker --purpose status`. It uses `input=request`, `capture_output=True`, `check=False`, `timeout=5`, and `env={}`. It sends canonical `PVRQ\x01\x05` plus length-prefixed key, record, and signature. It accepts only successful `PVFY\x01\x05` that repeats the exact key and record with no trailing byte. It raises `StatusNativeVerificationError` for every other purpose or failure. `for_test` is the only runner or helper-identity injection seam. It is not runtime configuration.

- [ ] **Step 1: Write failing native-adapter tests**

  Add `test_default_verifier_captures_the_fixed_status_reply` and `test_verifier_refuses_untrusted_or_substituted_native_results`. The first monkeypatches `subprocess.run`, returns `PVFY`, and asserts the fixed path, `capture_output=True`, `check=False`, five-second timeout, and empty environment. `for_test` fakes cover malformed PVFY, wrong purpose, substituted key/record, nonzero return, timeout, missing or unsafe files, and a manifest-compat fixture containing the actual installed key set and production values.

- [ ] **Step 2: Run the new tests to verify they fail**

  Run: `uv run pytest -q tests/test_privilege_status_native.py`

  Expected: collection fails because `privilege_status_native` does not exist.

- [ ] **Step 3: Implement `NativeStatusRecordVerifier`**

  Add `lib/privilege_status_native.py` with the interfaces above. Keep signature verification in `privilege-verify`; Python only attests fixed production inputs, constructs bounded input, and validates complete returned bytes.

- [ ] **Step 4: Run the adapter tests**

  Run: `uv run pytest -q tests/test_privilege_status_native.py`

  Expected: PASS without a real helper, root service, or cryptographic fallback.

### Task 2: Add the requester-status-proof codec

**Files:**

- Create: `lib/privilege_requester_status_proof_wire.py`
- Create: `tests/test_privilege_requester_status_proof_wire.py`

**Interfaces:**

- Consumes: `SignedStatusEnvelope` and `StatusWireError` from the existing signed-status codec.
- Produces: canonical PSPQ/PSPA functions for Task 3.

```python
class RequesterStatusProofWireError(ValueError): ...

@dataclass(frozen=True, slots=True)
class RequesterStatusProofRequest:
    challenge: SignedStatusEnvelope

@dataclass(frozen=True, slots=True)
class RequesterStatusProofSuccess:
    proof: SignedStatusEnvelope

@dataclass(frozen=True, slots=True)
class RequesterStatusProofRefusal:
    error: StatusWireError

type RequesterStatusProofResponse = (
    RequesterStatusProofSuccess | RequesterStatusProofRefusal
)

def encode_requester_status_proof_request(
    request: RequesterStatusProofRequest,
) -> bytes: ...
def decode_requester_status_proof_request(frame: object) -> RequesterStatusProofRequest: ...
def encode_requester_status_proof_response(
    response: RequesterStatusProofResponse,
) -> bytes: ...
def decode_requester_status_proof_response(
    frame: object,
) -> RequesterStatusProofResponse: ...
```

PSPQ is `PSPQ\x01` plus length-prefixed canonical target-signed PST challenge and signature. PSPA is `PSPA\x01`, then success plus a canonical requester-signed PST proof or `0xff` plus one closed `StatusWireError` byte. Enforce the native 65,536-byte packet limit and 2,048-byte PST record limit. Also require nonempty bounded signatures, nonzero identifiers, exact record kind, and no trailing bytes. Do not reuse `privilege_requester_proof_wire.py`, which carries the distinct invocation-origin protocol.

- [ ] **Step 1: Write failing PSPQ/PSPA golden-byte tests**

  Add `test_pspq_pspa_round_trip_matches_native_golden_bytes` and parametrized malformed-frame tests. Assert exact request, success, and refusal bytes. Reject PSRQ as PSPQ, wrong magic, unknown tag/error, empty or oversized fields, malformed/noncanonical PST, truncation, and trailing bytes.

- [ ] **Step 2: Run the codec tests to verify they fail**

  Run: `uv run pytest -q tests/test_privilege_requester_status_proof_wire.py`

  Expected: collection fails because `privilege_requester_status_proof_wire` does not exist.

- [ ] **Step 3: Implement the PSPQ/PSPA codec**

  Add `lib/privilege_requester_status_proof_wire.py` with the interfaces above. Preserve accepted signed bytes unchanged for the native requester service and status verifier.

- [ ] **Step 4: Run the codec tests**

  Run: `uv run pytest -q tests/test_privilege_requester_status_proof_wire.py`

  Expected: PASS with native-compatible fixture bytes only.

### Task 3: Add bounded target and requester relay adapters

**Files:**

- Create: `lib/privilege_status_transport.py`
- Create: `tests/test_privilege_status_transport.py`
- Modify: `lib/privilege_status_client.py`
- Test: `tests/test_privilege_status_client.py`

**Interfaces:**

- Consumes: already constructed `RemoteBrokerSshExchange`-compatible exchanges and Task 2 codec.
- Produces: a target `StatusExchange` and original-requester signer callable.

```python
class FixedRelayExchange(Protocol):
    def exchange(self, message: bytes) -> bytes: ...

class StatusTransportError(ValueError): ...

@final
class PinnedStatusExchange:
    def __init__(self, *, relay: FixedRelayExchange) -> None: ...
    def __call__(self, request: bytes) -> bytes: ...

@final
class RequesterStatusProofRpc:
    def __init__(self, *, relay: FixedRelayExchange) -> None: ...
    def __call__(self, challenge: SignedStatusEnvelope) -> SignedStatusEnvelope: ...
```

`PinnedStatusExchange` decodes only canonical `StatusIssueRequest` or `StatusAnswerRequest`. It calls its target relay once and returns the raw reply. It accepts no invocation, route, approval, target-exchange, or PSPQ frame. `RequesterStatusProofRpc` sends one Task 2 PSPQ request to the explicitly supplied original-requester relay. It returns only a PSPA success. Refusal, malformed reply, relay failure, or substituted proof raises `StatusTransportError`, a `ValueError`. Existing `StatusRecoveryClient.recover` therefore returns unknown without a broader catch boundary.

- [ ] **Step 1: Write failing adapter and recovery-sequence tests**

  Add `test_recovery_uses_distinct_target_and_original_requester_relays`, `test_recovery_after_expired_execution_scope_never_opens_a_route`, and `test_status_failures_are_unknown_without_second_query`. Fake relays record calls. Assert the normal path has two target PSRQ calls and one requester PSPQ call; assert the requester, not seat, relay receives PSPQ. Assert changed target/requester pins, owner refusal, replay, malformed/partial reply, unavailable transport, and second attempted query finish unknown. Assert command submission, approval, `ensure`, route open/renew, and local authentication fakes have zero calls.

- [ ] **Step 2: Run the adapter tests to verify they fail**

  Run: `uv run pytest -q tests/test_privilege_status_transport.py tests/test_privilege_status_client.py`

  Expected: collection fails because `privilege_status_transport` does not exist.

- [ ] **Step 3: Implement bounded adapters**

  Add `lib/privilege_status_transport.py` with the interfaces above. Preserve `StatusRecoveryClient`'s exact-proof comparison and existing `ValueError` unknown-result boundary. Change `lib/privilege_status_client.py` only if focused tests require an import or type-only adjustment; add no retry or route/SSH behavior.

- [ ] **Step 4: Run focused Python verification**

  Run: `make gate && uv run pytest -q tests/test_privilege_status.py tests/test_privilege_status_wire.py tests/test_privilege_status_client.py tests/test_privilege_status_native.py tests/test_privilege_requester_status_proof_wire.py tests/test_privilege_status_transport.py`

  Expected: lint, typecheck, and every focused test PASS.

### Task 4: Hand off production composition to F

**Files:**

- Modify: none in Task D
- Handoff: target/requester relay contract and fake result fixtures to F
- Deferred integration tests: `privilege_status_protocol_test`, `privilege_status_wire_test`, `privilege_status_session_test`, `privilege_status_owner_adapter_test`, `privilege_status_helper_crypto_test`, `privilege_status_runtime_test`, `privilege_requester_status_proof_test`, `privilege_requester_status_proof_wire_test`, and `privilege_broker_server_test`

**Interfaces:**

- Consumes: Task 1 verifier, Task 3 adapters, root-enrolled status enrollment, and two explicitly selected fixed relays.
- Produces: the only approved F composition shape.

```python
client = StatusRecoveryClient(
    verifier=StatusRecoveryVerifier(
        enrollment=enrollment,
        native_verify=NativeStatusRecordVerifier(),
    ),
    exchange=PinnedStatusExchange(relay=target_relay),
    signer=RequesterStatusProofRpc(relay=original_requester_relay),
)
```

- [ ] **Step 1: Provide F the frozen contract and fixtures**

  State that F resolves target and original-requester brokers independently from root-enrolled data and supplies their already-open verified relays. F owns CLI display and exit mapping.

- [ ] **Step 2: Defer native integration to F**

  Task D neither edits nor runs native integration. F runs the exact CTest target names listed above after composition and selects the applicable build-directory command. Task D's Python fixtures are the handoff evidence.

- [ ] **Step 3: Block production composition and activation until F resolves both relays**

  Do not compose, install, activate, or release until F resolves explicit original-requester and target pinned transports. This does not block Tasks 1–3: they may implement and verify fake-backed adapters against `FixedRelayExchange` and native-compatible golden bytes now.

## Self-review

- **Spec coverage:** Tasks 1–3 cover pinned native verification, PSPQ/PSPA, fixed-relay transport, replacement-process recovery, expired scope, unknown failures, and no command replay. Task 4 reserves route discovery, presentation, native integration, and activation for F.
- **Type consistency:** Task 1 produces the verifier used by `StatusRecoveryVerifier`; Task 2 produces the codec used by Task 3; Task 3 produces the exchange and signer used by `StatusRecoveryClient`; Task 4 uses that same shape.
- **Review focus:** Every listed failure mode maps to Task 1 or Task 3 tests. User-facing mapping and native execution checks are deferred to F, not omitted.
- **Stop condition:** No production composition or activation occurs until F resolves original-requester and target pinned transports. Independent fake-backed adapter work is authorized before that boundary.

## Execution handoff

The reviewed adapter source is integrated. Resume at Task F's explicit original-requester and target relay resolution, CLI mapping, and replacement-process acceptance. Do not repeat completed fake-backed component work or infer live authorization from its completion.

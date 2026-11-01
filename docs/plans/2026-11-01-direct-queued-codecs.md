---
kind: plan
status: active
last_verified: 2026-10-31
---

# Direct queued command codecs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Python codecs matching the native original-owner proof and prepared-output binding messages.

**Architecture:** These pure codecs parse and encode PIRO/PIOS and PIPB/PIPV without opening sockets or handling descriptors. Share the existing signed-PREPARE tuple grammar with the target-exchange codec. Broker retains all authority to verify the original owner and bind output.

**Tech Stack:** System Python 3.14+, standard library, pytest, Ruff and basedpyright.

**Spec:** [Remote approval design](../../plans/remote-privilege-approval-design.md), [delivery plan Task F](2026-10-29-remote-privilege-parallel-delivery.md#task-f-integrate-validate-and-release), and [prepared output plan](2026-10-29-privilege-prepared-output.md).

## Global Constraints

- Runtime uses `/usr/bin/python3` and the standard library; no new dependencies.
- Preserve native wire bytes and existing signature-verification boundaries.
- These messages carry zero descriptors and confer no authority.
- No native, CLI, scope, transport, live service, hardware or VM changes belong in this slice.
- Preserve unknown execution outcomes and never replay completed requests.

## Review Focus

- Malformed, oversized, truncated or suffixed frames must refuse without a partial result.
- Nested proof and challenge bindings must match the outer route, request and broker pin.
- Refusals must preserve the native error value without resembling success.
- Shared tuple exports must leave existing PTXA behavior unchanged.
- Installation must include the new user library without enabling CLI transport.

## Codec contract and file ownership

Decision
Implement codecs first. The smallest independently testable deliverable is exactly PIRO/PIOS and
PIPB/PIPV. It does not create a queue, open a broker socket, select a route, run PTXQ, release a
scope, or claim end-to-end command execution. A later, separate client-state slice supplies the
PIRD/PRAQ/PTXQ composition and invokes these codecs.

Scope and files
1. Add lib/privilege_direct_queued_wire.py.
2. Add tests/test_privilege_direct_queued_wire.py.
3. Modify lib/privilege_target_exchange.py only to export the existing shared signed-PREPARE tuple
   implementation as public encode_target_prepare_success_tuple(SignedTargetChallenge) -> bytes and
   decode_target_prepare_success_tuple(bytes) -> SignedTargetChallenge. The implementation must
   retain existing canonical validation, six u32-length fields, 65,536-byte frame bound, and reject
   trailing bytes. It is the Python peer of target_exchange_wire.cpp:894-906; do not make a second
   tuple grammar in the new codec module. Also export
   decode_origin_proof_record(record: bytes) -> OriginProof as a wrapper around the existing
   canonical _decode_origin_record helper. Preserve its 2,048-byte bound, trailing-byte refusal
   and canonical re-encoding check; do not import a private helper across modules.
4. Extend tests/test_privilege_target_exchange.py for the two public tuple helpers and canonical
   origin-proof decoder.
5. Add privilege_direct_queued_wire to the user-lib install manifest in
   lib/privilege_install.py's installed-artifacts mapping. No CLI catalogue entry is allowed.
6. Update only the deterministic source-digest literal in
   tests/test_privilege_scoped_relay_bundle.py after verifying repeated identical builds and
   the unchanged explicit source inventory. The bundle includes privilege_target_exchange,
   whose reviewed public exports change its bytes. Do not refresh any other release pin.

No other files belong in this slice. In particular, do not edit privilege_scope_client.py,
privilege_local_channel.py, privilege_run_session.py, privilege_run_driver.py, privilege_cli.py,
the terminal proxy, native source, CMake, or wire schemas.

Native status verified by source inspection
The native codecs and handlers required by these two families exist.
- interactive_command_wire.cpp: encode/decode_queued_origin_proof_request/reply and
  encode/decode_direct_queued_prepare_bind_request/reply.
- broker_server.cpp:2181-2224 handles PIRO and :2226-2262 handles PIPB.
- broker.cpp:2907-2984 claims the exact queued original owner; :2990-3141 verifies the signed
  direct prepared tuple; :3248-3315 binds retained writers only after all checks.
- target_exchange_wire.cpp:894-906 is the shared tuple boundary.

No missing native handler or required native API change was found for this codec slice. This is not
evidence that the positive socket composition has run; it has not. The handlers still require the
registered live controller, retained remote owner, current scope/cgroup/pidfds, queue record,
origin guard, current authority/policy and a verified target challenge.

Wire module public contract
Use one DirectQueuedProtocolError for malformed or mismatched bytes and one
DirectQueuedRefusal(BrokerErrorCode) for a typed native refusal. Reuse BrokerErrorCode from
privilege_route_client; its numeric enum ordering is the native Error ordering. All public codec
inputs must be bytes/int dataclasses only. They confer no authority.

Provide these dataclasses and functions:

QueuedOriginProofRequest(route_id: bytes, request_id: bytes, ticket: bytes,
                         notice: OriginRelayPreflightSuccess)
QueuedOriginProofSuccess(proof: OriginProof, sidecar: OriginProofSidecar,
                         requester_broker: PublicKey)
PreparedCommandBinding(request_id: bytes, route_id: bytes,
                       target_preflight_nonce: bytes, challenge_digest: bytes)

encode_queued_origin_proof_request(value) -> bytes
decode_queued_origin_proof_request(frame: bytes) -> QueuedOriginProofRequest
encode_queued_origin_proof_reply(value: QueuedOriginProofSuccess | BrokerErrorCode) -> bytes
decode_queued_origin_proof_reply(frame: bytes) -> QueuedOriginProofSuccess
encode_direct_queued_prepare_bind_request(route_id: bytes, request_id: bytes,
                                          ticket: bytes,
                                          challenge: SignedTargetChallenge) -> bytes
decode_direct_queued_prepare_bind_request(frame: bytes)
    -> tuple[bytes, bytes, bytes, SignedTargetChallenge]
encode_direct_queued_prepare_bind_reply(value: PreparedCommandBinding | BrokerErrorCode) -> bytes
decode_direct_queued_prepare_bind_reply(frame: bytes) -> PreparedCommandBinding

PIRO exact grammar
PIRO\x01 followed by, in order:
- route ID: 16 nonzero bytes;
- request ID: 16 nonzero bytes;
- queue ticket: 32 nonzero bytes;
- target nonce: 32 nonzero bytes;
- target boot identity: u32 length followed by exactly 32 bytes, including an all-zero value;
- target policy generation: nonzero big-endian u64;
- invocation digest: 32 nonzero bytes.

The embedded notice request and route must equal the outer request and route. The notice supplies
the sole wire digest; validate it as 32 nonzero bytes rather than compare it to a nonexistent outer
digest. PIRO carries no descriptors. The byte-for-byte native vector is in
tests/native/privilege/interactive_command_wire_test.cpp:120-216.

PIOS exact grammar
PIOS\x01 followed by either:
- refusal: tag 1 then one valid native error byte; or
- success: tag 0, u32-length canonical POR record at most 2,048 bytes, u32-length nonempty
  signature within the 65,536-byte packet bound, and u32-length nonempty requester-broker pin at
  most 512 bytes.

On success decode the POR with the public decode_origin_proof_record wrapper. Require that its
requester_broker equals the outer requester pin, preserve the record/signature as
OriginProofSidecar, and expose the decoded OriginProof. Do not verify a broker signature here;
the existing TargetExchangeClient verifier remains the signature-verification boundary. The
native decoder makes the same canonical and outer-pin comparison at
interactive_command_wire.cpp:1097-1133.

PIPB exact grammar
PIPB\x01 followed by route ID (16 nonzero bytes), request ID (16 nonzero bytes), queue ticket
(32 nonzero bytes), and the complete exact shared signed-PREPARE tuple. The tuple's six u32-length
nonempty fields are, in order: canonical ChallengeV2 frame, target signature, target-broker pin,
canonical POR record, POR signature, requester-broker pin. Its decoded challenge route and request
must equal the outer route and request. Use the public tuple helpers from
privilege_target_exchange.py; do not reconstruct or trust a partial challenge.

PIPV exact grammar
PIPV\x01 followed by either:
- refusal: tag 1 then one valid native error byte; or
- success: tag 0, request ID (16 nonzero bytes), route ID (16 nonzero bytes), target nonce
  (32 nonzero bytes), challenge digest (32 nonzero bytes).

PIPV is also zero-descriptor. Its literal success and typed refusal vectors are in
tests/native/privilege/interactive_command_wire_test.cpp:219-256. The Python codec is structural:
the later stateful caller must compare all four fields to the verified Prepared challenge and derive
the expected digest with approval_record_v2_for_challenge(challenge.challenge).challenge_digest.

Ownership, transport, and deadline rules
- These codecs receive and emit zero descriptors. They must not call sendmsg, recvmsg, socket,
  os.close, SCM_RIGHTS, pidfd, or a clock. Therefore they own no FD and cannot close a caller FD.
- Do not implement PIRQ/PIRA in this slice. PIRQ is the distinct original scoped-wrapper producer
  and transfers two writer FDs; it is not a PIRO/PIPB controller operation.
- Do not implement PIRN/PIRD, PIRC/PICC, PIRW/PIRX, PRAQ transport, or PTXQ transport yet.
- The codecs carry the target boot identity and policy generation in PIRO and the complete
  signed challenge in PIPB. They must not compare target-local monotonic time. Native owns the
  absolute deadline; the later caller must stop after any expiry/refusal and never retry PIRO or
  PIPB after uncertain transport loss.
- The later production transport may use a fresh verified local socket only from the already
  registered F process. broker_server.cpp:1059-1073 and broker.cpp:2339/2347/2873/2940/3050
  compare UID/PID/start identity plus live retained pidfd, rather than a socket identity. A sibling
  remains refused by native. That is a later transport test, not a codec claim.

Focused test plan for this slice
1. Test the PIRO literal request from native interactive_command_wire_test.cpp:120-160 exactly.
   Decode then re-encode to identical bytes.
2. Build a canonical POR with existing origin helpers and prove PIOS success round-trips exactly;
   prove typed refusal bytes PIOS\x01\x01<error> raise DirectQueuedRefusal with that exact code.
3. Test the PIPV native success literal and refusal literal exactly, then round-trip both paths.
4. Test public target PREPARE tuple helper output equals the body used in a PTXA PREPARE success
   and matches target_exchange_wire_test.cpp:285-340. Test PIPB equals header + route + request +
   ticket + that exact tuple and decodes back to the same SignedTargetChallenge.
   Test the public origin-proof decoder preserves canonical bytes and rejects malformed,
   over-limit and suffixed records identically to the existing private helper.
5. For every decoder: reject non-bytes, empty/truncated frame, wrong magic/version, trailing byte,
   packet over 65,536 bytes, invalid tag/error code, all-zero route/request/ticket/nonce/digest,
   generation zero, boot identity not exactly 32 bytes, and over-limit record/pin fields.
6. PIRO-specific: reject outer/notice request or route mismatch and a zero or wrong-length notice
   digest. There is no separate outer digest.
   Accept an all-zero 32-byte boot identity, matching the native structural codec; reject every
   other boot-identity length. Authority checks belong to the later verified caller.
7. PIOS-specific: reject noncanonical POR, empty signature, empty or over-limit pin, and an outer
   pin different from the POR requester broker. Preserve no partially decoded result.
8. PIPB-specific: reject a malformed/truncated six-field tuple, a noncanonical ChallengeV2/POR
   pairing, changed origin-proof binding, and outer route/request mismatch with the decoded tuple.
9. PIPV-specific: reject zero target nonce or digest and any malformed refusal. No decoder accepts
   descriptors because no codec API takes packet metadata or ancillary data.

Dependency order after this slice
1. Land the two codecs, public shared tuple helpers, focused Python tests, and install manifest.
2. Independently add controller transport/state: PIRN/PIRD dispatch acquisition; one local PRAQ
   preflight request without OriginRelayClient.activate(); PIRO; existing TargetExchangeClient
   PREPARE over the checked local broker; PIPB; compare PIPV's four facts before approval.
3. Separately implement the original scoped-wrapper PIRQ/PIRA producer and its two writer-FD
   ownership tests, then cancellation/terminal polling.
4. Only after those pieces compose against the live production Broker should Task F claim the
   original-owner direct path. Keep the production CLI UnsupportedTransport until that proof.

Verification for the future implementation
Run the focused pytest files first, then the project Python gate and the required type/test gate.
Do not run VM, root, live broker, SSH, hardware, install, or a command during this codec slice.

## Task 1: Match native proof and binding bytes

- [x] Read the native codecs and test vectors cited above; confirm the Python types and shared tuple grammar.
- [x] Add focused tests for the literal native vectors, canonical round trips and malformed/binding cases. Run them and retain the expected missing-code failures.
- [x] Implement only the six owned paths, including the single install-manifest entry and the
      verified scoped-relay digest refresh.
- [x] Run the focused codec, target-exchange and installer tests. Run the resolved project lint/type gate and fix new failures without suppressions.
- [x] Freeze exact changed paths and gate evidence for independent Python review. Address accepted findings and rerun affected checks.
- [x] Commit this boundary after parent verification. Do not claim transport composition or successful command execution.

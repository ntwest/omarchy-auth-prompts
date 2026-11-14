#pragma once

#include "broker.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "status_protocol.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

// Kernel-reported facts from a local SOCK_SEQPACKET endpoint. The target exchange itself is
// transport-agnostic and may cross the checked SSH relay stream; a local receiver supplies these
// facts before accepting a frame.
struct TargetExchangePacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// PTXQ/PTXA v1 carries only a closed onward operation set. It never carries a scope, caller
// identity, route enrollment, broker key path, or a target-side policy selector: those remain
// root-owned state derived from the captured relay peer.
enum class TargetExchangeOperation : std::uint8_t {
    prepare = 1U,
    approve = 2U,
    cancel = 3U,
    active_result = 4U,
    seat_boot_proof = 5U,
    seat_observation = 6U,
    admission_probe = 7U,
};

// The POR is retained as exact record and signature bytes. Its decoded attestation is only a
// structural reconstruction; production verifies it against the enrolled requester broker.
struct TargetPrepareWireRequest final {
    Invocation invocation;
    OriginAttestation attestation;
    Bytes origin_record;
    Bytes origin_signature;
};

// Approval carries its complete hardware signature and the canonical PAP\x02 identity record,
// or for a v4 challenge the PAP\x04 record that names the listed key that signed. The target's
// OfflineApprovalVerifier still validates that signature before commitment.
struct TargetApproveWireRequest final {
    Approval approval;
};

struct TargetSeatBootProofWireRequest final {
    SignedSeatBootProof proof;
};

struct TargetSeatObservationWireRequest final {
    SignedSeatObservation observation;
};

struct TargetCancelWireRequest final {
    RequestId request_id;
};

struct TargetActiveResultWireRequest final {
    RequestId request_id;
};

// A seat-created nonce asks the target to prove that this exact request remains in its held
// precommit state. The target derives every other field from its retained challenge.
struct TargetAdmissionProbeWireRequest final {
    RequestId request_id;
    RouteId route_id;
    Nonce seat_nonce;
};

using TargetExchangeWireRequest =
    std::variant<TargetPrepareWireRequest, TargetApproveWireRequest, TargetSeatBootProofWireRequest,
                 TargetSeatObservationWireRequest, TargetCancelWireRequest,
                 TargetActiveResultWireRequest, TargetAdmissionProbeWireRequest>;

// PTXR records use a dedicated signing namespace. An enrolled target verifier must verify this
// purpose, rather than accepting a recovery-status signature for an active exchange result.
enum class TargetExchangeResultSignaturePurpose : std::uint8_t {
    target_exchange_result_v1 = 0xB8U,
    target_admission_probe_v1 = 0xBAU,
};

struct TargetAdmissionProbe final {
    RequestId request_id;
    RouteId route_id;
    Nonce seat_nonce;
    ChallengeDigest challenge_digest;
    BootIdentity target_boot_identity;
    std::chrono::nanoseconds remaining_lifetime{};
};

struct SignedTargetAdmissionProbe final {
    TargetAdmissionProbe probe;
    Bytes record;
    Bytes signature;
    MachineIdentity signer;
};

// The outer operation prevents a signed result for one exchange action from serving another.
// The canonical PST outcome retains the request, route, nonce, and challenge bindings.
struct TargetExecutionResult final {
    TargetExchangeOperation operation{TargetExchangeOperation::approve};
    StatusOutcome outcome;
};

// Construct an operation-bound result only from the root-retained prepared challenge and a
// durable execution state for that request. This checks structural binding; callers must first
// authenticate the peer and retain the challenge returned by target preparation.
[[nodiscard]] auto target_execution_result_for_challenge(TargetExchangeOperation operation,
                                                         const SignedChallengeV2 &prepared,
                                                         const ExecutionResult &execution)
    -> Result<TargetExecutionResult>;

// A target-signed, operation-bound execution state gives a relay a durable result without
// trusting a relayed label. The consumer verifies signer against its enrolled target broker.
struct SignedTargetExecutionResult final {
    TargetExecutionResult state;
    Bytes record;
    Bytes signature;
    MachineIdentity signer;
};

struct TargetPrepareWireSuccess final {
    SignedChallengeV2 challenge;
};

// Shared exact tuple for PTXA PREPARE success and Main's PIPB bind request. It is a structural
// codec only; callers must still verify the target signature before treating it as authority.
[[nodiscard]] auto encode_target_prepare_success_tuple(const SignedChallengeV2 &challenge)
    -> Result<Bytes>;
[[nodiscard]] auto decode_target_prepare_success_tuple(ByteView tuple) -> Result<SignedChallengeV2>;

struct TargetApproveWireSuccess final {
    SignedTargetExecutionResult result;
};

struct TargetSeatBootProofWireSuccess final {
    SeatFreshnessChallenge challenge;
};

struct TargetSeatObservationWireSuccess final {
    SeatFreshnessChallenge next_challenge;
};

struct TargetCancelWireSuccess final {
    SignedTargetExecutionResult result;
};

struct TargetActiveResultWireSuccess final {
    SignedTargetExecutionResult result;
};

struct TargetAdmissionProbeWireSuccess final {
    SignedTargetAdmissionProbe proof;
};

struct TargetExchangeWireRefusal final {
    TargetExchangeOperation operation{TargetExchangeOperation::prepare};
    Error error{Error::denied};
};

using TargetExchangeWireResponse =
    std::variant<TargetPrepareWireSuccess, TargetApproveWireSuccess, TargetSeatBootProofWireSuccess,
                 TargetSeatObservationWireSuccess, TargetCancelWireSuccess,
                 TargetActiveResultWireSuccess, TargetAdmissionProbeWireSuccess,
                 TargetExchangeWireRefusal>;

[[nodiscard]] auto encode_target_execution_result_record(const TargetExecutionResult &result)
    -> Result<Bytes>;
[[nodiscard]] auto decode_target_execution_result_record(ByteView record)
    -> Result<TargetExecutionResult>;
[[nodiscard]] auto encode_target_admission_probe_record(const TargetAdmissionProbe &probe)
    -> Result<Bytes>;
[[nodiscard]] auto decode_target_admission_probe_record(ByteView record)
    -> Result<TargetAdmissionProbe>;
[[nodiscard]] auto is_target_exchange_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_target_exchange_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_target_exchange_wire_request(const TargetExchangeWireRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_target_exchange_wire_request(ByteView frame,
                                                       const TargetExchangePacketMetadata &metadata)
    -> Result<TargetExchangeWireRequest>;
[[nodiscard]] auto encode_target_exchange_wire_response(const TargetExchangeWireResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_target_exchange_wire_response(ByteView frame, const TargetExchangePacketMetadata &metadata,
                                     TargetExchangeOperation expected)
    -> Result<TargetExchangeWireResponse>;

} // namespace omarchy::privilege

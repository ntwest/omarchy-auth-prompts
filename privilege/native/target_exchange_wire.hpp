#pragma once

#include "broker.hpp"
#include "status_protocol.hpp"
#include "types.hpp"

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
};

// The POR is retained as exact record and signature bytes. Its decoded attestation is only a
// structural reconstruction; production verifies it against the enrolled requester broker.
struct TargetPrepareWireRequest final {
    Invocation invocation;
    OriginAttestation attestation;
    Bytes origin_record;
    Bytes origin_signature;
};

// Approval carries its complete hardware signature and the canonical PAP\x02 identity record.
// The target's OfflineApprovalVerifier still validates that signature before commitment.
struct TargetApproveWireRequest final {
    Approval approval;
};

struct TargetCancelWireRequest final {
    RequestId request_id;
};

struct TargetActiveResultWireRequest final {
    RequestId request_id;
};

using TargetExchangeWireRequest =
    std::variant<TargetPrepareWireRequest, TargetApproveWireRequest, TargetCancelWireRequest,
                 TargetActiveResultWireRequest>;

// A target-signed, canonical PST outcome gives a relay a durable result without trusting a
// relayed label. The consumer verifies signer against its enrolled target broker identity.
struct SignedTargetExecutionResult final {
    StatusOutcome outcome;
    Bytes record;
    Bytes signature;
    MachineIdentity signer;
};

struct TargetPrepareWireSuccess final {
    SignedChallengeV2 challenge;
};

struct TargetApproveWireSuccess final {
    SignedTargetExecutionResult result;
};

struct TargetCancelWireSuccess final {
    SignedTargetExecutionResult result;
};

struct TargetActiveResultWireSuccess final {
    SignedTargetExecutionResult result;
};

struct TargetExchangeWireRefusal final {
    TargetExchangeOperation operation{TargetExchangeOperation::prepare};
    Error error{Error::denied};
};

using TargetExchangeWireResponse =
    std::variant<TargetPrepareWireSuccess, TargetApproveWireSuccess, TargetCancelWireSuccess,
                 TargetActiveResultWireSuccess, TargetExchangeWireRefusal>;

[[nodiscard]] auto is_target_exchange_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_target_exchange_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_target_exchange_wire_request(const TargetExchangeWireRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_target_exchange_wire_request(
    ByteView frame, const TargetExchangePacketMetadata &metadata) -> Result<TargetExchangeWireRequest>;
[[nodiscard]] auto
encode_target_exchange_wire_response(const TargetExchangeWireResponse &response) -> Result<Bytes>;
[[nodiscard]] auto decode_target_exchange_wire_response(
    ByteView frame, const TargetExchangePacketMetadata &metadata, TargetExchangeOperation expected)
    -> Result<TargetExchangeWireResponse>;

} // namespace omarchy::privilege

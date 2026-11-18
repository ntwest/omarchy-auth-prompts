#pragma once

#include "target_exchange_wire.hpp"

#include <cstddef>

namespace omarchy::privilege {

struct InboxFreshnessPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

struct InboxBinding final {
    RouteId route_id;
    RequestId scope_id;
    Nonce inbox_nonce;
    Nonce approval_session_nonce;
    RequestId request_id;
    Nonce target_preflight_nonce;
    ChallengeDigest challenge_digest;
};

struct InboxTargetRequest final {
    InboxBinding binding;
    TargetExchangeOperation operation{TargetExchangeOperation::prepare};
    Bytes canonical_target_request;
};

struct InboxTargetResponse final {
    InboxBinding binding;
    TargetExchangeOperation operation{TargetExchangeOperation::cancel};
    Bytes canonical_target_response;
};

// PIFM/PIFD retain the opaque, independently canonical signed fields. The requester broker
// transports them only after binding this envelope to one registered frontend and relay.
struct InboxApprovalEnvelope final {
    InboxBinding binding;
    Bytes canonical_signed_target_challenge;
    Bytes origin_sidecar_record;
    Bytes origin_sidecar_signature;
    Bytes requester_broker_pin;
};

// PIFU/PIFR carry a seat-signed approval back only across the retained bound mailbox.
struct InboxApprovalReply final {
    InboxBinding binding;
    Bytes canonical_approval_record;
    Bytes approval_signature;
};

[[nodiscard]] auto encode_inbox_target_request(const InboxTargetRequest &request) -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_target_request(ByteView frame,
                                               const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetRequest>;
[[nodiscard]] auto encode_inbox_target_response(const InboxTargetResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_target_response(ByteView frame,
                                                const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetResponse>;

[[nodiscard]] auto encode_inbox_approval_envelope(const InboxApprovalEnvelope &envelope)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_approval_envelope(ByteView frame,
                                                  const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalEnvelope>;
[[nodiscard]] auto encode_inbox_approval_delivery(const InboxApprovalEnvelope &envelope)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_approval_delivery(ByteView frame,
                                                  const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalEnvelope>;
[[nodiscard]] auto encode_inbox_approval_reply(const InboxApprovalReply &reply) -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_approval_reply(ByteView frame,
                                               const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalReply>;
[[nodiscard]] auto encode_inbox_approval_reply_delivery(const InboxApprovalReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_inbox_approval_reply_delivery(ByteView frame, const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalReply>;
[[nodiscard]] auto encode_inbox_cancel_request(const InboxBinding &binding) -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_cancel_request(ByteView frame,
                                               const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxBinding>;
[[nodiscard]] auto encode_inbox_approval_result(const InboxTargetResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_approval_result(ByteView frame,
                                                const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetResponse>;

[[nodiscard]] auto encode_inbox_admission_request(const InboxTargetRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_admission_request(ByteView frame,
                                                  const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetRequest>;

// Names a queued inbox frame by its type code and operation. It does not expose frame bytes,
// bindings, keys, or signatures. decoded is true only when the matching decoder accepts it.
struct PendingInboxFrame final {
    const char *kind;
    const char *operation;
    bool decoded;
};

[[nodiscard]] auto describe_pending_inbox_frame(ByteView frame) -> PendingInboxFrame;

} // namespace omarchy::privilege

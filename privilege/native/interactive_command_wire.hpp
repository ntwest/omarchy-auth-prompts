#pragma once

#include "broker_wire.hpp"
#include "queued_command.hpp"
#include "requester_origin_proof.hpp"
#include "seat_inbox_controller.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <cstdint>
#include <variant>

namespace omarchy::privilege {

struct InboxRegistrationRequest final {
    RouteId route_id;
    RequestId scope_id;
};
struct InboxRegistrationChallenge final {
    RouteId route_id;
    RequestId scope_id;
    Nonce inbox_nonce;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration common_generation{};
};
struct InboxRelayQuery final {
    RouteId route_id;
};
struct InboxRelayDiscovery final {
    RouteId route_id;
    RequestId scope_id;
    Nonce inbox_nonce;
    Nonce relay_nonce;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration common_generation{};
    MachineIdentity requester_broker;
    MachineIdentity seat_broker;
};
struct InboxClaimSubmission final {
    Bytes claim_record;
    Bytes signature;
};
struct InboxRegistrationVerification final {
    RouteId route_id;
    RequestId scope_id;
    Nonce inbox_nonce;
};
struct InteractiveCommandWireRefusal final {
    Error error{Error::denied};
};

using InboxRegistrationReply =
    std::variant<InboxRegistrationChallenge, InteractiveCommandWireRefusal>;
using InboxRelayDiscoveryReply = std::variant<InboxRelayDiscovery, InteractiveCommandWireRefusal>;
using InboxRegistrationVerificationReply =
    std::variant<InboxRegistrationVerification, InteractiveCommandWireRefusal>;

struct QueueInteractiveCommandRequest final {
    RouteId route_id;
    Bytes canonical_invocation;
    QueuedCommandMode mode{QueuedCommandMode::direct};
};
using QueueInteractiveCommandReply =
    std::variant<QueueInteractiveCommandReceipt, InteractiveCommandWireRefusal>;

struct ReadQueuedInteractiveCommandRequest final {
    RouteId route_id;
};
using ReadQueuedInteractiveCommandReply =
    std::variant<QueuedInteractiveCommandDispatch, InteractiveCommandWireRefusal>;
struct CancelQueuedInteractiveCommandRequest final {
    RequestId request_id;
    QueueTicket ticket;
    RouteId route_id;
};
struct CancelQueuedInteractiveCommandReply final {
    RequestId request_id;
    RouteId route_id;
};
using CancelQueuedInteractiveCommandResult =
    std::variant<CancelQueuedInteractiveCommandReply, InteractiveCommandWireRefusal>;
struct QueryQueuedInteractiveCommandRequest final {
    RequestId request_id;
    QueueTicket ticket;
    RouteId route_id;
};
using QueryQueuedInteractiveCommandReply =
    std::variant<QueuedInteractiveCommandTerminal, InteractiveCommandWireRefusal>;
using QueryQueuedInteractiveReadinessReply =
    std::variant<QueuedInteractiveCommandReadiness, InteractiveCommandWireRefusal>;

struct QueuedOriginProofRequest final {
    RouteId route_id;
    RequestId request_id;
    QueueTicket ticket;
    OriginPreflightNotice notice;
};
struct QueuedOriginProofSuccess final {
    OriginAttestation attestation;
    Bytes record;
    Bytes signature;
    MachineIdentity requester_broker;
};
using QueuedOriginProofReply =
    std::variant<QueuedOriginProofSuccess, InteractiveCommandWireRefusal>;

struct DirectQueuedPrepareBindRequest final {
    RouteId route_id;
    RequestId request_id;
    QueueTicket ticket;
    SignedChallengeV2 challenge;
};
struct DirectQueuedPrepareBindSuccess final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    ChallengeDigest challenge_digest;
};
using DirectQueuedPrepareBindReply =
    std::variant<DirectQueuedPrepareBindSuccess, InteractiveCommandWireRefusal>;

[[nodiscard]] auto is_inbox_registration_request(ByteView frame) -> bool;
[[nodiscard]] auto is_inbox_relay_query(ByteView frame) -> bool;
[[nodiscard]] auto is_inbox_claim_submission(ByteView frame) -> bool;
[[nodiscard]] auto is_inbox_registration_verification(ByteView frame) -> bool;
[[nodiscard]] auto is_queue_interactive_command_request(ByteView frame) -> bool;
[[nodiscard]] auto is_read_queued_interactive_command_request(ByteView frame) -> bool;
[[nodiscard]] auto is_cancel_queued_interactive_command_request(ByteView frame) -> bool;
[[nodiscard]] auto is_query_queued_interactive_command_request(ByteView frame) -> bool;
[[nodiscard]] auto is_query_queued_interactive_readiness_request(ByteView frame) -> bool;
[[nodiscard]] auto is_confirm_queued_interactive_turn_request(ByteView frame) -> bool;
[[nodiscard]] auto is_queued_origin_proof_request(ByteView frame) -> bool;
[[nodiscard]] auto is_direct_queued_prepare_bind_request(ByteView frame) -> bool;

[[nodiscard]] auto encode_inbox_registration_request(const InboxRegistrationRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_registration_request(ByteView frame,
                                                     const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationRequest>;
[[nodiscard]] auto encode_inbox_registration_reply(const InboxRegistrationReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_registration_reply(ByteView frame,
                                                   const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationReply>;
[[nodiscard]] auto encode_inbox_relay_query(const InboxRelayQuery &value) -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_relay_query(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRelayQuery>;
[[nodiscard]] auto encode_inbox_relay_discovery_reply(const InboxRelayDiscoveryReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_relay_discovery_reply(ByteView frame,
                                                      const BrokerPacketMetadata &metadata)
    -> Result<InboxRelayDiscoveryReply>;
[[nodiscard]] auto encode_inbox_claim_submission(const InboxClaimSubmission &value)
    -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_claim_submission(ByteView frame,
                                                 const BrokerPacketMetadata &metadata)
    -> Result<InboxClaimSubmission>;
[[nodiscard]] auto
encode_inbox_registration_verification(const InboxRegistrationVerification &value) -> Result<Bytes>;
[[nodiscard]] auto decode_inbox_registration_verification(ByteView frame,
                                                          const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationVerification>;
[[nodiscard]] auto
encode_inbox_registration_verification_reply(const InboxRegistrationVerificationReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_inbox_registration_verification_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationVerificationReply>;
[[nodiscard]] auto
encode_queue_interactive_command_request(const QueueInteractiveCommandRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto decode_queue_interactive_command_request(ByteView frame,
                                                            const BrokerPacketMetadata &metadata)
    -> Result<QueueInteractiveCommandRequest>;
[[nodiscard]] auto encode_queue_interactive_command_reply(const QueueInteractiveCommandReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_queue_interactive_command_reply(ByteView frame,
                                                          const BrokerPacketMetadata &metadata)
    -> Result<QueueInteractiveCommandReply>;
[[nodiscard]] auto
encode_read_queued_interactive_command_request(const ReadQueuedInteractiveCommandRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_read_queued_interactive_command_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<ReadQueuedInteractiveCommandRequest>;
[[nodiscard]] auto
encode_read_queued_interactive_command_reply(const ReadQueuedInteractiveCommandReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_read_queued_interactive_command_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<ReadQueuedInteractiveCommandReply>;
[[nodiscard]] auto
encode_cancel_queued_interactive_command_request(const CancelQueuedInteractiveCommandRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_cancel_queued_interactive_command_request(ByteView frame,
                                                 const BrokerPacketMetadata &metadata)
    -> Result<CancelQueuedInteractiveCommandRequest>;
[[nodiscard]] auto
encode_cancel_queued_interactive_command_reply(const CancelQueuedInteractiveCommandResult &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_cancel_queued_interactive_command_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<CancelQueuedInteractiveCommandResult>;
[[nodiscard]] auto
encode_query_queued_interactive_command_request(const QueryQueuedInteractiveCommandRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_query_queued_interactive_command_request(ByteView frame,
                                                const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandRequest>;
[[nodiscard]] auto
encode_query_queued_interactive_command_reply(const QueryQueuedInteractiveCommandReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_query_queued_interactive_command_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandReply>;
[[nodiscard]] auto
encode_query_queued_interactive_readiness_request(const QueryQueuedInteractiveCommandRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_query_queued_interactive_readiness_request(ByteView frame,
                                                  const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandRequest>;
[[nodiscard]] auto
encode_query_queued_interactive_readiness_reply(const QueryQueuedInteractiveReadinessReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_query_queued_interactive_readiness_reply(ByteView frame,
                                                const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveReadinessReply>;
[[nodiscard]] auto
encode_confirm_queued_interactive_turn_request(const QueryQueuedInteractiveCommandRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_confirm_queued_interactive_turn_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandRequest>;
[[nodiscard]] auto encode_confirm_queued_interactive_turn_reply(
    const std::variant<CancelQueuedInteractiveCommandReply, InteractiveCommandWireRefusal> &reply)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_confirm_queued_interactive_turn_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<std::variant<CancelQueuedInteractiveCommandReply, InteractiveCommandWireRefusal>>;
[[nodiscard]] auto encode_queued_origin_proof_request(const QueuedOriginProofRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto decode_queued_origin_proof_request(ByteView frame,
                                                      const BrokerPacketMetadata &metadata)
    -> Result<QueuedOriginProofRequest>;
[[nodiscard]] auto encode_queued_origin_proof_reply(const QueuedOriginProofReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_queued_origin_proof_reply(ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<QueuedOriginProofReply>;
[[nodiscard]] auto
encode_direct_queued_prepare_bind_request(const DirectQueuedPrepareBindRequest &value)
    -> Result<Bytes>;
[[nodiscard]] auto decode_direct_queued_prepare_bind_request(ByteView frame,
                                                             const BrokerPacketMetadata &metadata)
    -> Result<DirectQueuedPrepareBindRequest>;
[[nodiscard]] auto
encode_direct_queued_prepare_bind_reply(const DirectQueuedPrepareBindReply &reply) -> Result<Bytes>;
[[nodiscard]] auto decode_direct_queued_prepare_bind_reply(ByteView frame,
                                                           const BrokerPacketMetadata &metadata)
    -> Result<DirectQueuedPrepareBindReply>;

} // namespace omarchy::privilege

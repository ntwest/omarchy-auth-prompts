#pragma once

#include "seat_popup_service.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

// Kernel-reported facts from the root-owned local seat-control socket. Admission is a pure
// record handoff here: it never accepts file descriptors, a PIN, or a reply endpoint.
struct SeatAdmissionPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

enum class SeatAdmissionOperation : std::uint8_t {
    begin = 1U,
    admit = 2U,
    cancel = 3U,
    approval = 4U,
};

struct SeatAdmissionBeginWireRequest final {
    RouteId route_id;
    Bytes target_challenge_record;
    Bytes target_challenge_signature;
    Bytes requester_origin_record;
    Bytes requester_origin_signature;
};

// The target-live proof fields are deliberately opaque until the target controller exports a
// signed live-session proof. The service must reject an absent proof; this codec preserves its
// exact bytes for that later verifier and never interprets it as authority.
struct SeatAdmissionWireRequest final {
    SeatAdmissionBeginWireRequest begin;
    Bytes target_live_proof_record;
    Bytes target_live_proof_signature;
};

struct SeatAdmissionCancelWireRequest final {
    RequestId request_id;
};

struct SeatAdmissionApprovalWireRequest final {
    RequestId request_id;
};

using SeatAdmissionWireRequestMessage =
    std::variant<SeatAdmissionBeginWireRequest, SeatAdmissionWireRequest,
                 SeatAdmissionCancelWireRequest, SeatAdmissionApprovalWireRequest>;

struct SeatAdmissionBeginWireSuccess final {
    Nonce nonce;
};

// These are the exact PUA, detached PUA signature, and PUC bytes emitted by the root admission
// service. The user-session popup passes them to the fixed verifier; it receives no PIN here.
struct SeatAdmissionWireSuccess final {
    Bytes admission_record;
    Bytes admission_signature;
    Bytes card_record;
};

// A cancellation acknowledgement binds the response to the request that the root service
// actually cancelled. It lets the client distinguish an acknowledgement from a lost reply.
struct SeatAdmissionCancelWireSuccess final {
    RequestId request_id;
};

struct SeatAdmissionApprovalWireSuccess final {
    Bytes approval_record;
    Bytes signature;
};

struct SeatAdmissionWireRefusal final {
    SeatAdmissionOperation operation{SeatAdmissionOperation::admit};
    Error error{Error::denied};
};

using SeatAdmissionWireResponse =
    std::variant<SeatAdmissionBeginWireSuccess, SeatAdmissionWireSuccess,
                 SeatAdmissionCancelWireSuccess, SeatAdmissionApprovalWireSuccess,
                 SeatAdmissionWireRefusal>;

[[nodiscard]] auto is_seat_admission_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_seat_admission_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto
encode_seat_admission_wire_request(const SeatAdmissionWireRequestMessage &request) -> Result<Bytes>;
[[nodiscard]] auto decode_seat_admission_wire_request(ByteView frame,
                                                      const SeatAdmissionPacketMetadata &metadata)
    -> Result<SeatAdmissionWireRequestMessage>;
[[nodiscard]] auto encode_seat_admission_wire_response(const SeatAdmissionWireResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_admission_wire_response(ByteView frame,
                                                       const SeatAdmissionPacketMetadata &metadata,
                                                       SeatAdmissionOperation expected)
    -> Result<SeatAdmissionWireResponse>;

} // namespace omarchy::privilege

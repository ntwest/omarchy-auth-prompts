#pragma once

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

enum class SeatInboxManagementOperation : std::uint8_t {
    open = 1U,
    status = 2U,
    close = 3U,
};

enum class SeatInboxManagementState : std::uint8_t {
    closed = 1U,
    opening = 2U,
    ready = 3U,
    unavailable = 4U,
};

struct SeatInboxManagementRequest final {
    SeatInboxManagementOperation operation{SeatInboxManagementOperation::open};
    RouteId route_id;
    HardwareKeyFingerprint selected_key;
};

struct SeatInboxManagementSuccess final {
    SeatInboxManagementOperation operation{SeatInboxManagementOperation::open};
    SeatInboxManagementState state{SeatInboxManagementState::closed};
};

struct SeatInboxManagementRefusal final {
    SeatInboxManagementOperation operation{SeatInboxManagementOperation::open};
    Error error{Error::denied};
};

using SeatInboxManagementWireResponse =
    std::variant<SeatInboxManagementSuccess, SeatInboxManagementRefusal>;

struct SeatInboxManagementPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

[[nodiscard]] auto encode_seat_inbox_management_request(const SeatInboxManagementRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_seat_inbox_management_request(ByteView frame,
                                     const SeatInboxManagementPacketMetadata &metadata)
    -> Result<SeatInboxManagementRequest>;
[[nodiscard]] auto
encode_seat_inbox_management_response(const SeatInboxManagementWireResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_inbox_management_response(
    ByteView frame, const SeatInboxManagementPacketMetadata &metadata,
    SeatInboxManagementOperation expected_operation) -> Result<SeatInboxManagementWireResponse>;

} // namespace omarchy::privilege

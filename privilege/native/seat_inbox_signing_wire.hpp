#pragma once

#include "seat_inbox_issuer.hpp"

#include <variant>

namespace omarchy::privilege {

struct SeatInboxSigningPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

[[nodiscard]] auto encode_seat_inbox_sign_request(const SeatInboxSignRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_inbox_sign_request(ByteView frame,
                                                  const SeatInboxSigningPacketMetadata &metadata)
    -> Result<SeatInboxSignRequest>;
[[nodiscard]] auto encode_seat_inbox_sign_response(
    const std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal> &response) -> Result<Bytes>;
[[nodiscard]] auto decode_seat_inbox_sign_response(ByteView frame,
                                                   const SeatInboxSigningPacketMetadata &metadata)
    -> Result<std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal>>;

} // namespace omarchy::privilege

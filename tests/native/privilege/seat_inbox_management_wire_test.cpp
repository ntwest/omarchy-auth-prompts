#include "seat_inbox_management_wire.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <string_view>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::uint8_t start) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(start + index);
    }
    return result;
}

[[nodiscard]] auto request(const privilege::SeatInboxManagementOperation operation)
    -> privilege::SeatInboxManagementRequest {
    return {
        .operation = operation,
        .route_id = {.value = filled<16U>(1U)},
        .selected_key = {.value = {std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'7'}}},
    };
}

[[nodiscard]] auto request_round_trips_only_enrolled_selector() -> bool {
    const auto encoded = privilege::encode_seat_inbox_management_request(
        request(privilege::SeatInboxManagementOperation::open));
    const auto decoded = encoded.has_value()
                             ? privilege::decode_seat_inbox_management_request(*encoded, {})
                             : privilege::Result<privilege::SeatInboxManagementRequest>{
                                   std::unexpected{encoded.error()}};
    return check(encoded.has_value(), "SIMQ encodes") &&
           check(decoded.has_value(), "SIMQ decodes") &&
           check(decoded->operation == privilege::SeatInboxManagementOperation::open,
                 "SIMQ retains operation") &&
           check(decoded->route_id.value ==
                     request(privilege::SeatInboxManagementOperation::open).route_id.value,
                 "SIMQ retains route") &&
           check(decoded->selected_key.value ==
                     request(privilege::SeatInboxManagementOperation::open).selected_key.value,
                 "SIMQ retains selected key");
}

[[nodiscard]] auto response_is_operation_bound_and_refusals_are_typed() -> bool {
    const privilege::SeatInboxManagementWireResponse success{privilege::SeatInboxManagementSuccess{
        .operation = privilege::SeatInboxManagementOperation::status,
        .state = privilege::SeatInboxManagementState::ready,
    }};
    const privilege::SeatInboxManagementWireResponse refusal{privilege::SeatInboxManagementRefusal{
        .operation = privilege::SeatInboxManagementOperation::close,
        .error = privilege::Error::unavailable,
    }};
    const auto encoded_success = privilege::encode_seat_inbox_management_response(success);
    const auto encoded_refusal = privilege::encode_seat_inbox_management_response(refusal);
    const auto decoded_success =
        encoded_success.has_value()
            ? privilege::decode_seat_inbox_management_response(
                  *encoded_success, privilege::SeatInboxManagementPacketMetadata(),
                  privilege::SeatInboxManagementOperation::status)
            : privilege::Result<privilege::SeatInboxManagementWireResponse>{
                  std::unexpected{encoded_success.error()}};
    const auto decoded_refusal =
        encoded_refusal.has_value()
            ? privilege::decode_seat_inbox_management_response(
                  *encoded_refusal, privilege::SeatInboxManagementPacketMetadata(),
                  privilege::SeatInboxManagementOperation::close)
            : privilege::Result<privilege::SeatInboxManagementWireResponse>{
                  std::unexpected{encoded_refusal.error()}};
    const auto cross_operation =
        encoded_success.has_value()
            ? privilege::decode_seat_inbox_management_response(
                  *encoded_success, privilege::SeatInboxManagementPacketMetadata(),
                  privilege::SeatInboxManagementOperation::open)
            : privilege::Result<privilege::SeatInboxManagementWireResponse>{
                  std::unexpected{privilege::Error::invalid_input}};
    const auto *const decoded_ready =
        decoded_success.has_value()
            ? std::get_if<privilege::SeatInboxManagementSuccess>(&*decoded_success)
            : nullptr;
    const auto *const decoded_denied =
        decoded_refusal.has_value()
            ? std::get_if<privilege::SeatInboxManagementRefusal>(&*decoded_refusal)
            : nullptr;
    return check(encoded_success.has_value(), "SIMA success encodes") &&
           check(encoded_refusal.has_value(), "SIMA refusal encodes") &&
           check(decoded_ready != nullptr &&
                     decoded_ready->state == privilege::SeatInboxManagementState::ready,
                 "SIMA retains truthful status") &&
           check(decoded_denied != nullptr &&
                     decoded_denied->error == privilege::Error::unavailable,
                 "SIMA retains refusal") &&
           check(!cross_operation.has_value(), "SIMA rejects another operation");
}

[[nodiscard]] auto malformed_selector_and_packet_abuse_refuse() -> bool {
    auto malformed = request(privilege::SeatInboxManagementOperation::open);
    malformed.selected_key.value.clear();
    const auto malformed_encoded = privilege::encode_seat_inbox_management_request(malformed);
    const auto encoded = privilege::encode_seat_inbox_management_request(
        request(privilege::SeatInboxManagementOperation::open));
    privilege::Bytes trailing = encoded.value_or(privilege::Bytes{});
    trailing.push_back(std::byte{});
    const privilege::SeatInboxManagementPacketMetadata ancillary{.received_file_descriptors = 1U};
    return check(!malformed_encoded.has_value(), "SIMQ rejects empty key") &&
           check(encoded.has_value(), "SIMQ valid setup encodes") &&
           check(!privilege::decode_seat_inbox_management_request(trailing, {}).has_value(),
                 "SIMQ rejects trailing bytes") &&
           check(encoded.has_value() &&
                     !privilege::decode_seat_inbox_management_request(*encoded, ancillary)
                          .has_value(),
                 "SIMQ rejects descriptors");
}

} // namespace

auto main() -> int {
    return request_round_trips_only_enrolled_selector() &&
                   response_is_operation_bound_and_refusals_are_typed() &&
                   malformed_selector_and_packet_abuse_refuse()
               ? 0
               : 1;
}

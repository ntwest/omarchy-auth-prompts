#include "seat_inbox_issuer.hpp"
#include "seat_inbox_signing_wire.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

namespace privilege = omarchy::privilege;

namespace {
template <std::size_t Size>
[[nodiscard]] auto filled(const std::uint8_t first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> value{};
    for (std::size_t index{}; index < value.size(); ++index) {
        value[index] = static_cast<std::byte>(first + index);
    }
    return value;
}
[[nodiscard]] auto check(const bool condition, const char *const name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}
[[nodiscard]] auto rejects_trailing_signing_requests() -> bool {
    const privilege::SeatInboxSignRequest request{
        .discovery =
            {
                .route_id = {.value = filled<16U>(1U)},
                .scope_id = {.value = filled<16U>(2U)},
                .inbox_nonce = {.value = filled<32U>(3U)},
                .relay_nonce = {.value = filled<32U>(4U)},
                .selected_key = {.value = {std::byte{'k'}}},
                .common_generation = 1U,
                .requester_broker = {.pinned_key = {std::byte{'r'}}},
                .seat_broker = {.pinned_key = {std::byte{'s'}}},
            },
    };
    const auto frame = privilege::encode_seat_inbox_sign_request(request);
    privilege::Bytes trailing = frame.value_or(privilege::Bytes{});
    trailing.push_back(std::byte{});
    return check(frame.has_value(), "canonical request encodes") &&
           check(privilege::decode_seat_inbox_sign_request(*frame, {}).has_value(),
                 "canonical request decodes") &&
           check(!privilege::decode_seat_inbox_sign_request(trailing, {}),
                 "trailing request refuses");
}
} // namespace
auto main() -> int { return rejects_trailing_signing_requests() ? 0 : 1; }

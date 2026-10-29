#include "interactive_command_wire.hpp"
#include "seat_inbox_controller.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {
class RefusingGate final : public privilege::SeatInboxControllerAdmissionGate {
  public:
    [[nodiscard]] auto authorize(const privilege::SeatInboxControllerClaim &) const
        -> privilege::Result<void> override {
        return std::unexpected{privilege::Error::denied};
    }
};

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto route() -> privilege::RouteId {
    privilege::RouteId result;
    for (std::size_t index{}; index < result.value.size(); ++index) {
        result.value[index] = static_cast<std::byte>(index + 1U);
    }
    return result;
}

[[nodiscard]] auto scope() -> privilege::RequestId {
    privilege::RequestId result;
    for (std::size_t index{}; index < result.value.size(); ++index) {
        result.value[index] = static_cast<std::byte>(index + 0x21U);
    }
    return result;
}

[[nodiscard]] auto nonce(const std::uint8_t offset) -> privilege::Nonce {
    privilege::Nonce result;
    for (std::size_t index{}; index < result.value.size(); ++index) {
        result.value[index] = static_cast<std::byte>(index + offset);
    }
    return result;
}

[[nodiscard]] auto canonical_inbox_vectors() -> bool {
    const privilege::InboxRegistrationRequest request{
        .route_id = route(),
        .scope_id = scope(),
    };
    const auto encoded = privilege::encode_inbox_registration_request(request);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_inbox_registration_request(*encoded, {})
                             : privilege::Result<privilege::InboxRegistrationRequest>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(encoded.has_value(), "PICH encodes") &&
           check(encoded->size() == 37U, "PICH fixed size") &&
           check((*encoded)[0] == std::byte{'P'} && (*encoded)[3] == std::byte{'H'},
                 "PICH magic") &&
           check(decoded.has_value(), "PICH decodes") &&
           check(decoded->route_id.value == request.route_id.value, "PICH route round-trips") &&
           check(decoded->scope_id.value == request.scope_id.value, "PICH scope round-trips") &&
           check(!privilege::decode_inbox_registration_request(*encoded,
                                                               {.received_file_descriptors = 1U}),
                 "PICH rejects descriptors");
}

[[nodiscard]] auto sic_is_canonical_and_bound() -> bool {
    std::array<std::byte, 32> executable{};
    executable.front() = std::byte{1};
    const privilege::SeatInboxControllerClaim claim{
        .route_id = route(),
        .scope_id = scope(),
        .inbox_nonce = nonce(0x41U),
        .relay_nonce = nonce(0x61U),
        .selected_key = {.value = {std::byte{4}, std::byte{7}}},
        .common_generation = 9U,
        .requester_broker = {.pinned_key = {std::byte{1}, std::byte{2}}},
        .seat_broker = {.pinned_key = {std::byte{3}, std::byte{4}}},
        .controller = {.uid = 1'000U, .pid = 1001, .start_identity = 2U},
        .controller_executable_sha256 = executable,
    };
    const auto encoded = privilege::encode_seat_inbox_controller_claim(claim);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_seat_inbox_controller_claim(*encoded)
                             : privilege::Result<privilege::SeatInboxControllerClaim>{
                                   std::unexpected{privilege::Error::invalid_input}};
    privilege::Bytes trailing = encoded.value_or(privilege::Bytes{});
    trailing.push_back(std::byte{});
    const RefusingGate gate;
    const auto role = privilege::SeatInboxControllerRole::create(claim, gate);
    return check(encoded.has_value(), "SIC encodes") && check(decoded.has_value(), "SIC decodes") &&
           check(decoded->relay_nonce.value == claim.relay_nonce.value,
                 "SIC binds root relay nonce") &&
           check(decoded->controller.uid == 1'000U, "SIC fixes controller UID") &&
           check(!privilege::decode_seat_inbox_controller_claim(trailing),
                 "SIC rejects trailing data") &&
           check(!role, "SIC role requires verified authority and activation gate");
}
} // namespace

int main() { return canonical_inbox_vectors() && sic_is_canonical_and_bound() ? 0 : 1; }

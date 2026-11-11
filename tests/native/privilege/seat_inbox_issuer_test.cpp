#include "interactive_command_wire.hpp"
#include "seat_inbox_controller.hpp"
#include "seat_inbox_issuer.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <utility>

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

class Signer final : public privilege::SeatInboxControllerRecordSigner {
  public:
    [[nodiscard]] auto sign_seat_inbox_controller_v1(const privilege::ByteView record)
        -> privilege::Result<privilege::Bytes> override {
        called = true;
        received.assign(record.begin(), record.end());
        return privilege::Bytes{std::byte{0x42}};
    }
    bool called{};
    privilege::Bytes received;
};

[[nodiscard]] auto signs_only_a_checked_canonical_controller_claim() -> bool {
    auto signer = std::make_unique<Signer>();
    Signer const *const observed = signer.get();
    const privilege::SeatInboxIssuerFacts facts{
        .controller = {.uid = 1000U, .pid = 99, .start_identity = 33U},
        .controller_executable_sha256 = filled<32U>(0x70U),
        .route_id = {.value = filled<16U>(1U)},
        .selected_key = {.value = {std::byte{'k'}}},
        .generation = 7U,
        .requester_broker = {.pinned_key = {std::byte{'r'}}},
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
    };
    auto issuer = privilege::RootSeatInboxIssuer::create_for_testing(facts, std::move(signer));
    const privilege::InboxRelayDiscovery discovery{
        .route_id = facts.route_id,
        .scope_id = {.value = filled<16U>(2U)},
        .inbox_nonce = {.value = filled<32U>(3U)},
        .relay_nonce = {.value = filled<32U>(4U)},
        .selected_key = facts.selected_key,
        .common_generation = facts.generation,
        .requester_broker = facts.requester_broker,
        .seat_broker = facts.seat_broker,
    };
    const auto issued = issuer ? (*issuer)->issue({.discovery = discovery})
                               : privilege::Result<privilege::SeatInboxSignSuccess>{
                                     std::unexpected{privilege::Error::denied}};
    const auto decoded = issued
                             ? privilege::decode_seat_inbox_controller_claim(issued->claim_record)
                             : privilege::Result<privilege::SeatInboxControllerClaim>{
                                   std::unexpected{privilege::Error::denied}};
    return check(issued.has_value(), "issuer accepts checked discovery") &&
           check(observed->called, "narrow signer is called") &&
           check(decoded.has_value() && decoded->controller.pid == 99 &&
                     decoded->controller.start_identity == 33U &&
                     decoded->controller_executable_sha256 == facts.controller_executable_sha256,
                 "SIC binds retained controller") &&
           check(issued->signature == privilege::Bytes{std::byte{0x42}},
                 "signer output is retained");
}

} // namespace

auto main() -> int { return signs_only_a_checked_canonical_controller_claim() ? 0 : 1; }

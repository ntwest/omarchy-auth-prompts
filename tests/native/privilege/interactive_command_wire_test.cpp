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

[[nodiscard]] auto hex_bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size() / 2U);
    for (std::size_t index{}; index < text.size(); index += 2U) {
        const auto digit = [](const char character) -> std::uint8_t {
            return static_cast<std::uint8_t>(character >= 'a' ? character - 'a' + 10
                                                              : character - '0');
        };
        const auto upper = static_cast<std::uint8_t>(digit(text[index]) << 4U);
        result.push_back(static_cast<std::byte>(upper | digit(text[index + 1U])));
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

[[nodiscard]] auto pic_family_literal_vectors() -> bool {
    const auto claim = privilege::SeatInboxControllerClaim{
        .route_id = route(),
        .scope_id = scope(),
        .inbox_nonce = nonce(0x41U),
        .relay_nonce = nonce(0x61U),
        .selected_key = {.value = {std::byte{4}, std::byte{7}}},
        .common_generation = 9U,
        .requester_broker = {.pinned_key = {std::byte{1}, std::byte{2}}},
        .seat_broker = {.pinned_key = {std::byte{3}, std::byte{4}}},
        .controller = {.uid = 1'000U, .pid = 1001, .start_identity = 2U},
        .controller_executable_sha256 =
            [] {
                std::array<std::byte, 32> value{};
                value.front() = std::byte{1};
                return value;
            }(),
    };
    const auto sic = privilege::encode_seat_inbox_controller_claim(claim);
    const privilege::InboxRegistrationChallenge challenge{
        .route_id = route(),
        .scope_id = scope(),
        .inbox_nonce = nonce(0x41U),
        .selected_key = {.value = {std::byte{4}, std::byte{7}}},
        .common_generation = 9U,
    };
    const privilege::InboxRelayDiscovery discovery{
        .route_id = route(),
        .scope_id = scope(),
        .inbox_nonce = nonce(0x41U),
        .relay_nonce = nonce(0x61U),
        .selected_key = {.value = {std::byte{4}, std::byte{7}}},
        .common_generation = 9U,
        .requester_broker = {.pinned_key = {std::byte{1}, std::byte{2}}},
        .seat_broker = {.pinned_key = {std::byte{3}, std::byte{4}}},
    };
    const privilege::InboxRegistrationVerification verified{
        .route_id = route(),
        .scope_id = scope(),
        .inbox_nonce = nonce(0x41U),
    };
    const auto pica = privilege::encode_inbox_registration_reply(challenge);
    const auto picq = privilege::encode_inbox_relay_query({.route_id = route()});
    const auto picd = privilege::encode_inbox_relay_discovery_reply(discovery);
    const auto pics =
        sic.has_value()
            ? privilege::encode_inbox_claim_submission(
                  {.claim_record = *sic, .signature = {std::byte{0x55}}})
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    const auto picv = privilege::encode_inbox_registration_verification_reply(verified);
    const auto overlong = [](privilege::Bytes value) {
        value.resize(privilege::Limits::maximum_frame_bytes + 1U);
        return value;
    };
    return check(pica.has_value() &&
                     *pica ==
                         hex_bytes("5049434101000102030405060708090a0b0c0d0e0f102122232425262728"
                                   "292a2b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455"
                                   "565758595a5b5c5d5e5f60000204070000000000000009"),
                 "PICA literal success vector") &&
           check(picq.has_value() &&
                     *picq == hex_bytes("50494351010102030405060708090a0b0c0d0e0f10"),
                 "PICQ literal vector") &&
           check(
               picd.has_value() &&
                   *picd ==
                       hex_bytes("5049434401000102030405060708090a0b0c0d0e0f102122232425262728292a2"
                                 "b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455565758595a"
                                 "5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797"
                                 "a7b7c7d7e7f80000204070000000000000009000000020102000000020304"),
               "PICD literal success vector") &&
           check(
               sic.has_value() &&
                   *sic ==
                       hex_bytes(
                           "53494301bb0102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2e2"
                           "f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162"
                           "636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8000020407000"
                           "0000000000009000000020102000000020304000003e8000003e9000000000000000201"
                           "00000000000000000000000000000000000000000000000000000000000000"),
               "SIC literal vector") &&
           check(pics.has_value() &&
                     *pics ==
                         hex_bytes("5049435301000000ad53494301bb0102030405060708090a0b0c0d0e0f10212"
                                   "2232425262728292a2b2c2d2e2f304142434445464748494a4b4c4d4e4f5051"
                                   "52535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707"
                                   "172737475767778797a7b7c7d7e7f8000020407000000000000000900000002"
                                   "0102000000020304000003e8000003e90000000000000002010000000000000"
                                   "00000000000000000000000000000000000000000000000000000000155"),
                 "PICS literal SIC envelope") &&
           check(
               picv.has_value() &&
                   *picv ==
                       hex_bytes(
                           "5049435601000102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2"
                           "e2f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"),
               "PICV literal success vector") &&
           check(!privilege::decode_inbox_registration_reply(overlong(*pica), {}),
                 "PICA rejects oversized frame") &&
           check(!privilege::decode_inbox_relay_query(overlong(*picq), {}),
                 "PICQ rejects oversized frame") &&
           check(!privilege::decode_inbox_relay_discovery_reply(overlong(*picd), {}),
                 "PICD rejects oversized frame") &&
           check(!privilege::decode_inbox_claim_submission(overlong(*pics), {}),
                 "PICS rejects oversized frame") &&
           check(!privilege::decode_inbox_registration_verification_reply(overlong(*picv), {}),
                 "PICV rejects oversized frame");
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

int main() {
    return canonical_inbox_vectors() && sic_is_canonical_and_bound() && pic_family_literal_vectors()
               ? 0
               : 1;
}

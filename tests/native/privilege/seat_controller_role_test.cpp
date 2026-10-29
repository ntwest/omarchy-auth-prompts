#include "seat_controller_role.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <optional>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

class RefusingGate final : public privilege::SeatControllerRoleAdmissionGate {
  public:
    [[nodiscard]] auto authorize(const privilege::SeatControllerRoleGrant &) const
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

template <std::size_t Size>
[[nodiscard]] auto filled(const std::uint8_t start) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(start + index);
    }
    return result;
}

[[nodiscard]] auto digest(const std::uint8_t start) -> privilege::Bytes {
    const auto value = filled<32U>(start);
    return {value.begin(), value.end()};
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

[[nodiscard]] auto grant(const privilege::SeatControllerRoleSubpurpose subpurpose)
    -> privilege::SeatControllerRoleGrant {
    return {
        .subpurpose = subpurpose,
        .route_id = {.value = filled<16U>(1U)},
        .selected_key = {.value = {std::byte{'k'}, std::byte{'e'}, std::byte{'y'}}},
        .common_generation = 7U,
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
        .requester_broker = {.pinned_key = {std::byte{'r'}}},
        .target_broker = {.pinned_key = {std::byte{'t'}}},
        .controller = {.uid = 1'000U, .pid = 42, .start_identity = 99U},
        .controller_executable_sha256 = filled<32U>(0x40U),
        .grant_nonce = {.value = filled<32U>(0x60U)},
        .request_id = {.value = filled<16U>(0x80U)},
        .invocation_digest = {.value = digest(0xA0U)},
        .ticket = subpurpose == privilege::SeatControllerRoleSubpurpose::target_output_attach
                      ? std::nullopt
                      : std::optional{privilege::Nonce{.value = filled<32U>(0xC0U)}},
    };
}

[[nodiscard]] auto
canonical_subpurpose_round_trip(const privilege::SeatControllerRoleSubpurpose subpurpose,
                                const privilege::Bytes &literal) -> bool {
    const auto value = grant(subpurpose);
    const auto encoded = privilege::encode_seat_controller_role_grant(value);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_seat_controller_role_grant(*encoded)
                             : privilege::Result<privilege::SeatControllerRoleGrant>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto reencoded =
        decoded.has_value()
            ? privilege::encode_seat_controller_role_grant(*decoded)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    return check(encoded.has_value(), "SRC encodes") &&
           check(encoded.has_value() && *encoded == literal, "SRC literal encodes") &&
           check(privilege::decode_seat_controller_role_grant(literal).has_value(),
                 "SRC literal decodes") &&
           check(decoded.has_value(), "SRC decodes") &&
           check(decoded.has_value() && decoded->subpurpose == subpurpose,
                 "SRC preserves subpurpose") &&
           check(decoded.has_value() && decoded->ticket.has_value() == value.ticket.has_value(),
                 "SRC preserves ticket condition") &&
           check(reencoded.has_value() && encoded.has_value() && *encoded == *reencoded,
                 "SRC canonically re-encodes");
}

[[nodiscard]] auto canonical_round_trip() -> bool {
    const auto requester_literal =
        hex_bytes("53524301bc010102030405060708090a0b0c0d0e0f1000036b65790000000000000007"
                  "000000017300000001720000000174000003e80000002a0000000000000063404142434445464748"
                  "494a4b4c4d4e4f"
                  "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071727374757677"
                  "78797a7b7c7d7e7f"
                  "808182838485868788898a8b8c8d8e8fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"
                  "b8b9babbbcbdbebf01"
                  "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf");
    const auto target_literal =
        hex_bytes("53524301bc020102030405060708090a0b0c0d0e0f1000036b65790000000000000007"
                  "000000017300000001720000000174000003e80000002a0000000000000063404142434445464748"
                  "494a4b4c4d4e4f"
                  "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071727374757677"
                  "78797a7b7c7d7e7f"
                  "808182838485868788898a8b8c8d8e8fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"
                  "b8b9babbbcbdbebf00");
    const auto output_literal =
        hex_bytes("53524301bc030102030405060708090a0b0c0d0e0f1000036b65790000000000000007"
                  "000000017300000001720000000174000003e80000002a0000000000000063404142434445464748"
                  "494a4b4c4d4e4f"
                  "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071727374757677"
                  "78797a7b7c7d7e7f"
                  "808182838485868788898a8b8c8d8e8fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"
                  "b8b9babbbcbdbebf01"
                  "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf");
    return canonical_subpurpose_round_trip(privilege::SeatControllerRoleSubpurpose::requester_proof,
                                           requester_literal) &&
           canonical_subpurpose_round_trip(
               privilege::SeatControllerRoleSubpurpose::target_output_attach, target_literal) &&
           canonical_subpurpose_round_trip(
               privilege::SeatControllerRoleSubpurpose::requester_output_attach, output_literal);
}

[[nodiscard]] auto rejection_vectors() -> bool {
    auto requester = privilege::encode_seat_controller_role_grant(
        grant(privilege::SeatControllerRoleSubpurpose::requester_proof));
    auto target = privilege::encode_seat_controller_role_grant(
        grant(privilege::SeatControllerRoleSubpurpose::target_output_attach));
    if (!requester || !target) {
        return false;
    }
    privilege::Bytes requester_record{*requester};
    const privilege::Bytes &target_record{*target};
    if (requester_record.size() < 179U || target_record.size() < 179U) {
        return false;
    }
    auto wrong_purpose = requester_record;
    wrong_purpose[4] = std::byte{0xBB};
    auto wrong_subpurpose = requester_record;
    wrong_subpurpose[5] = std::byte{4};
    auto ticket_missing = requester_record;
    ticket_missing.resize(ticket_missing.size() - 33U);
    ticket_missing.push_back(std::byte{});
    auto ticket_present = target_record;
    ticket_present[ticket_present.size() - 1U] = std::byte{1};
    const auto appended_ticket = filled<32U>(1U);
    ticket_present.insert(ticket_present.end(), appended_ticket.begin(), appended_ticket.end());
    auto zero_route = requester_record;
    for (std::size_t index{6U}; index < 22U; ++index) {
        zero_route[index] = std::byte{};
    }
    auto zero_uid = requester_record;
    for (std::size_t index{50U}; index < 54U; ++index) {
        zero_uid[index] = std::byte{};
    }
    auto zero_nonce = requester_record;
    for (std::size_t index{98U}; index < 130U; ++index) {
        zero_nonce[index] = std::byte{};
    }
    auto zero_digest = requester_record;
    for (std::size_t index{146U}; index < 178U; ++index) {
        zero_digest[index] = std::byte{};
    }
    auto oversized_pin = requester_record;
    oversized_pin[35U] = std::byte{};
    oversized_pin[36U] = std::byte{};
    oversized_pin[37U] = std::byte{2};
    oversized_pin[38U] = std::byte{1};
    auto trailing = requester_record;
    trailing.push_back(std::byte{});
    requester_record.pop_back();
    return check(!privilege::decode_seat_controller_role_grant(wrong_purpose),
                 "SRC rejects wrong purpose") &&
           check(!privilege::decode_seat_controller_role_grant(wrong_subpurpose),
                 "SRC rejects role") &&
           check(!privilege::decode_seat_controller_role_grant(ticket_missing),
                 "SRC rejects missing ticket") &&
           check(!privilege::decode_seat_controller_role_grant(ticket_present),
                 "SRC rejects forbidden ticket") &&
           check(!privilege::decode_seat_controller_role_grant(zero_route),
                 "SRC rejects zero identifier") &&
           check(!privilege::decode_seat_controller_role_grant(zero_uid),
                 "SRC rejects wrong UID") &&
           check(!privilege::decode_seat_controller_role_grant(zero_nonce),
                 "SRC rejects zero nonce") &&
           check(!privilege::decode_seat_controller_role_grant(zero_digest),
                 "SRC rejects zero digest") &&
           check(!privilege::decode_seat_controller_role_grant(oversized_pin),
                 "SRC rejects field limit") &&
           check(!privilege::decode_seat_controller_role_grant(trailing),
                 "SRC rejects trailing bytes") &&
           check(!privilege::decode_seat_controller_role_grant(requester_record),
                 "SRC rejects truncation");
}

[[nodiscard]] auto role_remains_admission_gated() -> bool {
    const RefusingGate gate;
    const auto result = privilege::SeatControllerRole::create(
        grant(privilege::SeatControllerRoleSubpurpose::requester_proof), gate);
    return check(!result, "SRC role refuses without active authority and durable acknowledgement");
}

} // namespace

int main() {
    return canonical_round_trip() && rejection_vectors() && role_remains_admission_gated() ? 0 : 1;
}

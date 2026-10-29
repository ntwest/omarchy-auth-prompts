#include "seat_controller_role.hpp"
#include "seat_controller_role_vectors.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string_view>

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
    if (!check(encoded.has_value(), "SRC encodes") ||
        !check(encoded.has_value() && *encoded == literal, "SRC literal encodes")) {
        return false;
    }
    const auto decoded = privilege::decode_seat_controller_role_grant(literal);
    if (!check(decoded.has_value(), "SRC literal decodes")) {
        return false;
    }
    const auto reencoded = privilege::encode_seat_controller_role_grant(*decoded);
    return check(decoded->subpurpose == subpurpose, "SRC preserves subpurpose") &&
           check(decoded->ticket.has_value() == value.ticket.has_value(),
                 "SRC preserves ticket condition") &&
           check(reencoded.has_value() && *encoded == *reencoded, "SRC canonically re-encodes");
}

[[nodiscard]] auto canonical_round_trip() -> bool {
    namespace vectors = privilege::seat_controller_role_vectors;
    const auto requester_literal = hex_bytes(vectors::requester_proof_hex);
    const auto target_literal = hex_bytes(vectors::target_output_attach_hex);
    const auto output_literal = hex_bytes(vectors::requester_output_attach_hex);
    return canonical_subpurpose_round_trip(privilege::SeatControllerRoleSubpurpose::requester_proof,
                                           requester_literal) &&
           canonical_subpurpose_round_trip(
               privilege::SeatControllerRoleSubpurpose::target_output_attach, target_literal) &&
           canonical_subpurpose_round_trip(
               privilege::SeatControllerRoleSubpurpose::requester_output_attach, output_literal);
}

[[nodiscard]] auto shared_source(const std::string_view source) -> std::string_view {
    namespace vectors = privilege::seat_controller_role_vectors;
    if (source == "requester_proof") {
        return vectors::requester_proof_hex;
    }
    if (source == "target_output_attach") {
        return vectors::target_output_attach_hex;
    }
    if (source == "requester_output_attach") {
        return vectors::requester_output_attach_hex;
    }
    return {};
}

[[nodiscard]] auto
apply_negative_vector(const privilege::seat_controller_role_vectors::NegativeVector &negative)
    -> std::optional<privilege::Bytes> {
    auto record = hex_bytes(shared_source(negative.source));
    const auto value = hex_bytes(negative.value_hex);
    if (record.empty()) {
        return std::nullopt;
    }
    if (negative.operation == "replace") {
        if (negative.offset > record.size() || value.size() > record.size() - negative.offset) {
            return std::nullopt;
        }
        std::ranges::copy(value, record.begin() + static_cast<std::ptrdiff_t>(negative.offset));
        return record;
    }
    if (negative.operation == "append") {
        record.insert(record.end(), value.begin(), value.end());
        return record;
    }
    if (negative.operation == "truncate" && negative.offset <= record.size()) {
        record.resize(record.size() - negative.offset);
        return record;
    }
    return std::nullopt;
}

[[nodiscard]] auto rejection_vectors() -> bool {
    namespace vectors = privilege::seat_controller_role_vectors;
    return std::ranges::all_of(vectors::negative_vectors, [](const auto &negative) {
        const auto record = apply_negative_vector(negative);
        return check(record.has_value() && !privilege::decode_seat_controller_role_grant(*record),
                     negative.name);
    });
}

} // namespace

int main() { return canonical_round_trip() && rejection_vectors() ? 0 : 1; }

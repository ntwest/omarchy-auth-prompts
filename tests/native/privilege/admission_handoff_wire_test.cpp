#include "admission_handoff_wire.hpp"

#include "types.hpp"

#include <array>
#include <cstddef>
#include <expected>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto exact_request_round_trip() -> bool {
    const auto encoded = privilege::encode_admission_handoff_wire_request();
    const auto decoded = encoded.has_value()
                             ? privilege::decode_admission_handoff_wire_request(*encoded, {})
                             : privilege::Result<void>{std::unexpected{encoded.error()}};
    return encoded.has_value() && decoded.has_value();
}

[[nodiscard]] auto malformed_or_described_request_refuses() -> bool {
    const std::array<std::byte, 5U> malformed{
        std::byte{'P'}, std::byte{'A'}, std::byte{'H'}, std::byte{'T'}, std::byte{2},
    };
    const std::array<std::byte, 6U> payload{
        std::byte{'P'}, std::byte{'A'}, std::byte{'H'}, std::byte{'T'}, std::byte{1}, std::byte{0},
    };
    return !privilege::decode_admission_handoff_wire_request(malformed, {}).has_value() &&
           !privilege::decode_admission_handoff_wire_request(payload, {}).has_value() &&
           !privilege::decode_admission_handoff_wire_request(
                *privilege::encode_admission_handoff_wire_request(),
                {.received_file_descriptors = 1U})
                .has_value() &&
           !privilege::decode_admission_handoff_wire_request(
                *privilege::encode_admission_handoff_wire_request(), {.packet_truncated = true})
                .has_value();
}

[[nodiscard]] auto replies_are_exact_and_descriptor_free() -> bool {
    const auto success =
        privilege::encode_admission_handoff_wire_response(privilege::AdmissionHandoffWireSuccess{});
    const auto refusal = privilege::encode_admission_handoff_wire_response(
        privilege::AdmissionHandoffWireRefusal{.error = privilege::Error::denied});
    const auto decoded_success =
        success.has_value() ? privilege::decode_admission_handoff_wire_response(*success, {})
                            : privilege::Result<privilege::AdmissionHandoffWireReply>{
                                  std::unexpected{success.error()}};
    const auto decoded_refusal =
        refusal.has_value() ? privilege::decode_admission_handoff_wire_response(*refusal, {})
                            : privilege::Result<privilege::AdmissionHandoffWireReply>{
                                  std::unexpected{refusal.error()}};
    const privilege::Bytes invalid_refusal{
        std::byte{'P'}, std::byte{'A'}, std::byte{'H'},
        std::byte{'R'}, std::byte{1},   std::byte{0xff},
    };
    return decoded_success.has_value() && decoded_refusal.has_value() &&
           std::holds_alternative<privilege::AdmissionHandoffWireSuccess>(*decoded_success) &&
           std::holds_alternative<privilege::AdmissionHandoffWireRefusal>(*decoded_refusal) &&
           !privilege::decode_admission_handoff_wire_response(*success,
                                                              {.received_file_descriptors = 1U})
                .has_value() &&
           !privilege::decode_admission_handoff_wire_response(invalid_refusal, {}).has_value() &&
           !privilege::decode_admission_handoff_wire_response(*success, {.control_truncated = true})
                .has_value();
}

} // namespace

auto main() -> int {
    return exact_request_round_trip() && malformed_or_described_request_refuses() &&
                   replies_are_exact_and_descriptor_free()
               ? 0
               : 1;
}

#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <expected>
#include <iostream>
#include <string_view>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const unsigned char first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto as_bytes(const std::array<std::byte, Size> &source) -> privilege::Bytes {
    return {source.begin(), source.end()};
}

[[nodiscard]] auto challenge() -> privilege::SeatFreshnessChallenge {
    return {
        .context =
            {
                .request_id = {.value = filled<16U>(1U)},
                .route_id = {.value = filled<16U>(21U)},
                .target_preflight_nonce = {.value = filled<32U>(41U)},
                .seat_broker = {.pinned_key = bytes("seat-broker")},
                .seat_boot_identity = {.value = as_bytes(filled<32U>(81U))},
            },
        .freshness_nonce = {.value = filled<32U>(121U)},
        .sequence = 7U,
    };
}

[[nodiscard]] auto observation() -> privilege::SeatObservation {
    const auto value = challenge();
    return {
        .context = value.context,
        .freshness_nonce = value.freshness_nonce,
        .sequence = value.sequence,
        .state = privilege::SeatObservationState::unlocked,
    };
}

[[nodiscard]] auto round_trips_canonical_bindings() -> bool {
    const auto value = observation();
    const auto record = privilege::encode_seat_observation_record(value);
    const auto decoded =
        record.has_value()
            ? privilege::decode_seat_observation_record(*record)
            : privilege::Result<privilege::SeatObservation>{std::unexpected{record.error()}};
    const auto request =
        privilege::encode_seat_observation_wire_request({.challenge = challenge()});
    const auto decoded_request = request.has_value()
                                     ? privilege::decode_seat_observation_wire_request(*request, {})
                                     : privilege::Result<privilege::SeatObservationWireRequest>{
                                           std::unexpected{request.error()}};
    const privilege::SignedSeatObservation signed_observation{
        .observation = value,
        .signature = bytes("seat-observation-signature"),
    };
    const auto response =
        privilege::encode_seat_observation_wire_response(privilege::SeatObservationWireResponse{
            privilege::SeatObservationWireSuccess{.observation = signed_observation}});
    const auto decoded_response =
        response.has_value() ? privilege::decode_seat_observation_wire_response(*response, {})
                             : privilege::Result<privilege::SeatObservationWireResponse>{
                                   std::unexpected{response.error()}};
    const auto *const success =
        decoded_response.has_value()
            ? std::get_if<privilege::SeatObservationWireSuccess>(&*decoded_response)
            : nullptr;
    return check(record.has_value(), "canonical record encodes") &&
           check(decoded.has_value(), "canonical record decodes") &&
           check(decoded->context.request_id.value == value.context.request_id.value,
                 "record binds request") &&
           check(decoded->context.route_id.value == value.context.route_id.value,
                 "record binds route") &&
           check(decoded->context.target_preflight_nonce.value ==
                     value.context.target_preflight_nonce.value,
                 "record binds target preflight nonce") &&
           check(decoded->context.seat_broker.pinned_key == value.context.seat_broker.pinned_key,
                 "record binds seat broker") &&
           check(decoded->context.seat_boot_identity.value ==
                     value.context.seat_boot_identity.value,
                 "record binds seat boot") &&
           check(decoded->freshness_nonce.value == value.freshness_nonce.value,
                 "record binds freshness nonce") &&
           check(decoded->sequence == value.sequence, "record binds sequence") &&
           check(decoded->state == value.state, "record binds state") &&
           check(request.has_value() && privilege::is_seat_observation_wire_request(*request),
                 "challenge has SOFQ magic") &&
           check(decoded_request.has_value() && decoded_request->challenge.freshness_nonce.value ==
                                                    challenge().freshness_nonce.value,
                 "challenge round trips") &&
           check(response.has_value() && privilege::is_seat_observation_wire_response(*response),
                 "response has SOFA magic") &&
           check(success != nullptr, "response decodes") &&
           check(success->observation.observation.sequence == value.sequence,
                 "response preserves observation") &&
           check(success->observation.signature == signed_observation.signature,
                 "response preserves detached signature");
}

[[nodiscard]] auto rejects_cross_domain_and_malformed_packets() -> bool {
    const auto value = observation();
    const auto record = privilege::encode_seat_observation_record(value);
    const auto request =
        privilege::encode_seat_observation_wire_request({.challenge = challenge()});
    if (!record.has_value() || !request.has_value()) {
        return false;
    }
    privilege::Bytes wrong_domain = *record;
    constexpr std::size_t domain_offset{4U};
    wrong_domain[domain_offset] = std::byte{0xB5U};
    privilege::Bytes trailing_record = *record;
    trailing_record.push_back(std::byte{});
    privilege::Bytes truncated_request = *request;
    truncated_request.pop_back();
    privilege::Bytes trailing_request = *request;
    trailing_request.push_back(std::byte{});
    const privilege::SeatObservationPacketMetadata descriptors{
        .received_file_descriptors = 1U,
    };
    const privilege::SeatObservationPacketMetadata packet_truncated{.packet_truncated = true};
    const privilege::SeatObservationPacketMetadata control_truncated{.control_truncated = true};
    const auto refused =
        privilege::encode_seat_observation_wire_response(privilege::SeatObservationWireResponse{
            privilege::SeatObservationWireRefusal{.error = privilege::Error::expired}});
    if (!refused.has_value()) {
        return false;
    }
    const auto decoded_refusal = privilege::decode_seat_observation_wire_response(*refused, {});
    const auto *const refusal =
        decoded_refusal.has_value()
            ? std::get_if<privilege::SeatObservationWireRefusal>(&*decoded_refusal)
            : nullptr;
    privilege::Bytes truncated_response = *refused;
    truncated_response.pop_back();
    privilege::Bytes trailing_response = *refused;
    trailing_response.push_back(std::byte{});
    return check(!privilege::decode_seat_observation_record(wrong_domain).has_value(),
                 "foreign signature domain refuses") &&
           check(!privilege::decode_seat_observation_record(trailing_record).has_value(),
                 "trailing canonical record refuses") &&
           check(
               !privilege::decode_seat_observation_wire_request(truncated_request, {}).has_value(),
               "truncated request refuses") &&
           check(!privilege::decode_seat_observation_wire_request(trailing_request, {}).has_value(),
                 "trailing request refuses") &&
           check(
               !privilege::decode_seat_observation_wire_request(*request, descriptors).has_value(),
               "request descriptors refuse") &&
           check(!privilege::decode_seat_observation_wire_request(*request, packet_truncated)
                      .has_value(),
                 "truncated packet metadata refuses") &&
           check(!privilege::decode_seat_observation_wire_request(*request, control_truncated)
                      .has_value(),
                 "truncated control metadata refuses") &&
           check(refusal != nullptr && refusal->error == privilege::Error::expired,
                 "typed refusal decodes") &&
           check(!privilege::decode_seat_observation_wire_response(truncated_response, {})
                      .has_value(),
                 "truncated response refuses") &&
           check(
               !privilege::decode_seat_observation_wire_response(trailing_response, {}).has_value(),
               "trailing response refuses") &&
           check(
               !privilege::decode_seat_observation_wire_response(*refused, descriptors).has_value(),
               "response descriptors refuse") &&
           check(!privilege::decode_seat_observation_wire_response(*refused, packet_truncated)
                      .has_value(),
                 "truncated response metadata refuses") &&
           check(!privilege::decode_seat_observation_wire_response(*refused, control_truncated)
                      .has_value(),
                 "truncated response control metadata refuses");
}

} // namespace

auto main() -> int {
    return round_trips_canonical_bindings() && rejects_cross_domain_and_malformed_packets() ? 0 : 1;
}

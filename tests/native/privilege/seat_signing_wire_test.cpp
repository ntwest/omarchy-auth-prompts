#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_signing_wire.hpp"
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

[[nodiscard]] auto proof() -> privilege::SignedSeatBootProof {
    return {
        .proof =
            {
                .request_id = {.value = filled<16U>(1U)},
                .route_id = {.value = filled<16U>(21U)},
                .target_preflight_nonce = {.value = filled<32U>(41U)},
                .target_broker = {.pinned_key = bytes("target-broker")},
                .target_route = {.pinned_key = bytes("target-route")},
                .seat_broker = {.pinned_key = bytes("seat-broker")},
                .seat_route = {.pinned_key = bytes("seat-route")},
                .target_boot_identity = {.value = as_bytes(filled<32U>(161U))},
                .seat_boot_identity = {.value = as_bytes(filled<32U>(81U))},
            },
        .signature = bytes("seat-boot-signature"),
    };
}

[[nodiscard]] auto observation() -> privilege::SignedSeatObservation {
    const auto value = challenge();
    return {
        .observation =
            {
                .context = value.context,
                .freshness_nonce = value.freshness_nonce,
                .sequence = value.sequence,
                .state = privilege::SeatObservationState::unlocked,
            },
        .signature = bytes("seat-observation-signature"),
    };
}

[[nodiscard]] auto round_trips_bounded_requests_and_responses() -> bool {
    const privilege::SeatSigningPacketMetadata clean{};
    const privilege::SeatSigningWireRequest boot_request{privilege::SeatSigningBootProofWireRequest{
        .target_challenge_record = bytes("exact-target-challenge"),
        .target_challenge_signature = bytes("target-signature"),
    }};
    const privilege::SeatSigningWireRequest observation_request{
        privilege::SeatSigningObservationWireRequest{.challenge = challenge()}};
    const auto encoded_boot = privilege::encode_seat_signing_wire_request(boot_request);
    const auto encoded_observation =
        privilege::encode_seat_signing_wire_request(observation_request);
    const auto decoded_boot = encoded_boot.has_value()
                                  ? privilege::decode_seat_signing_wire_request(*encoded_boot, {})
                                  : privilege::Result<privilege::SeatSigningWireRequest>{
                                        std::unexpected{encoded_boot.error()}};
    const auto decoded_observation =
        encoded_observation.has_value()
            ? privilege::decode_seat_signing_wire_request(*encoded_observation, {})
            : privilege::Result<privilege::SeatSigningWireRequest>{
                  std::unexpected{encoded_observation.error()}};
    const auto encoded_proof =
        privilege::encode_seat_signing_wire_response(privilege::SeatSigningWireResponse{
            privilege::SeatSigningBootProofWireSuccess{.proof = proof()}});
    const auto decoded_proof =
        encoded_proof.has_value()
            ? privilege::decode_seat_signing_wire_response(
                  *encoded_proof, clean, privilege::SeatSigningOperation::boot_proof)
            : privilege::Result<privilege::SeatSigningWireResponse>{
                  std::unexpected{encoded_proof.error()}};
    const auto encoded_observation_response =
        privilege::encode_seat_signing_wire_response(privilege::SeatSigningWireResponse{
            privilege::SeatSigningObservationWireSuccess{.observation = observation()}});
    const auto decoded_observation_response =
        encoded_observation_response.has_value()
            ? privilege::decode_seat_signing_wire_response(
                  *encoded_observation_response, clean,
                  privilege::SeatSigningOperation::observation)
            : privilege::Result<privilege::SeatSigningWireResponse>{
                  std::unexpected{encoded_observation_response.error()}};
    const auto *const decoded_boot_value =
        decoded_boot.has_value()
            ? std::get_if<privilege::SeatSigningBootProofWireRequest>(&*decoded_boot)
            : nullptr;
    const auto *const decoded_observation_value =
        decoded_observation.has_value()
            ? std::get_if<privilege::SeatSigningObservationWireRequest>(&*decoded_observation)
            : nullptr;
    const auto *const decoded_proof_value =
        decoded_proof.has_value()
            ? std::get_if<privilege::SeatSigningBootProofWireSuccess>(&*decoded_proof)
            : nullptr;
    const auto *const decoded_observation_response_value =
        decoded_observation_response.has_value()
            ? std::get_if<privilege::SeatSigningObservationWireSuccess>(
                  &*decoded_observation_response)
            : nullptr;
    return check(encoded_boot.has_value() && privilege::is_seat_signing_wire_request(*encoded_boot),
                 "boot request has seat-signing magic") &&
           check(decoded_boot_value != nullptr &&
                     decoded_boot_value->target_challenge_record ==
                         bytes("exact-target-challenge") &&
                     decoded_boot_value->target_challenge_signature == bytes("target-signature"),
                 "boot request preserves exact target tuple") &&
           check(decoded_observation_value != nullptr &&
                     decoded_observation_value->challenge.freshness_nonce.value ==
                         challenge().freshness_nonce.value,
                 "observation request carries only freshness challenge") &&
           check(encoded_proof.has_value() &&
                     privilege::is_seat_signing_wire_response(*encoded_proof) &&
                     decoded_proof_value != nullptr &&
                     decoded_proof_value->proof.proof.route_id.value ==
                         proof().proof.route_id.value,
                 "boot proof response round trips") &&
           check(decoded_observation_response_value != nullptr &&
                     decoded_observation_response_value->observation.observation.sequence ==
                         observation().observation.sequence,
                 "observation response round trips");
}

[[nodiscard]] auto rejects_wrong_operation_and_packet_abuse() -> bool {
    const privilege::SeatSigningPacketMetadata clean{};
    const privilege::SeatSigningWireRequest request{privilege::SeatSigningBootProofWireRequest{
        .target_challenge_record = bytes("challenge"),
        .target_challenge_signature = bytes("signature"),
    }};
    const auto encoded = privilege::encode_seat_signing_wire_request(request);
    const auto response =
        privilege::encode_seat_signing_wire_response(privilege::SeatSigningWireResponse{
            privilege::SeatSigningBootProofWireSuccess{.proof = proof()}});
    const auto invalid_refusal = privilege::encode_seat_signing_wire_response(
        privilege::SeatSigningWireResponse{privilege::SeatSigningWireRefusal{
            .operation = privilege::SeatSigningOperation::reserved,
            .error = privilege::Error::denied,
        }});
    if (!encoded.has_value() || !response.has_value()) {
        return false;
    }
    privilege::Bytes truncated = *encoded;
    truncated.pop_back();
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    privilege::Bytes response_trailing = *response;
    response_trailing.push_back(std::byte{});
    const privilege::SeatSigningPacketMetadata descriptors{.received_file_descriptors = 1U};
    const privilege::SeatSigningPacketMetadata packet_truncated{.packet_truncated = true};
    const privilege::SeatSigningPacketMetadata control_truncated{.control_truncated = true};
    return check(!privilege::decode_seat_signing_wire_request(truncated, {}).has_value(),
                 "truncated request refuses") &&
           check(!privilege::decode_seat_signing_wire_request(trailing, {}).has_value(),
                 "trailing request refuses") &&
           check(!privilege::decode_seat_signing_wire_request(*encoded, descriptors).has_value() &&
                     !privilege::decode_seat_signing_wire_request(*encoded, packet_truncated)
                          .has_value() &&
                     !privilege::decode_seat_signing_wire_request(*encoded, control_truncated)
                          .has_value(),
                 "packet abuse refuses") &&
           check(!privilege::decode_seat_signing_wire_response(
                      *response, clean, privilege::SeatSigningOperation::observation)
                      .has_value(),
                 "cross-operation response refuses") &&
           check(!privilege::decode_seat_signing_wire_response(
                      response_trailing, clean, privilege::SeatSigningOperation::boot_proof)
                      .has_value(),
                 "trailing response refuses") &&
           check(!invalid_refusal.has_value(), "invalid refusal operation refuses");
}

[[nodiscard]] auto accepts_frame_fitting_root_verifier_signature() -> bool {
    const privilege::Bytes signature(4'097U, std::byte{0xA5U});
    const privilege::SeatSigningWireRequest request{privilege::SeatSigningBootProofWireRequest{
        .target_challenge_record = bytes("target-challenge"),
        .target_challenge_signature = signature,
    }};
    const auto encoded = privilege::encode_seat_signing_wire_request(request);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_seat_signing_wire_request(*encoded, {})
                             : privilege::Result<privilege::SeatSigningWireRequest>{
                                   std::unexpected{encoded.error()}};
    const auto *const boot =
        decoded.has_value() ? std::get_if<privilege::SeatSigningBootProofWireRequest>(&*decoded)
                            : nullptr;
    const auto encoded_response = privilege::encode_seat_signing_wire_response(
        privilege::SeatSigningWireResponse{privilege::SeatSigningBootProofWireSuccess{
            .proof = {.proof = proof().proof, .signature = signature},
        }});
    const privilege::SeatSigningPacketMetadata clean{};
    const auto decoded_response =
        encoded_response.has_value()
            ? privilege::decode_seat_signing_wire_response(
                  *encoded_response, clean, privilege::SeatSigningOperation::boot_proof)
            : privilege::Result<privilege::SeatSigningWireResponse>{
                  std::unexpected{encoded_response.error()}};
    const auto *const proof_response =
        decoded_response.has_value()
            ? std::get_if<privilege::SeatSigningBootProofWireSuccess>(&*decoded_response)
            : nullptr;
    return check(boot != nullptr && boot->target_challenge_signature == signature,
                 "frame-fitting target signature round trips") &&
           check(proof_response != nullptr && proof_response->proof.signature == signature,
                 "frame-fitting seat signature round trips");
}

} // namespace

auto main() -> int {
    return round_trips_bounded_requests_and_responses() &&
                   rejects_wrong_operation_and_packet_abuse() &&
                   accepts_frame_fitting_root_verifier_signature()
               ? 0
               : 1;
}

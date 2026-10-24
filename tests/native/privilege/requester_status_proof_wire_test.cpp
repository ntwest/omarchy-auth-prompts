#include "requester_status_proof.hpp"
#include "requester_status_proof_wire.hpp"
#include "status_protocol.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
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

[[nodiscard]] auto challenge() -> privilege::Result<privilege::SignedTargetStatusChallenge> {
    const privilege::StatusChallenge value{
        .request_id = {.value = filled<16U>(1U)},
        .route_id = {.value = filled<16U>(21U)},
        .target_nonce = {.value = filled<32U>(41U)},
        .target_boot_identity = {.value = as_bytes(filled<32U>(81U))},
        .policy_generation = 7U,
        .target_broker = {.pinned_key = bytes("target-broker")},
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .requester_uid = 1'000U,
        .response_deadline = std::chrono::seconds{30},
    };
    const auto record = privilege::encode_status_challenge(value);
    return record.has_value() ? privilege::Result<privilege::SignedTargetStatusChallenge>{{
                                    .record = *record,
                                    .signature = bytes("target-signature"),
                                }}
                              : privilege::Result<privilege::SignedTargetStatusChallenge>{
                                    std::unexpected{record.error()}};
}

[[nodiscard]] auto proof() -> privilege::Result<privilege::SignedRequesterStatusProof> {
    const auto signed_challenge = challenge();
    const auto decoded = signed_challenge.has_value()
                             ? privilege::decode_status_challenge(signed_challenge->record)
                             : privilege::Result<privilege::StatusChallenge>{
                                   std::unexpected{signed_challenge.error()}};
    const auto digest =
        decoded.has_value()
            ? privilege::status_challenge_digest(*decoded)
            : privilege::Result<privilege::ChallengeDigest>{std::unexpected{decoded.error()}};
    if (!decoded.has_value() || !digest.has_value()) {
        return std::unexpected{digest.has_value() ? decoded.error() : digest.error()};
    }
    const privilege::StatusProof value{
        .request_id = decoded->request_id,
        .route_id = decoded->route_id,
        .target_nonce = decoded->target_nonce,
        .challenge_digest = *digest,
        .requester_broker = decoded->requester_broker,
        .requester_uid = decoded->requester_uid,
    };
    const auto record = privilege::encode_status_proof(value);
    return record.has_value() ? privilege::Result<privilege::SignedRequesterStatusProof>{{
                                    .record = *record,
                                    .signature = bytes("requester-signature"),
                                }}
                              : privilege::Result<privilege::SignedRequesterStatusProof>{
                                    std::unexpected{record.error()}};
}

[[nodiscard]] auto round_trips() -> bool {
    const auto signed_challenge = challenge();
    const auto signed_proof = proof();
    if (!check(signed_challenge.has_value() && signed_proof.has_value(), "fixtures build")) {
        return false;
    }
    const auto request =
        privilege::encode_requester_status_proof_wire_request({.challenge = *signed_challenge});
    const auto decoded_request =
        request.has_value() ? privilege::decode_requester_status_proof_wire_request(*request, {})
                            : privilege::Result<privilege::RequesterStatusProofWireRequest>{
                                  std::unexpected{privilege::Error::invalid_input}};
    const auto response = privilege::encode_requester_status_proof_wire_response(
        privilege::RequesterStatusProofWireResponse{
            privilege::RequesterStatusProofWireSuccess{.proof = *signed_proof}});
    const auto decoded_response =
        response.has_value() ? privilege::decode_requester_status_proof_wire_response(*response, {})
                             : privilege::Result<privilege::RequesterStatusProofWireResponse>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const success =
        decoded_response.has_value()
            ? std::get_if<privilege::RequesterStatusProofWireSuccess>(&*decoded_response)
            : nullptr;
    return check(request.has_value(), "request encodes") &&
           check(privilege::is_requester_status_proof_wire_request(*request),
                 "request has PSPQ magic") &&
           check(decoded_request.has_value(), "request decodes") &&
           check(decoded_request->challenge.record == signed_challenge->record,
                 "request keeps canonical challenge record") &&
           check(decoded_request->challenge.signature == signed_challenge->signature,
                 "request keeps target signature") &&
           check(response.has_value(), "response encodes") &&
           check(privilege::is_requester_status_proof_wire_response(*response),
                 "response has PSPA magic") &&
           check(success != nullptr, "response decodes") &&
           check(success->proof.record == signed_proof->record,
                 "response keeps canonical proof record") &&
           check(success->proof.signature == signed_proof->signature,
                 "response keeps requester signature");
}

[[nodiscard]] auto refusals_and_malformed_frames_refuse() -> bool {
    const auto signed_challenge = challenge();
    const auto signed_proof = proof();
    if (!signed_challenge.has_value() || !signed_proof.has_value()) {
        return false;
    }
    const auto encoded =
        privilege::encode_requester_status_proof_wire_request({.challenge = *signed_challenge});
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes truncated = *encoded;
    truncated.pop_back();
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    privilege::Bytes altered_record = *encoded;
    constexpr std::size_t first_record_byte{5U + 4U};
    altered_record[first_record_byte] ^= std::byte{1};
    const privilege::RequesterStatusProofPacketMetadata descriptors{
        .received_file_descriptors = 1U,
    };
    const privilege::RequesterStatusProofPacketMetadata packet_truncated{.packet_truncated = true};
    const privilege::RequesterStatusProofPacketMetadata control_truncated{
        .control_truncated = true,
    };
    const auto refused = privilege::encode_requester_status_proof_wire_response(
        privilege::RequesterStatusProofWireResponse{
            privilege::RequesterStatusProofWireRefusal{.error = privilege::Error::expired}});
    const auto decoded_refusal =
        refused.has_value() ? privilege::decode_requester_status_proof_wire_response(*refused, {})
                            : privilege::Result<privilege::RequesterStatusProofWireResponse>{
                                  std::unexpected{privilege::Error::invalid_input}};
    const auto *const refusal =
        decoded_refusal.has_value()
            ? std::get_if<privilege::RequesterStatusProofWireRefusal>(&*decoded_refusal)
            : nullptr;
    const auto successful_response = privilege::encode_requester_status_proof_wire_response(
        privilege::RequesterStatusProofWireResponse{
            privilege::RequesterStatusProofWireSuccess{.proof = *signed_proof}});
    if (!successful_response.has_value()) {
        return false;
    }
    privilege::Bytes altered_proof = *successful_response;
    constexpr std::size_t first_proof_byte{5U + 1U + 4U};
    altered_proof[first_proof_byte] ^= std::byte{1};
    privilege::Bytes unknown_refusal{
        std::byte{'P'}, std::byte{'S'},  std::byte{'P'},  std::byte{'A'},
        std::byte{1},   std::byte{0xFF}, std::byte{0x80},
    };
    return check(!privilege::decode_requester_status_proof_wire_request(truncated, {}).has_value(),
                 "truncated request refuses") &&
           check(!privilege::decode_requester_status_proof_wire_request(trailing, {}).has_value(),
                 "trailing request refuses") &&
           check(!privilege::decode_requester_status_proof_wire_request(altered_record, {})
                      .has_value(),
                 "noncanonical challenge record refuses") &&
           check(!privilege::decode_requester_status_proof_wire_request(*encoded, descriptors)
                      .has_value(),
                 "request descriptors refuse") &&
           check(!privilege::decode_requester_status_proof_wire_request(*encoded, packet_truncated)
                      .has_value(),
                 "truncated packet metadata refuses") &&
           check(!privilege::decode_requester_status_proof_wire_request(*encoded, control_truncated)
                      .has_value(),
                 "truncated control metadata refuses") &&
           check(refusal != nullptr && refusal->error == privilege::Error::expired,
                 "typed refusal decodes") &&
           check(!privilege::decode_requester_status_proof_wire_response(*refused, descriptors)
                      .has_value(),
                 "response descriptors refuse") &&
           check(!privilege::decode_requester_status_proof_wire_response(*refused, packet_truncated)
                      .has_value(),
                 "truncated response metadata refuses") &&
           check(
               !privilege::decode_requester_status_proof_wire_response(*refused, control_truncated)
                    .has_value(),
               "truncated response control metadata refuses") &&
           check(!privilege::decode_requester_status_proof_wire_response(altered_proof, {})
                      .has_value(),
                 "noncanonical proof response refuses") &&
           check(!privilege::decode_requester_status_proof_wire_response(unknown_refusal, {})
                      .has_value(),
                 "unknown response refusal refuses");
}

} // namespace

auto main() -> int { return round_trips() && refusals_and_malformed_frames_refuse() ? 0 : 1; }

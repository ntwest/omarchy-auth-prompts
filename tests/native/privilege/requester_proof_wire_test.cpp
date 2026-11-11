#include "broker.hpp"
#include "protocol.hpp"
#include "requester_origin_proof.hpp"
#include "requester_proof_wire.hpp"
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

[[nodiscard]] auto invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/id"), bytes("-u")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("fixture-id")},
        .working_directory = bytes("/tmp"),
        .environment_policy = {.digest = bytes("fixture-environment")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("recipient")},
                .uid = 1'000U,
            },
    };
}

[[nodiscard]] auto request() -> privilege::Result<privilege::RequesterProofWireRequest> {
    const auto source = invocation();
    const auto digest = privilege::invocation_digest(source);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    return privilege::RequesterProofWireRequest{
        .notice =
            {
                .request_id = {.value = filled<16U>(1U)},
                .route_id = {.value = filled<16U>(21U)},
                .target_nonce = {.value = filled<32U>(41U)},
                .target_boot_identity = {.value = as_bytes(filled<32U>(81U))},
                .target_policy_generation = 7U,
                .invocation_digest = *digest,
            },
        .invocation = source,
    };
}

[[nodiscard]] auto attestation() -> privilege::Result<privilege::RequesterProofWireSuccess> {
    const auto source = request();
    if (!source.has_value()) {
        return std::unexpected{source.error()};
    }
    const privilege::OriginAttestation value{
        .route_id = source->notice.route_id,
        .request_id = source->notice.request_id,
        .target_nonce = source->notice.target_nonce,
        .requester_caller = {.uid = 1'000U, .pid = 222, .start_identity = 33U},
        .invocation_digest = source->notice.invocation_digest,
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .signature = {std::byte{0}, std::byte{1}, std::byte{2}},
    };
    const auto record = privilege::encode_origin_attestation_record(value);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    return privilege::RequesterProofWireSuccess{
        .attestation = value,
        .record = *record,
        .signature = value.signature,
    };
}

[[nodiscard]] auto request_round_trip() -> bool {
    const auto source = request();
    if (!check(source.has_value(), "request fixture builds")) {
        return false;
    }
    const auto encoded = privilege::encode_requester_proof_wire_request(*source);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_requester_proof_wire_request(*encoded, {})
                             : privilege::Result<privilege::RequesterProofWireRequest>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(encoded.has_value(), "request encodes") &&
           check(privilege::is_requester_proof_wire_request(*encoded), "request has PRPQ magic") &&
           check(decoded.has_value(), "request decodes") &&
           check(decoded->notice.request_id.value == source->notice.request_id.value,
                 "request keeps target request ID") &&
           check(decoded->notice.route_id.value == source->notice.route_id.value,
                 "request keeps route ID") &&
           check(decoded->notice.target_nonce.value == source->notice.target_nonce.value,
                 "request keeps target nonce") &&
           check(decoded->notice.target_boot_identity.value ==
                     source->notice.target_boot_identity.value,
                 "request keeps target boot identity") &&
           check(decoded->notice.target_policy_generation ==
                     source->notice.target_policy_generation,
                 "request keeps target policy generation") &&
           check(decoded->notice.invocation_digest.value == source->notice.invocation_digest.value,
                 "request keeps invocation digest") &&
           check(decoded->invocation.argv == source->invocation.argv,
                 "request keeps canonical invocation") &&
           check(privilege::decode_requester_proof_wire_request(*encoded, {}).has_value(),
                 "wire replay stays a codec concern, not admission");
}

[[nodiscard]] auto response_round_trip() -> bool {
    const auto source = attestation();
    if (!check(source.has_value(), "response fixture builds")) {
        return false;
    }
    const privilege::RequesterProofWireResponse success{*source};
    const auto encoded = privilege::encode_requester_proof_wire_response(success);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_requester_proof_wire_response(*encoded, {})
                             : privilege::Result<privilege::RequesterProofWireResponse>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const value = decoded.has_value()
                                  ? std::get_if<privilege::RequesterProofWireSuccess>(&*decoded)
                                  : nullptr;
    const privilege::RequesterProofWireResponse refusal{
        privilege::RequesterProofWireRefusal{.error = privilege::Error::expired}};
    const auto refused = privilege::encode_requester_proof_wire_response(refusal);
    const auto decoded_refusal = refused.has_value()
                                     ? privilege::decode_requester_proof_wire_response(*refused, {})
                                     : privilege::Result<privilege::RequesterProofWireResponse>{
                                           std::unexpected{privilege::Error::invalid_input}};
    const auto *const refusal_value =
        decoded_refusal.has_value()
            ? std::get_if<privilege::RequesterProofWireRefusal>(&*decoded_refusal)
            : nullptr;
    return check(encoded.has_value(), "success response encodes") &&
           check(privilege::is_requester_proof_wire_response(*encoded),
                 "response has PRPA magic") &&
           check(value != nullptr, "success response decodes") &&
           check(value->record == source->record, "success keeps canonical POR record") &&
           check(value->signature == source->signature, "success keeps binary POR signature") &&
           check(value->attestation.requester_caller.pid ==
                     source->attestation.requester_caller.pid,
                 "success keeps attested caller") &&
           check(refused.has_value(), "refusal encodes") &&
           check(refusal_value != nullptr && refusal_value->error == privilege::Error::expired,
                 "typed refusal decodes");
}

[[nodiscard]] auto malformed_frames_refuse() -> bool {
    const auto source = request();
    const auto encoded =
        source.has_value()
            ? privilege::encode_requester_proof_wire_request(*source)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes truncated = *encoded;
    truncated.pop_back();
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    privilege::Bytes wrong_magic = *encoded;
    wrong_magic.front() = std::byte{'X'};
    privilege::Bytes bad_digest = *encoded;
    constexpr std::size_t digest_offset{5U + 16U + 16U + 32U + 4U + 32U + 8U};
    bad_digest[digest_offset] ^= std::byte{1};
    const privilege::RequesterProofPacketMetadata descriptors{
        .received_file_descriptors = 1U,
    };
    const privilege::RequesterProofPacketMetadata packet_truncated{.packet_truncated = true};
    const privilege::RequesterProofPacketMetadata control_truncated{.control_truncated = true};

    const auto response = attestation();
    if (!response.has_value()) {
        return false;
    }
    const auto encoded_response = privilege::encode_requester_proof_wire_response(
        privilege::RequesterProofWireResponse{*response});
    if (!encoded_response.has_value()) {
        return false;
    }
    privilege::Bytes altered_por = *encoded_response;
    constexpr std::size_t response_record_offset{5U + 1U + 4U};
    altered_por[response_record_offset] = std::byte{'X'};
    auto mismatched_signature = *response;
    mismatched_signature.attestation.signature = bytes("different-signature");
    privilege::Bytes unknown_refusal{
        std::byte{'P'}, std::byte{'R'},  std::byte{'P'},  std::byte{'A'},
        std::byte{1},   std::byte{0xFF}, std::byte{0x80},
    };
    return check(!privilege::decode_requester_proof_wire_request(truncated, {}).has_value(),
                 "truncated request refuses") &&
           check(!privilege::decode_requester_proof_wire_request(trailing, {}).has_value(),
                 "trailing request refuses") &&
           check(!privilege::decode_requester_proof_wire_request(wrong_magic, {}).has_value(),
                 "wrong request magic refuses") &&
           check(!privilege::decode_requester_proof_wire_request(bad_digest, {}).has_value(),
                 "mismatched invocation digest refuses") &&
           check(!privilege::decode_requester_proof_wire_request(*encoded, descriptors).has_value(),
                 "request descriptors refuse") &&
           check(!privilege::decode_requester_proof_wire_request(*encoded, packet_truncated)
                      .has_value(),
                 "truncated request metadata refuses") &&
           check(!privilege::decode_requester_proof_wire_request(*encoded, control_truncated)
                      .has_value(),
                 "truncated control metadata refuses") &&
           check(!privilege::decode_requester_proof_wire_response(altered_por, {}).has_value(),
                 "noncanonical POR response refuses") &&
           check(!privilege::decode_requester_proof_wire_response(unknown_refusal, {}).has_value(),
                 "unknown refusal refuses") &&
           check(!privilege::decode_requester_proof_wire_response(*encoded_response, descriptors)
                      .has_value(),
                 "response descriptors refuse") &&
           check(
               !privilege::decode_requester_proof_wire_response(*encoded_response, packet_truncated)
                    .has_value(),
               "truncated response metadata refuses") &&
           check(!privilege::decode_requester_proof_wire_response(*encoded_response,
                                                                  control_truncated)
                      .has_value(),
                 "truncated response control metadata refuses") &&
           check(!privilege::encode_requester_proof_wire_response(
                      privilege::RequesterProofWireResponse{mismatched_signature})
                      .has_value(),
                 "response with mismatched attestation signature refuses");
}

} // namespace

auto main() -> int {
    return request_round_trip() && response_round_trip() && malformed_frames_refuse() ? 0 : 1;
}

#include "broker.hpp"
#include "interactive_command_wire.hpp"
#include "queued_command.hpp"
#include "requester_origin_proof.hpp"
#include "seat_inbox_controller.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {
[[nodiscard]] auto
terminal_matches(const privilege::Result<privilege::QueryQueuedInteractiveCommandReply> &reply,
                 const privilege::QueuedCommandStatus status,
                 const std::optional<std::uint8_t> code = std::nullopt) -> bool {
    if (!reply.has_value()) {
        return false;
    }
    const auto *const terminal = std::get_if<privilege::QueuedInteractiveCommandTerminal>(&*reply);
    return terminal != nullptr && terminal->status == status && terminal->code == code;
}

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
    const auto literal = hex_bytes("50494348010102030405060708090a0b0c0d0e0f10212"
                                   "2232425262728292a2b2c2d2e2f30");
    const auto literal_decoded = privilege::decode_inbox_registration_request(literal, {});
    privilege::Bytes truncated = literal;
    truncated.pop_back();
    return check(encoded.has_value(), "PICH encodes") &&
           check(*encoded == literal, "PICH literal encodes") &&
           check(literal_decoded.has_value(), "PICH literal decodes") &&
           check(literal_decoded->route_id.value == request.route_id.value, "PICH literal route") &&
           check(literal_decoded->scope_id.value == request.scope_id.value, "PICH literal scope") &&
           check(decoded.has_value(), "PICH decodes") &&
           check(decoded->route_id.value == request.route_id.value, "PICH route round-trips") &&
           check(decoded->scope_id.value == request.scope_id.value, "PICH scope round-trips") &&
           check(!privilege::decode_inbox_registration_request(*encoded,
                                                               {.received_file_descriptors = 1U}),
                 "PICH rejects descriptors") &&
           check(!privilege::decode_inbox_registration_request(truncated, {}),
                 "PICH rejects truncation") &&
           check(!privilege::decode_inbox_registration_request(literal, {.packet_truncated = true}),
                 "PICH rejects truncated packet metadata") &&
           check(
               !privilege::decode_inbox_registration_request(literal, {.control_truncated = true}),
               "PICH rejects truncated control metadata");
}

template <typename Decoder>
[[nodiscard]] auto rejects_zero_descriptor_frame_negatives(const privilege::Bytes &literal,
                                                           Decoder decoder,
                                                           const std::string_view family) -> bool {
    privilege::Bytes truncated = literal;
    truncated.pop_back();
    return check(!decoder(truncated, {}), std::string{family} + " rejects truncation") &&
           check(!decoder(literal, {.received_file_descriptors = 1U}),
                 std::string{family} + " rejects descriptors") &&
           check(!decoder(literal, {.packet_truncated = true}),
                 std::string{family} + " rejects packet truncation") &&
           check(!decoder(literal, {.control_truncated = true}),
                 std::string{family} + " rejects control truncation");
}

[[nodiscard]] auto piro_literal_vectors() -> bool {
    const privilege::QueuedOriginProofRequest request{
        .route_id = route(),
        .request_id = scope(),
        .ticket =
            {
                .value = nonce(0x41U).value,
            },
        .notice =
            {
                .request_id = scope(),
                .route_id = route(),
                .target_nonce = nonce(0x61U),
                .target_boot_identity =
                    {
                        .value = hex_bytes("8182838485868788898a8b8c8d8e8f9091929"
                                           "39495969798999a9b9c9d9e9fa0"),
                    },
                .target_policy_generation = 9U,
                .invocation_digest =
                    {
                        .value = hex_bytes("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b"
                                           "3b4b5b6b7b8b9babbbcbdbebfc0"),
                    },
            },
    };
    const auto literal = hex_bytes("5049524f010102030405060708090a0b0c0d0e0f102122232425262728292a"
                                   "2b2c2d2e2f30"
                                   "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
                                   "606162636465"
                                   "666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8000000020"
                                   "818283848586"
                                   "8788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa00000000000"
                                   "000009a1a2a3a4"
                                   "a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0");
    const auto encoded = privilege::encode_queued_origin_proof_request(request);
    const auto decoded = privilege::decode_queued_origin_proof_request(literal, {});
    const auto refusal = hex_bytes("50494f53010102");
    const auto decoded_refusal = privilege::decode_queued_origin_proof_reply(refusal, {});
    const privilege::OriginAttestation attestation{
        .route_id = request.route_id,
        .request_id = request.request_id,
        .target_nonce = request.notice.target_nonce,
        .requester_caller = {.uid = 1000U, .pid = 7, .start_identity = 9U},
        .invocation_digest = request.notice.invocation_digest,
        .requester_broker = {.pinned_key = {std::byte{1}, std::byte{2}}},
        .signature = {std::byte{3}},
    };
    const auto attestation_record = privilege::encode_origin_attestation_record(attestation);
    const privilege::QueuedOriginProofSuccess matching_outer_pin{
        .attestation = attestation,
        .record = attestation_record.has_value() ? *attestation_record : privilege::Bytes{},
        .signature = attestation.signature,
        .requester_broker = attestation.requester_broker,
    };
    const privilege::QueuedOriginProofSuccess mismatched_outer_pin{
        .attestation = attestation,
        .record = attestation_record.has_value() ? *attestation_record : privilege::Bytes{},
        .signature = attestation.signature,
        .requester_broker = {.pinned_key = {std::byte{4}, std::byte{5}}},
    };
    const auto mismatched_encoded =
        privilege::encode_queued_origin_proof_reply(mismatched_outer_pin);
    const auto matching_encoded = privilege::encode_queued_origin_proof_reply(matching_outer_pin);
    privilege::Bytes mismatched_wire =
        matching_encoded.has_value() ? *matching_encoded : privilege::Bytes{};
    if (mismatched_wire.size() >= 2U) {
        mismatched_wire[mismatched_wire.size() - 2U] = std::byte{4};
        mismatched_wire.back() = std::byte{5};
    }
    const auto decoded_mismatched_outer_pin =
        privilege::decode_queued_origin_proof_reply(mismatched_wire, {});
    return check(encoded.has_value() && *encoded == literal, "PIRO literal request vector") &&
           check(decoded.has_value() && decoded->route_id.value == request.route_id.value &&
                     decoded->request_id.value == request.request_id.value &&
                     decoded->ticket.value == request.ticket.value &&
                     decoded->notice.target_nonce.value == request.notice.target_nonce.value &&
                     decoded->notice.invocation_digest.value ==
                         request.notice.invocation_digest.value,
                 "PIRO literal request decodes") &&
           check(decoded_refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                         *decoded_refusal),
                 "PIOS literal refusal decodes") &&
           check(!mismatched_encoded.has_value(),
                 "PIOS rejects an outer requester pin that differs from the "
                 "signed POR record") &&
           check(matching_encoded.has_value() && !decoded_mismatched_outer_pin.has_value(),
                 "PIOS decoder rejects a wire requester pin that differs from "
                 "the signed POR "
                 "record") &&
           rejects_zero_descriptor_frame_negatives(
               literal, privilege::decode_queued_origin_proof_request, "PIRO") &&
           rejects_zero_descriptor_frame_negatives(
               refusal, privilege::decode_queued_origin_proof_reply, "PIOS");
}

[[nodiscard]] auto pipb_pipv_literal_vectors() -> bool {
    const privilege::Bytes malformed_pipb =
        hex_bytes("50495042010102030405060708090a0b0c0d0e0f2122232425262728292a2b"
                  "2c2d2e2f4142434445464748"
                  "494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60");
    const privilege::Bytes success =
        hex_bytes("5049505601002122232425262728292a2b2c2d2e2f30010203040506070809"
                  "0a0b0c0d0e0f10414243444546"
                  "4748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60a1a2a3a4a5"
                  "a6a7a8a9aaabacadaeafb0b1b2"
                  "b3b4b5b6b7b8b9babbbcbdbebfc0");
    const auto decoded = privilege::decode_direct_queued_prepare_bind_reply(success, {});
    const auto *const bound =
        decoded.has_value() ? std::get_if<privilege::DirectQueuedPrepareBindSuccess>(&*decoded)
                            : nullptr;
    const auto refusal =
        privilege::decode_direct_queued_prepare_bind_reply(hex_bytes("50495056010102"), {});
    const auto zero_digest = privilege::encode_direct_queued_prepare_bind_reply(
        privilege::DirectQueuedPrepareBindReply{privilege::DirectQueuedPrepareBindSuccess{
            .request_id = scope(),
            .route_id = route(),
            .target_nonce = nonce(0x41U),
            .challenge_digest = {.value = privilege::Bytes(32U, std::byte{})},
        }});
    return check(!privilege::decode_direct_queued_prepare_bind_request(malformed_pipb, {}),
                 "PIPB rejects a truncated shared target tuple") &&
           rejects_zero_descriptor_frame_negatives(
               malformed_pipb, privilege::decode_direct_queued_prepare_bind_request, "PIPB") &&
           check(bound != nullptr && bound->request_id.value == scope().value &&
                     bound->route_id.value == route().value &&
                     bound->target_nonce.value == nonce(0x41U).value &&
                     bound->challenge_digest.value ==
                         hex_bytes("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b"
                                   "7b8b9babbbcbdbebfc0"),
                 "PIPV literal success decodes exact four facts") &&
           check(refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(*refusal),
                 "PIPV literal refusal decodes") &&
           check(!zero_digest.has_value(), "PIPV refuses an all-zero challenge digest") &&
           rejects_zero_descriptor_frame_negatives(
               success, privilege::decode_direct_queued_prepare_bind_reply, "PIPV");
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
    const auto picv_request = privilege::encode_inbox_registration_verification(verified);
    const auto pica_literal =
        hex_bytes("5049434101000102030405060708090a0b0c0d0e0f102122232425262728"
                  "292a2b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455"
                  "565758595a5b5c5d5e5f60000204070000000000000009");
    const auto picq_literal = hex_bytes("50494351010102030405060708090a0b0c0d0e0f10");
    const auto picd_literal =
        hex_bytes("5049434401000102030405060708090a0b0c0d0e0f102122232425262728292a2"
                  "b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455565758595a"
                  "5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797"
                  "a7b7c7d7e7f80000204070000000000000009000000020102000000020304");
    const auto pics_literal =
        hex_bytes("5049435301000000ad53494301bb0102030405060708090a0b0c0d0e0f10212"
                  "2232425262728292a2b2c2d2e2f304142434445464748494a4b4c4d4e4f5051"
                  "52535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707"
                  "172737475767778797a7b7c7d7e7f8000020407000000000000000900000002"
                  "0102000000020304000003e8000003e90000000000000002010000000000000"
                  "00000000000000000000000000000000000000000000000000000000155");
    const auto picv_request_literal =
        hex_bytes("50494356010102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2"
                  "e2f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60");
    const auto picv_reply_literal =
        hex_bytes("5049435601000102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2"
                  "e2f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60");
    const auto pica_refusal = hex_bytes("50494341010102");
    const auto picd_refusal = hex_bytes("50494344010102");
    const auto picv_refusal = hex_bytes("50494356010102");
    const auto decoded_pica = privilege::decode_inbox_registration_reply(pica_literal, {});
    const auto decoded_picq = privilege::decode_inbox_relay_query(picq_literal, {});
    const auto decoded_picd = privilege::decode_inbox_relay_discovery_reply(picd_literal, {});
    const auto decoded_pics = privilege::decode_inbox_claim_submission(pics_literal, {});
    const auto decoded_picv_request =
        privilege::decode_inbox_registration_verification(picv_request_literal, {});
    const auto decoded_picv_reply =
        privilege::decode_inbox_registration_verification_reply(picv_reply_literal, {});
    const auto decoded_pica_refusal = privilege::decode_inbox_registration_reply(pica_refusal, {});
    const auto decoded_picd_refusal =
        privilege::decode_inbox_relay_discovery_reply(picd_refusal, {});
    const auto decoded_picv_refusal =
        privilege::decode_inbox_registration_verification_reply(picv_refusal, {});
    auto boundary_challenge = challenge;
    boundary_challenge.selected_key.value.assign(512U, std::byte{0x5a});
    const auto boundary_pica = privilege::encode_inbox_registration_reply(boundary_challenge);
    boundary_challenge.selected_key.value.push_back(std::byte{0x5a});
    const auto excessive_pica = privilege::encode_inbox_registration_reply(boundary_challenge);
    const auto arbitrary_pics = privilege::encode_inbox_claim_submission(
        {.claim_record = {std::byte{0x01}}, .signature = {std::byte{0x55}}});
    const auto overlong = [](privilege::Bytes value) {
        value.resize(privilege::Limits::maximum_frame_bytes + 1U);
        return value;
    };
    return check(pica.has_value() && *pica == pica_literal, "PICA literal success vector") &&
           check(picq.has_value() && *picq == picq_literal, "PICQ literal vector") &&
           check(picd.has_value() && *picd == picd_literal, "PICD literal success vector") &&
           check(sic.has_value() && *sic == hex_bytes("53494301bb0102030405060708090a0b0c0d0e0f1"
                                                      "02122232425262728292a2b2c2d2e2"
                                                      "f304142434445464748494a4b4c4d4e4f50515253"
                                                      "5455565758595a5b5c5d5e5f606162"
                                                      "636465666768696a6b6c6d6e6f707172737475767"
                                                      "778797a7b7c7d7e7f8000020407000"
                                                      "00000000000090000000201020000000203040000"
                                                      "03e8000003e9000000000000000201"
                                                      "00000000000000000000000000000000000000000"
                                                      "000000000000000000000"),
                 "SIC literal vector") &&
           check(pics.has_value() && *pics == pics_literal, "PICS literal SIC envelope") &&
           check(picv_request.has_value() && *picv_request == picv_request_literal,
                 "PICV request literal vector") &&
           check(picv.has_value() && *picv == picv_reply_literal, "PICV reply literal vector") &&
           check(decoded_pica.has_value() &&
                     std::holds_alternative<privilege::InboxRegistrationChallenge>(*decoded_pica),
                 "PICA literal success decodes") &&
           check(decoded_picq.has_value(), "PICQ literal decodes") &&
           check(decoded_picd.has_value() &&
                     std::holds_alternative<privilege::InboxRelayDiscovery>(*decoded_picd),
                 "PICD literal success decodes") &&
           check(decoded_pics.has_value() && decoded_pics->claim_record == *sic,
                 "PICS literal success decodes") &&
           check(decoded_picv_request.has_value(), "PICV request literal decodes") &&
           check(decoded_picv_reply.has_value() &&
                     std::holds_alternative<privilege::InboxRegistrationVerification>(
                         *decoded_picv_reply),
                 "PICV reply literal decodes") &&
           check(decoded_pica_refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                         *decoded_pica_refusal),
                 "PICA literal refusal decodes") &&
           check(decoded_picd_refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                         *decoded_picd_refusal),
                 "PICD literal refusal decodes") &&
           check(decoded_picv_refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                         *decoded_picv_refusal),
                 "PICV literal refusal decodes") &&
           check(boundary_pica.has_value() &&
                     privilege::decode_inbox_registration_reply(*boundary_pica, {}).has_value(),
                 "PICA accepts the 512-byte key boundary") &&
           check(!excessive_pica, "PICA rejects a key above the decoder bound") &&
           check(!arbitrary_pics, "PICS rejects a noncanonical SIC record") &&
           rejects_zero_descriptor_frame_negatives(
               pica_literal, privilege::decode_inbox_registration_reply, "PICA") &&
           rejects_zero_descriptor_frame_negatives(picq_literal,
                                                   privilege::decode_inbox_relay_query, "PICQ") &&
           rejects_zero_descriptor_frame_negatives(
               picd_literal, privilege::decode_inbox_relay_discovery_reply, "PICD") &&
           rejects_zero_descriptor_frame_negatives(
               pics_literal, privilege::decode_inbox_claim_submission, "PICS") &&
           rejects_zero_descriptor_frame_negatives(
               picv_request_literal, privilege::decode_inbox_registration_verification,
               "PICV request") &&
           rejects_zero_descriptor_frame_negatives(
               picv_reply_literal, privilege::decode_inbox_registration_verification_reply,
               "PICV reply") &&
           rejects_zero_descriptor_frame_negatives(
               pica_refusal, privilege::decode_inbox_registration_reply, "PICA refusal") &&
           rejects_zero_descriptor_frame_negatives(
               picd_refusal, privilege::decode_inbox_relay_discovery_reply, "PICD refusal") &&
           rejects_zero_descriptor_frame_negatives(
               picv_refusal, privilege::decode_inbox_registration_verification_reply,
               "PICV refusal") &&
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

template <std::size_t Size>
[[nodiscard]] auto sequence(const std::uint8_t first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

[[nodiscard]] auto pirq_pira_literal_vectors() -> bool {
    const auto piv =
        hex_bytes("5049560100000001000000022f61000000022f610000000169000000012f0000000165"
                  "000000000172000003e8");
    const auto pirq_literal =
        hex_bytes("50495251010102030405060708090a0b0c0d0e0f100000002d5049560100000001000000"
                  "02"
                  "2f61000000022f610000000169000000012f0000000165000000000172000003e800");
    const privilege::QueueInteractiveCommandRequest request{
        .route_id = route(),
        .canonical_invocation = piv,
        .mode = privilege::QueuedCommandMode::direct,
    };
    const privilege::QueueInteractiveCommandReceipt receipt{
        .request_id = {.value = sequence<16U>(0x10U)},
        .ticket = {.value = sequence<32U>(0x20U)},
        .route_id = {.value = sequence<16U>(0x00U)},
        .invocation_digest = {.value = sequence<32U>(0x60U)},
        .mode = privilege::QueuedCommandMode::direct,
    };
    const auto pira_literal =
        hex_bytes("504952410100101112131415161718191a1b1c1d1e1f202122232425262728"
                  "292a2b2c2d2e2f"
                  "303132333435363738393a3b3c3d3e3f000102030405060708090a0b0c0d0e"
                  "0f606162636465"
                  "666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f00");
    const auto pira_refusal = hex_bytes("50495241010102");
    const auto pirn_literal = hex_bytes("5049524e010102030405060708090a0b0c0d0e0f10");
    const auto pirc_literal =
        hex_bytes("5049524301101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e"
                  "2f"
                  "303132333435363738393a3b3c3d3e3f000102030405060708090a0b0c0d0e0f");
    const auto picc_literal = hex_bytes("504943430100101112131415161718191a1b1c1d"
                                        "1e1f000102030405060708090a0b0c0d0e0f");
    const auto picc_refusal = hex_bytes("50494343010102");
    const auto pirw_literal =
        hex_bytes("5049525701101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e"
                  "2f"
                  "303132333435363738393a3b3c3d3e3f000102030405060708090a0b0c0d0e0f");
    const auto pirx_pending = hex_bytes("504952580100101112131415161718191a1b1c1d"
                                        "1e1f000102030405060708090a0b0c0d0e0f00");
    const auto pirx_not_started =
        hex_bytes("504952580100101112131415161718191a1b1c1d1e1f000102030405060708"
                  "090a0b0c0d0e0f01");
    const auto pirx_committed =
        hex_bytes("504952580100101112131415161718191a1b1c1d1e1f000102030405060708"
                  "090a0b0c0d0e0f02");
    const auto pirx_exited = hex_bytes("504952580100101112131415161718191a1b1c1d1"
                                       "e1f000102030405060708090a0b0c0d0e0f032a");
    const auto pirx_signaled =
        hex_bytes("504952580100101112131415161718191a1b1c1d1e1f000102030405060708"
                  "090a0b0c0d0e0f040f");
    const auto pirx_unknown = hex_bytes("504952580100101112131415161718191a1b1c1d"
                                        "1e1f000102030405060708090a0b0c0d0e0f05");
    const auto pirx_refusal = hex_bytes("50495258010102");
    const auto pird_literal = hex_bytes("504952440100101112131415161718191a1b1c1d"
                                        "1e1f202122232425262728292a2b2c2d2e2f"
                                        "303132333435363738393a3b3c3d3e3f00010203"
                                        "0405060708090a0b0c0d0e0f0000002d504956"
                                        "0100000001000000022f61000000022f61000000"
                                        "0169000000012f00000001650000000001720000"
                                        "03e8606162636465666768696a6b6c6d6e6f7071"
                                        "72737475767778797a7b7c7d7e7f00000002aabb"
                                        "00000002ccdd000000000000000001");
    const privilege::ReadQueuedInteractiveCommandRequest read{.route_id = route()};
    const privilege::CancelQueuedInteractiveCommandRequest cancel{
        .request_id = receipt.request_id,
        .ticket = receipt.ticket,
        .route_id = receipt.route_id,
    };
    const privilege::CancelQueuedInteractiveCommandResult cancelled{
        privilege::CancelQueuedInteractiveCommandReply{
            .request_id = receipt.request_id,
            .route_id = receipt.route_id,
        }};
    const privilege::QueryQueuedInteractiveCommandRequest query{
        .request_id = receipt.request_id,
        .ticket = receipt.ticket,
        .route_id = receipt.route_id,
    };
    const privilege::ReadQueuedInteractiveCommandReply dispatch{
        privilege::QueuedInteractiveCommandDispatch{
            .request_id = receipt.request_id,
            .ticket = receipt.ticket,
            .route_id = receipt.route_id,
            .canonical_invocation = piv,
            .invocation_digest = receipt.invocation_digest,
            .target_broker = {.pinned_key = {std::byte{0xaa}, std::byte{0xbb}}},
            .recipient_broker = {.pinned_key = {std::byte{0xcc}, std::byte{0xdd}}},
            .mode = privilege::QueuedCommandMode::direct,
            .remaining_lifetime = std::chrono::nanoseconds{1},
        }};
    const auto encoded_pirq = privilege::encode_queue_interactive_command_request(request);
    const auto encoded_pira = privilege::encode_queue_interactive_command_reply(receipt);
    const auto decoded_pirq = privilege::decode_queue_interactive_command_request(
        pirq_literal, {.received_file_descriptors = 2U});
    const auto decoded_pira = privilege::decode_queue_interactive_command_reply(pira_literal, {});
    const auto decoded_pira_refusal =
        privilege::decode_queue_interactive_command_reply(pira_refusal, {});
    const auto encoded_pirn = privilege::encode_read_queued_interactive_command_request(read);
    const auto encoded_pird = privilege::encode_read_queued_interactive_command_reply(dispatch);
    const auto decoded_pirn =
        privilege::decode_read_queued_interactive_command_request(pirn_literal, {});
    const auto decoded_pird =
        privilege::decode_read_queued_interactive_command_reply(pird_literal, {});
    const auto encoded_pirc = privilege::encode_cancel_queued_interactive_command_request(cancel);
    const auto encoded_picc = privilege::encode_cancel_queued_interactive_command_reply(cancelled);
    const auto decoded_pirc =
        privilege::decode_cancel_queued_interactive_command_request(pirc_literal, {});
    const auto decoded_picc =
        privilege::decode_cancel_queued_interactive_command_reply(picc_literal, {});
    const auto decoded_picc_refusal =
        privilege::decode_cancel_queued_interactive_command_reply(picc_refusal, {});
    const auto encoded_pirw = privilege::encode_query_queued_interactive_command_request(query);
    const auto decoded_pirw =
        privilege::decode_query_queued_interactive_command_request(pirw_literal, {});
    const auto decoded_pirx_pending =
        privilege::decode_query_queued_interactive_command_reply(pirx_pending, {});
    const auto decoded_pirx_not_started =
        privilege::decode_query_queued_interactive_command_reply(pirx_not_started, {});
    const auto decoded_pirx_committed =
        privilege::decode_query_queued_interactive_command_reply(pirx_committed, {});
    const auto decoded_pirx_exited =
        privilege::decode_query_queued_interactive_command_reply(pirx_exited, {});
    const auto decoded_pirx_signaled =
        privilege::decode_query_queued_interactive_command_reply(pirx_signaled, {});
    const auto decoded_pirx_unknown =
        privilege::decode_query_queued_interactive_command_reply(pirx_unknown, {});
    const auto decoded_pirx_refusal =
        privilege::decode_query_queued_interactive_command_reply(pirx_refusal, {});
    privilege::Bytes truncated_pirq = pirq_literal;
    truncated_pirq.pop_back();
    privilege::Bytes oversized_pirc = pirc_literal;
    oversized_pirc.resize(privilege::Limits::maximum_frame_bytes + 1U);
    privilege::Bytes oversized_pirw = pirw_literal;
    oversized_pirw.resize(privilege::Limits::maximum_frame_bytes + 1U);
    const auto noncanonical_piv = privilege::encode_queue_interactive_command_request({
        .route_id = route(),
        .canonical_invocation = {std::byte{0x01}},
        .mode = privilege::QueuedCommandMode::direct,
    });
    return check(encoded_pirq.has_value() && *encoded_pirq == pirq_literal,
                 "PIRQ literal success vector") &&
           check(encoded_pira.has_value() && *encoded_pira == pira_literal,
                 "PIRA literal success vector") &&
           check(decoded_pirq.has_value() && decoded_pirq->canonical_invocation == piv,
                 "PIRQ literal success decodes") &&
           check(
               decoded_pira.has_value() &&
                   std::holds_alternative<privilege::QueueInteractiveCommandReceipt>(*decoded_pira),
               "PIRA literal success decodes") &&
           check(decoded_pira_refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                         *decoded_pira_refusal),
                 "PIRA literal refusal decodes") &&
           check(encoded_pirn.has_value() && *encoded_pirn == pirn_literal,
                 "PIRN literal success vector") &&
           check(encoded_pird.has_value() && *encoded_pird == pird_literal,
                 "PIRD literal success vector") &&
           check(decoded_pirn.has_value() && decoded_pirn->route_id.value == route().value,
                 "PIRN literal success decodes") &&
           check(decoded_pird.has_value() &&
                     std::holds_alternative<privilege::QueuedInteractiveCommandDispatch>(
                         *decoded_pird),
                 "PIRD literal success decodes") &&
           check(encoded_pirc.has_value() && *encoded_pirc == pirc_literal,
                 "PIRC literal success vector") &&
           check(encoded_picc.has_value() && *encoded_picc == picc_literal,
                 "PICC literal success vector") &&
           check(decoded_pirc.has_value() && decoded_pirc->ticket.value == receipt.ticket.value,
                 "PIRC literal success decodes") &&
           check(decoded_picc.has_value() &&
                     std::holds_alternative<privilege::CancelQueuedInteractiveCommandReply>(
                         *decoded_picc),
                 "PICC literal success decodes") &&
           check(decoded_picc_refusal.has_value() &&
                     std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                         *decoded_picc_refusal),
                 "PICC literal refusal decodes") &&
           check(!privilege::decode_cancel_queued_interactive_command_request(oversized_pirc, {}),
                 "PIRC rejects oversized frame") &&
           check(encoded_pirw.has_value() && *encoded_pirw == pirw_literal,
                 "PIRW literal success vector") &&
           check(decoded_pirw.has_value() && decoded_pirw->ticket.value == receipt.ticket.value,
                 "PIRW literal success decodes") &&
           check(
               terminal_matches(decoded_pirx_pending, privilege::QueuedCommandStatus::pending) &&
                   terminal_matches(decoded_pirx_not_started,
                                    privilege::QueuedCommandStatus::not_started) &&
                   terminal_matches(decoded_pirx_committed,
                                    privilege::QueuedCommandStatus::committed) &&
                   terminal_matches(decoded_pirx_unknown, privilege::QueuedCommandStatus::unknown),
               "PIRX nonterminal literal vectors decode") &&
           check(
               terminal_matches(decoded_pirx_exited, privilege::QueuedCommandStatus::exited, 42U) &&
                   terminal_matches(decoded_pirx_signaled, privilege::QueuedCommandStatus::signaled,
                                    15U),
               "PIRX terminal literal vectors decode") &&
           check(
               decoded_pirx_refusal.has_value() &&
                   std::holds_alternative<privilege::InteractiveCommandWireRefusal>(
                       *decoded_pirx_refusal) &&
                   !privilege::decode_query_queued_interactive_command_request(oversized_pirw, {}),
               "PIRX refusal and PIRW size limit decode") &&
           check(!noncanonical_piv, "PIRQ rejects a noncanonical PIV record") &&
           check(!privilege::decode_queue_interactive_command_request(
                     truncated_pirq, {.received_file_descriptors = 2U}),
                 "PIRQ rejects truncation") &&
           check(!privilege::decode_queue_interactive_command_request(pirq_literal, {}),
                 "PIRQ rejects zero descriptors") &&
           check(!privilege::decode_queue_interactive_command_request(
                     pirq_literal, {.received_file_descriptors = 1U}),
                 "PIRQ rejects one descriptor") &&
           check(!privilege::decode_queue_interactive_command_request(
                     pirq_literal, {.received_file_descriptors = 3U}),
                 "PIRQ rejects three descriptors") &&
           check(!privilege::decode_queue_interactive_command_request(
                     pirq_literal, {.received_file_descriptors = 2U, .packet_truncated = true}),
                 "PIRQ rejects packet truncation") &&
           check(!privilege::decode_queue_interactive_command_request(
                     pirq_literal, {.received_file_descriptors = 2U, .control_truncated = true}),
                 "PIRQ rejects control truncation") &&
           rejects_zero_descriptor_frame_negatives(
               pira_literal, privilege::decode_queue_interactive_command_reply, "PIRA") &&
           rejects_zero_descriptor_frame_negatives(
               pira_refusal, privilege::decode_queue_interactive_command_reply, "PIRA refusal") &&
           rejects_zero_descriptor_frame_negatives(
               pirc_literal, privilege::decode_cancel_queued_interactive_command_request, "PIRC") &&
           rejects_zero_descriptor_frame_negatives(
               picc_literal, privilege::decode_cancel_queued_interactive_command_reply, "PICC") &&
           rejects_zero_descriptor_frame_negatives(
               picc_refusal, privilege::decode_cancel_queued_interactive_command_reply,
               "PICC refusal") &&
           rejects_zero_descriptor_frame_negatives(
               pirw_literal, privilege::decode_query_queued_interactive_command_request, "PIRW") &&
           rejects_zero_descriptor_frame_negatives(
               pirx_pending, privilege::decode_query_queued_interactive_command_reply, "PIRX") &&
           rejects_zero_descriptor_frame_negatives(
               pirx_refusal, privilege::decode_query_queued_interactive_command_reply,
               "PIRX refusal");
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
    return check(encoded.has_value(), "SIC encodes") && check(decoded.has_value(), "SIC decodes") &&
           check(decoded->relay_nonce.value == claim.relay_nonce.value,
                 "SIC binds root relay nonce") &&
           check(decoded->controller.uid == 1'000U, "SIC fixes controller UID") &&
           check(!privilege::decode_seat_inbox_controller_claim(trailing),
                 "SIC rejects trailing data");
}

[[nodiscard]] auto pirt_piry_pita_pity_vectors() -> bool {
    privilege::QueueTicket ticket;
    for (std::size_t index{}; index < ticket.value.size(); ++index) {
        ticket.value[index] = static_cast<std::byte>(index + 0x41U);
    }
    const privilege::QueryQueuedInteractiveCommandRequest request{
        .request_id = scope(),
        .ticket = ticket,
        .route_id = route(),
    };
    const auto pirt = privilege::encode_query_queued_interactive_readiness_request(request);
    const auto decoded_pirt =
        pirt.has_value() ? privilege::decode_query_queued_interactive_readiness_request(*pirt, {})
                         : privilege::Result<privilege::QueryQueuedInteractiveCommandRequest>{
                               std::unexpected{privilege::Error::invalid_input}};
    const privilege::QueuedInteractiveCommandReadiness readiness{
        .request_id = request.request_id,
        .route_id = request.route_id,
        .phase = privilege::QueuedInteractiveReadinessPhase::turn_confirmed,
        .remaining_lifetime = std::chrono::nanoseconds{25},
    };
    const auto piry = privilege::encode_query_queued_interactive_readiness_reply(readiness);
    const auto decoded_piry =
        piry.has_value() ? privilege::decode_query_queued_interactive_readiness_reply(*piry, {})
                         : privilege::Result<privilege::QueryQueuedInteractiveReadinessReply>{
                               std::unexpected{privilege::Error::invalid_input}};
    const auto pita = privilege::encode_confirm_queued_interactive_turn_request(request);
    const auto decoded_pita =
        pita.has_value() ? privilege::decode_confirm_queued_interactive_turn_request(*pita, {})
                         : privilege::Result<privilege::QueryQueuedInteractiveCommandRequest>{
                               std::unexpected{privilege::Error::invalid_input}};
    const auto pity = privilege::encode_confirm_queued_interactive_turn_reply(
        privilege::CancelQueuedInteractiveCommandReply{
            .request_id = request.request_id,
            .route_id = request.route_id,
        });
    const auto decoded_pity =
        pity.has_value()
            ? privilege::decode_confirm_queued_interactive_turn_reply(*pity, {})
            : privilege::Result<std::variant<privilege::CancelQueuedInteractiveCommandReply,
                                             privilege::InteractiveCommandWireRefusal>>{
                  std::unexpected{privilege::Error::invalid_input}};
    const auto *const piry_value =
        decoded_piry.has_value()
            ? std::get_if<privilege::QueuedInteractiveCommandReadiness>(&*decoded_piry)
            : nullptr;
    return check(pirt.has_value() && decoded_pirt.has_value() &&
                     decoded_pirt->ticket.value == ticket.value,
                 "PIRT round-trips owner receipt") &&
           check(piry_value != nullptr &&
                     piry_value->phase ==
                         privilege::QueuedInteractiveReadinessPhase::turn_confirmed &&
                     piry_value->remaining_lifetime == readiness.remaining_lifetime,
                 "PIRY carries native turn-confirmed lifetime") &&
           check(pita.has_value() && decoded_pita.has_value() &&
                     decoded_pita->request_id.value == request.request_id.value,
                 "PITA round-trips one-use confirmation tuple") &&
           check(decoded_pity.has_value() &&
                     std::holds_alternative<privilege::CancelQueuedInteractiveCommandReply>(
                         *decoded_pity),
                 "PITY confirms without ticket echo") &&
           check(!privilege::decode_query_queued_interactive_readiness_request(
                     *pirt, {.received_file_descriptors = 1U}),
                 "PIRT rejects descriptors") &&
           check(!privilege::decode_confirm_queued_interactive_turn_request(
                     *pita, {.packet_truncated = true}),
                 "PITA rejects truncation");
}
} // namespace

int main() {
    return canonical_inbox_vectors() && piro_literal_vectors() && pipb_pipv_literal_vectors() &&
                   sic_is_canonical_and_bound() && pic_family_literal_vectors() &&
                   pirq_pira_literal_vectors() && pirt_piry_pita_pity_vectors()
               ? 0
               : 1;
}

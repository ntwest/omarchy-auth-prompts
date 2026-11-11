#include "protocol.hpp"
#include "seat_admission_wire.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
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
[[nodiscard]] auto identifier(const unsigned char seed) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(seed + index);
    }
    return result;
}

[[nodiscard]] auto begin_request() -> privilege::SeatAdmissionBeginWireRequest {
    return {
        .route_id = {.value = identifier<16U>(1U)},
        .target_challenge_record = bytes("challenge-record"),
        .target_challenge_signature = bytes("challenge-signature"),
        .requester_origin_record = bytes("origin-record"),
        .requester_origin_signature = bytes("origin-signature"),
    };
}

[[nodiscard]] auto admit_request() -> privilege::SeatAdmissionWireRequest {
    return {
        .begin = begin_request(),
        .target_live_proof_record = bytes("live-proof-record"),
        .target_live_proof_signature = bytes("live-proof-signature"),
    };
}

[[nodiscard]] auto malformed_operation() -> privilege::SeatAdmissionOperation {
    const std::uint8_t raw{99U};
    privilege::SeatAdmissionOperation operation{privilege::SeatAdmissionOperation::begin};
    static_assert(sizeof(operation) == sizeof(raw));
    // INVARIANT: the fixed uint8_t underlying representation models a malformed decoded opcode.
    std::memcpy(&operation, &raw, sizeof(operation));
    return operation;
}

[[nodiscard]] auto request_round_trip_preserves_all_bound_records() -> bool {
    const auto source = admit_request();
    const auto encoded = privilege::encode_seat_admission_wire_request(source);
    if (!encoded.has_value()) {
        return check(false, "admit request encodes");
    }
    const auto decoded = privilege::decode_seat_admission_wire_request(*encoded, {});
    const auto *const request =
        decoded.has_value() ? std::get_if<privilege::SeatAdmissionWireRequest>(&*decoded) : nullptr;
    return check(request != nullptr, "admit request decodes") &&
           check(request->begin.route_id.value == source.begin.route_id.value, "route preserved") &&
           check(request->begin.target_challenge_record == source.begin.target_challenge_record,
                 "challenge preserved") &&
           check(request->begin.target_challenge_signature ==
                     source.begin.target_challenge_signature,
                 "challenge signature preserved") &&
           check(request->begin.requester_origin_record == source.begin.requester_origin_record,
                 "origin preserved") &&
           check(request->begin.requester_origin_signature ==
                     source.begin.requester_origin_signature,
                 "origin signature preserved") &&
           check(request->target_live_proof_record == source.target_live_proof_record,
                 "live proof preserved") &&
           check(request->target_live_proof_signature == source.target_live_proof_signature,
                 "live proof signature preserved");
}

[[nodiscard]] auto begin_round_trip_returns_a_nonce() -> bool {
    const auto source = begin_request();
    const auto encoded = privilege::encode_seat_admission_wire_request(source);
    if (!encoded.has_value()) {
        return check(false, "begin request encodes");
    }
    const auto decoded = privilege::decode_seat_admission_wire_request(*encoded, {});
    const auto *const begin = decoded.has_value()
                                  ? std::get_if<privilege::SeatAdmissionBeginWireRequest>(&*decoded)
                                  : nullptr;
    const privilege::SeatAdmissionWireResponse response{privilege::SeatAdmissionBeginWireSuccess{
        .nonce = {.value = identifier<32U>(71U)},
    }};
    const auto response_encoded = privilege::encode_seat_admission_wire_response(response);
    if (!response_encoded.has_value()) {
        return check(false, "begin response encodes");
    }
    const privilege::SeatAdmissionPacketMetadata metadata{};
    const auto response_decoded = privilege::decode_seat_admission_wire_response(
        *response_encoded, metadata, privilege::SeatAdmissionOperation::begin);
    const auto *const nonce =
        response_decoded.has_value()
            ? std::get_if<privilege::SeatAdmissionBeginWireSuccess>(&*response_decoded)
            : nullptr;
    return check(begin != nullptr, "begin request decodes") &&
           check(begin->route_id.value == source.route_id.value, "begin route preserved") &&
           check(nonce != nullptr, "begin response decodes") &&
           check(nonce->nonce.value == identifier<32U>(71U), "begin nonce preserved");
}

[[nodiscard]] auto cancellation_round_trip_is_exact() -> bool {
    const privilege::SeatAdmissionCancelWireRequest source{
        .request_id = {.value = identifier<16U>(41U)},
    };
    const auto encoded = privilege::encode_seat_admission_wire_request(source);
    if (!encoded.has_value()) {
        return check(false, "cancel encodes");
    }
    const auto decoded = privilege::decode_seat_admission_wire_request(*encoded, {});
    const auto *const cancel =
        decoded.has_value() ? std::get_if<privilege::SeatAdmissionCancelWireRequest>(&*decoded)
                            : nullptr;
    const privilege::SeatAdmissionWireResponse response{
        privilege::SeatAdmissionCancelWireSuccess{
            .request_id = source.request_id,
        },
    };
    const auto response_encoded = privilege::encode_seat_admission_wire_response(response);
    if (!response_encoded.has_value()) {
        return check(false, "cancel response encodes");
    }
    const privilege::SeatAdmissionPacketMetadata metadata{};
    const auto response_decoded = privilege::decode_seat_admission_wire_response(
        *response_encoded, metadata, privilege::SeatAdmissionOperation::cancel);
    const auto *const acknowledgement =
        response_decoded.has_value()
            ? std::get_if<privilege::SeatAdmissionCancelWireSuccess>(&*response_decoded)
            : nullptr;
    return check(cancel != nullptr, "cancel decodes") &&
           check(cancel->request_id.value == source.request_id.value,
                 "cancel request ID preserved") &&
           check(acknowledgement != nullptr, "cancel acknowledgement decodes") &&
           check(acknowledgement->request_id.value == source.request_id.value,
                 "cancel acknowledgement binds request ID");
}

[[nodiscard]] auto response_round_trip_preserves_only_popup_records() -> bool {
    const privilege::SeatAdmissionWireResponse source{privilege::SeatAdmissionWireSuccess{
        .admission_record = bytes("PUA-record"),
        .admission_signature = bytes("PUA-signature"),
        .card_record = bytes("PUC-record"),
    }};
    const auto encoded = privilege::encode_seat_admission_wire_response(source);
    if (!encoded.has_value()) {
        return check(false, "success response encodes");
    }
    const privilege::SeatAdmissionPacketMetadata metadata{};
    const auto decoded = privilege::decode_seat_admission_wire_response(
        *encoded, metadata, privilege::SeatAdmissionOperation::admit);
    const auto *const success =
        decoded.has_value() ? std::get_if<privilege::SeatAdmissionWireSuccess>(&*decoded) : nullptr;
    return check(success != nullptr, "success response decodes") &&
           check(success->admission_record == bytes("PUA-record"), "PUA preserved") &&
           check(success->admission_signature == bytes("PUA-signature"),
                 "PUA signature preserved") &&
           check(success->card_record == bytes("PUC-record"), "PUC preserved");
}

[[nodiscard]] auto refusal_binds_its_operation() -> bool {
    const privilege::SeatAdmissionWireResponse source{privilege::SeatAdmissionWireRefusal{
        .operation = privilege::SeatAdmissionOperation::admit,
        .error = privilege::Error::denied,
    }};
    const auto encoded = privilege::encode_seat_admission_wire_response(source);
    if (!encoded.has_value()) {
        return check(false, "refusal response encodes");
    }
    const privilege::SeatAdmissionPacketMetadata metadata{};
    const auto decoded = privilege::decode_seat_admission_wire_response(
        *encoded, metadata, privilege::SeatAdmissionOperation::admit);
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::SeatAdmissionWireRefusal>(&*decoded) : nullptr;
    const auto mismatched = privilege::decode_seat_admission_wire_response(
        *encoded, metadata, privilege::SeatAdmissionOperation::begin);
    return check(refusal != nullptr, "refusal response decodes") &&
           check(refusal->error == privilege::Error::denied, "refusal error preserved") &&
           check(!mismatched.has_value(), "wrong response operation refuses") &&
           check(mismatched.error() == privilege::Error::invalid_input,
                 "wrong response operation refuses");
}

[[nodiscard]] auto invalid_refusal_operation_is_not_encoded() -> bool {
    const privilege::SeatAdmissionWireResponse source{privilege::SeatAdmissionWireRefusal{
        .operation = malformed_operation(),
        .error = privilege::Error::denied,
    }};
    const auto encoded = privilege::encode_seat_admission_wire_response(source);
    return check(!encoded.has_value(), "invalid refusal operation refuses") &&
           check(encoded.error() == privilege::Error::invalid_input,
                 "invalid refusal operation error");
}

[[nodiscard]] auto malformed_or_socket_metadata_messages_refuse() -> bool {
    const auto encoded = privilege::encode_seat_admission_wire_request(admit_request());
    if (!encoded.has_value()) {
        return check(false, "fixture encodes");
    }
    privilege::Bytes truncated = *encoded;
    truncated.pop_back();
    const auto malformed = privilege::decode_seat_admission_wire_request(truncated, {});
    const privilege::SeatAdmissionWireResponse response{privilege::SeatAdmissionWireSuccess{
        .admission_record = bytes("PUA-record"),
        .admission_signature = bytes("PUA-signature"),
        .card_record = bytes("PUC-record"),
    }};
    const auto response_encoded = privilege::encode_seat_admission_wire_response(response);
    if (!response_encoded.has_value()) {
        return check(false, "response fixture encodes");
    }
    const auto response_with_descriptor = privilege::decode_seat_admission_wire_response(
        *response_encoded, {.received_file_descriptors = 1U},
        privilege::SeatAdmissionOperation::admit);
    const auto response_with_truncated_control = privilege::decode_seat_admission_wire_response(
        *response_encoded, {.control_truncated = true}, privilege::SeatAdmissionOperation::admit);
    const auto response_with_truncated_packet = privilege::decode_seat_admission_wire_response(
        *response_encoded, {.packet_truncated = true}, privilege::SeatAdmissionOperation::admit);
    return check(!malformed.has_value(), "truncated request refuses") &&
           check(malformed.error() == privilege::Error::invalid_input,
                 "truncated request refuses") &&
           check(!privilege::decode_seat_admission_wire_request(*encoded,
                                                                {.received_file_descriptors = 1U})
                      .has_value(),
                 "descriptor request refuses") &&
           check(
               !privilege::decode_seat_admission_wire_request(*encoded, {.packet_truncated = true})
                    .has_value(),
               "truncated packet request refuses") &&
           check(
               !privilege::decode_seat_admission_wire_request(*encoded, {.control_truncated = true})
                    .has_value(),
               "truncated control request refuses") &&
           check(!response_with_descriptor.has_value(), "descriptor response refuses") &&
           check(response_with_descriptor.error() == privilege::Error::invalid_input,
                 "descriptor response error") &&
           check(!response_with_truncated_control.has_value(),
                 "truncated control response refuses") &&
           check(response_with_truncated_control.error() == privilege::Error::invalid_input,
                 "truncated control response error") &&
           check(!response_with_truncated_packet.has_value(),
                 "truncated packet response refuses") &&
           check(response_with_truncated_packet.error() == privilege::Error::invalid_input,
                 "truncated packet response error");
}

[[nodiscard]] auto approval_round_trip_is_command_bound() -> bool {
    const privilege::SeatAdmissionApprovalWireRequest request{
        .request_id = {.value = identifier<16U>(1U)},
    };
    const auto encoded = privilege::encode_seat_admission_wire_request(request);
    if (!check(encoded.has_value() && encoded->size() == 21U,
               "approval request contains only its nonzero request ID")) {
        return false;
    }
    const auto decoded = privilege::decode_seat_admission_wire_request(*encoded, {});
    const privilege::ApprovalRecordV2 record{
        .protocol_version = 2U,
        .request_id = request.request_id,
        .route_id = {.value = identifier<16U>(2U)},
        .target_nonce = {.value = identifier<32U>(3U)},
        .selected_key = {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
        .challenge_digest = {.value = privilege::Bytes(32U, std::byte{4})},
    };
    const auto canonical = privilege::encode_approval_record_v2(record);
    if (!canonical.has_value()) {
        return false;
    }
    const auto response =
        privilege::encode_seat_admission_wire_response(privilege::SeatAdmissionApprovalWireSuccess{
            .approval_record = *canonical,
            .signature = bytes("hardware-signature"),
        });
    if (!response.has_value()) {
        return false;
    }
    const privilege::SeatAdmissionPacketMetadata metadata{};
    const auto round_trip = privilege::decode_seat_admission_wire_response(
        *response, metadata, privilege::SeatAdmissionOperation::approval);
    if (!round_trip.has_value()) {
        return false;
    }
    const auto *const signed_record =
        std::get_if<privilege::SeatAdmissionApprovalWireSuccess>(&*round_trip);
    return check(decoded.has_value() &&
                     std::get_if<privilege::SeatAdmissionApprovalWireRequest>(&*decoded) != nullptr,
                 "approval operation decodes with no caller-provided signing fields") &&
           check(signed_record != nullptr && signed_record->approval_record == *canonical &&
                     signed_record->signature == bytes("hardware-signature"),
                 "approval response preserves exact canonical PAP2 and signature") &&
           check(!privilege::decode_seat_admission_wire_response(
                      *response, metadata, privilege::SeatAdmissionOperation::admit)
                      .has_value(),
                 "approval cannot be mistaken for popup admission") &&
           check(!privilege::encode_seat_admission_wire_response(
                      privilege::SeatAdmissionApprovalWireSuccess{
                          .approval_record = bytes("not-PAP2"),
                          .signature = bytes("signature"),
                      })
                      .has_value(),
                 "noncanonical approval records are refused");
}

} // namespace

auto main() -> int {
    return request_round_trip_preserves_all_bound_records() && begin_round_trip_returns_a_nonce() &&
                   cancellation_round_trip_is_exact() &&
                   response_round_trip_preserves_only_popup_records() &&
                   refusal_binds_its_operation() && invalid_refusal_operation_is_not_encoded() &&
                   malformed_or_socket_metadata_messages_refuse() &&
                   approval_round_trip_is_command_bound()
               ? 0
               : 1;
}

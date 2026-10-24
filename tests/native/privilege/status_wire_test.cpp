#include "status_protocol.hpp"
#include "status_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <string>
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
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto hex(const privilege::Bytes &input) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(input.size() * 2U);
    for (const std::byte byte : input) {
        const auto value = std::to_integer<unsigned int>(byte);
        result.push_back(digits[value >> 4U]);
        result.push_back(digits[value & 0x0FU]);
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
[[nodiscard]] auto array_bytes(const std::array<std::byte, Size> &source) -> privilege::Bytes {
    return {source.begin(), source.end()};
}

[[nodiscard]] auto challenge() -> privilege::StatusChallenge {
    const auto boot_identity = filled<32U>(81U);
    return {
        .request_id = {.value = filled<16U>(1U)},
        .route_id = {.value = filled<16U>(21U)},
        .target_nonce = {.value = filled<32U>(41U)},
        .target_boot_identity = {.value = array_bytes(boot_identity)},
        .policy_generation = 7U,
        .target_broker = {.pinned_key = bytes("target-broker")},
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .requester_uid = 1'000U,
        .response_deadline = std::chrono::seconds{30},
    };
}

[[nodiscard]] auto proof() -> privilege::StatusProof {
    const auto source = challenge();
    const auto digest = filled<32U>(121U);
    return {
        .request_id = source.request_id,
        .route_id = source.route_id,
        .target_nonce = source.target_nonce,
        .challenge_digest = {.value = array_bytes(digest)},
        .requester_broker = source.requester_broker,
        .requester_uid = source.requester_uid,
    };
}

[[nodiscard]] auto issue_response() -> privilege::StatusIssueWireResponse {
    const auto source = challenge();
    const auto record = privilege::encode_status_challenge(source);
    return {
        .challenge =
            {
                .challenge = source,
                .record = record.value_or(privilege::Bytes{}),
                .signature = {std::byte{0}, std::byte{1}, std::byte{2}},
            },
    };
}

[[nodiscard]] auto answer_request() -> privilege::StatusAnswerWireRequest {
    const auto source = proof();
    const auto record = privilege::encode_status_proof(source);
    return {
        .proof =
            {
                .record = record.value_or(privilege::Bytes{}),
                .signature = {std::byte{3}, std::byte{0}, std::byte{4}},
            },
    };
}

[[nodiscard]] auto answer_response() -> privilege::StatusAnswerWireResponse {
    const auto source = proof();
    const privilege::StatusOutcome outcome{
        .request_id = source.request_id,
        .route_id = source.route_id,
        .target_nonce = source.target_nonce,
        .challenge_digest = source.challenge_digest,
        .outcome = privilege::Finished{privilege::Exited{.status = 42}},
    };
    const auto record = privilege::encode_status_outcome(outcome);
    return {
        .outcome =
            {
                .outcome = outcome,
                .record = record.value_or(privilege::Bytes{}),
                .signature = {std::byte{5}, std::byte{0}, std::byte{6}},
            },
    };
}

[[nodiscard]] auto request_round_trip() -> bool {
    const privilege::StatusWireRequest issue{
        privilege::StatusIssueWireRequest{.request_id = challenge().request_id}};
    const auto encoded_issue = privilege::encode_status_wire_request(issue);
    if (!check(encoded_issue.has_value(), "issue request encodes") ||
        !check(hex(*encoded_issue) == "5053525101010102030405060708090a0b0c0d0e0f10",
               "issue request has golden bytes")) {
        return false;
    }
    const auto decoded_issue = privilege::decode_status_wire_request(*encoded_issue);
    const auto *const issue_value =
        decoded_issue.has_value() ? std::get_if<privilege::StatusIssueWireRequest>(&*decoded_issue)
                                  : nullptr;
    if (!check(issue_value != nullptr, "issue request decodes") ||
        !check(issue_value->request_id.value == challenge().request_id.value,
               "issue request retains identifier")) {
        return false;
    }

    const privilege::StatusWireRequest answer{answer_request()};
    const auto encoded_answer = privilege::encode_status_wire_request(answer);
    const auto decoded_answer = encoded_answer.has_value()
                                    ? privilege::decode_status_wire_request(*encoded_answer)
                                    : privilege::Result<privilege::StatusWireRequest>{
                                          std::unexpected{privilege::Error::invalid_input}};
    const auto *const answer_value =
        decoded_answer.has_value()
            ? std::get_if<privilege::StatusAnswerWireRequest>(&*decoded_answer)
            : nullptr;
    return check(encoded_answer.has_value(), "answer request encodes") &&
           check(answer_value != nullptr, "answer request decodes") &&
           check(answer_value->proof.record == answer_request().proof.record,
                 "answer request preserves exact PST proof") &&
           check(answer_value->proof.signature == answer_request().proof.signature,
                 "answer request preserves binary signature");
}

[[nodiscard]] auto response_round_trip() -> bool {
    const privilege::StatusWireResponse issue{issue_response()};
    const auto encoded_issue = privilege::encode_status_wire_response(issue);
    const auto decoded_issue = encoded_issue.has_value()
                                   ? privilege::decode_status_wire_response(
                                         *encoded_issue, privilege::StatusWireOperation::issue)
                                   : privilege::Result<privilege::StatusWireResponse>{
                                         std::unexpected{privilege::Error::invalid_input}};
    const auto *const issue_value =
        decoded_issue.has_value() ? std::get_if<privilege::StatusIssueWireResponse>(&*decoded_issue)
                                  : nullptr;
    if (!check(encoded_issue.has_value(), "issue response encodes") ||
        !check(issue_value != nullptr, "issue response decodes") ||
        !check(issue_value->challenge.record == issue_response().challenge.record,
               "issue response preserves exact PST challenge") ||
        !check(issue_value->challenge.signature == issue_response().challenge.signature,
               "issue response preserves binary signature")) {
        return false;
    }

    const privilege::StatusWireResponse answer{answer_response()};
    const auto encoded_answer = privilege::encode_status_wire_response(answer);
    const auto decoded_answer = encoded_answer.has_value()
                                    ? privilege::decode_status_wire_response(
                                          *encoded_answer, privilege::StatusWireOperation::answer)
                                    : privilege::Result<privilege::StatusWireResponse>{
                                          std::unexpected{privilege::Error::invalid_input}};
    const auto *const answer_value =
        decoded_answer.has_value()
            ? std::get_if<privilege::StatusAnswerWireResponse>(&*decoded_answer)
            : nullptr;
    return check(encoded_answer.has_value(), "answer response encodes") &&
           check(answer_value != nullptr, "answer response decodes") &&
           check(answer_value->outcome.record == answer_response().outcome.record,
                 "answer response preserves exact PST outcome") &&
           check(answer_value->outcome.signature == answer_response().outcome.signature,
                 "answer response preserves binary signature");
}

[[nodiscard]] auto refusal_round_trip() -> bool {
    const privilege::StatusWireResponse refusal{privilege::StatusWireRefusal{
        .operation = privilege::StatusWireOperation::issue,
        .error = privilege::Error::denied,
    }};
    const auto encoded = privilege::encode_status_wire_response(refusal);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_status_wire_response(
                                   *encoded, privilege::StatusWireOperation::issue)
                             : privilege::Result<privilege::StatusWireResponse>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const value =
        decoded.has_value() ? std::get_if<privilege::StatusWireRefusal>(&*decoded) : nullptr;
    return check(encoded.has_value(), "refusal encodes") &&
           check(hex(*encoded) == "505352530101ff02", "refusal has golden bytes") &&
           check(value != nullptr && value->error == privilege::Error::denied, "refusal decodes");
}

[[nodiscard]] auto malformed_frames_refuse() -> bool {
    const auto issue = privilege::encode_status_wire_request(privilege::StatusWireRequest{
        privilege::StatusIssueWireRequest{.request_id = challenge().request_id}});
    if (!issue.has_value()) {
        return false;
    }
    privilege::Bytes truncated = *issue;
    truncated.pop_back();
    privilege::Bytes trailing = *issue;
    trailing.push_back(std::byte{0});
    privilege::Bytes zero_id = *issue;
    for (std::size_t index{6U}; index < zero_id.size(); ++index) {
        zero_id[index] = std::byte{};
    }
    privilege::Bytes wrong_magic = *issue;
    wrong_magic.front() = std::byte{'X'};

    const auto answer =
        privilege::encode_status_wire_request(privilege::StatusWireRequest{answer_request()});
    if (!answer.has_value()) {
        return false;
    }
    privilege::Bytes malformed_proof = *answer;
    malformed_proof[10] = std::byte{'X'};

    const auto response =
        privilege::encode_status_wire_response(privilege::StatusWireResponse{issue_response()});
    if (!response.has_value()) {
        return false;
    }
    privilege::Bytes wrong_operation = *response;
    wrong_operation[5] = std::byte{2};
    privilege::Bytes oversized_blob = *response;
    oversized_blob[7] = std::byte{0};
    oversized_blob[8] = std::byte{0};
    oversized_blob[9] = std::byte{0x08};
    oversized_blob[10] = std::byte{0x01};

    const auto answer_result =
        privilege::encode_status_wire_response(privilege::StatusWireResponse{answer_response()});
    if (!answer_result.has_value()) {
        return false;
    }
    privilege::Bytes malformed_outcome = *answer_result;
    malformed_outcome[11] = std::byte{'X'};

    return check(!privilege::decode_status_wire_request(truncated).has_value(),
                 "truncation refuses") &&
           check(!privilege::decode_status_wire_request(trailing).has_value(),
                 "trailing request refuses") &&
           check(!privilege::decode_status_wire_request(zero_id).has_value(),
                 "zero request ID refuses") &&
           check(!privilege::decode_status_wire_request(wrong_magic).has_value(),
                 "wrong magic refuses") &&
           check(!privilege::decode_status_wire_request(malformed_proof).has_value(),
                 "malformed PST proof refuses") &&
           check(!privilege::decode_status_wire_response(wrong_operation,
                                                         privilege::StatusWireOperation::issue)
                      .has_value(),
                 "wrong response operation refuses") &&
           check(!privilege::decode_status_wire_response(oversized_blob,
                                                         privilege::StatusWireOperation::issue)
                      .has_value(),
                 "oversized status record refuses") &&
           check(!privilege::decode_status_wire_response(malformed_outcome,
                                                         privilege::StatusWireOperation::answer)
                      .has_value(),
                 "malformed PST outcome refuses");
}

} // namespace

auto main() -> int {
    return request_round_trip() && response_round_trip() && refusal_round_trip() &&
                   malformed_frames_refuse()
               ? 0
               : 1;
}

#include "status_wire.hpp"

#include "status_protocol.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::array request_magic{
    std::byte{'P'}, std::byte{'S'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'P'}, std::byte{'S'}, std::byte{'R'}, std::byte{'S'}, std::byte{1},
};
constexpr std::size_t header_bytes{request_magic.size() + 1U};
constexpr std::size_t maximum_status_record_bytes{2'048U};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto operation_from_byte(const std::byte value)
    -> std::optional<StatusWireOperation> {
    switch (std::to_integer<std::uint8_t>(value)) {
    case 1U:
        return StatusWireOperation::issue;
    case 2U:
        return StatusWireOperation::answer;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] auto error_from_byte(const std::byte value) -> std::optional<Error> {
    switch (std::to_integer<std::uint8_t>(value)) {
    case 0U:
        return Error::invalid_input;
    case 1U:
        return Error::unsupported_operation;
    case 2U:
        return Error::denied;
    case 3U:
        return Error::expired;
    case 4U:
        return Error::cancelled;
    case 5U:
        return Error::unavailable;
    case 6U:
        return Error::unknown_execution_outcome;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] auto error_to_byte(const Error value) -> std::optional<std::byte> {
    switch (value) {
    case Error::invalid_input:
        return std::byte{0};
    case Error::unsupported_operation:
        return std::byte{1};
    case Error::denied:
        return std::byte{2};
    case Error::expired:
        return std::byte{3};
    case Error::cancelled:
        return std::byte{4};
    case Error::unavailable:
        return std::byte{5};
    case Error::unknown_execution_outcome:
        return std::byte{6};
    }
    return std::nullopt;
}

[[nodiscard]] auto operation_to_byte(const StatusWireOperation value) -> std::optional<std::byte> {
    switch (value) {
    case StatusWireOperation::issue:
        return std::byte{1};
    case StatusWireOperation::answer:
        return std::byte{2};
    }
    return std::nullopt;
}

class Writer final {
  public:
    [[nodiscard]] auto byte(const std::byte value) -> bool {
        if (contents_.size() == Limits::maximum_frame_bytes) {
            return false;
        }
        contents_.push_back(value);
        return true;
    }

    [[nodiscard]] auto bytes(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }

    [[nodiscard]] auto u32(const std::uint32_t value) -> bool {
        for (int shift{24}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto blob(const ByteView value, const std::size_t maximum) -> bool {
        if (value.empty() || value.size() > maximum ||
            value.size() > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        return u32(static_cast<std::uint32_t>(value.size())) && bytes(value);
    }

    [[nodiscard]] auto release() && -> Bytes { return std::move(contents_); }

  private:
    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView input) : input_{input} {}

    [[nodiscard]] auto at_end() const noexcept -> bool { return offset_ == input_.size(); }

    [[nodiscard]] auto byte() -> Result<std::byte> {
        if (offset_ == input_.size()) {
            return std::unexpected{Error::invalid_input};
        }
        return input_[offset_++];
    }

    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        std::uint32_t value{};
        for (unsigned int index{}; index < 4U; ++index) {
            const auto item = byte();
            if (!item.has_value()) {
                return std::unexpected{item.error()};
            }
            value = (value << 8U) | std::to_integer<std::uint8_t>(*item);
        }
        return value;
    }

    template <std::size_t Size>
    [[nodiscard]] auto identifier() -> Result<std::array<std::byte, Size>> {
        if (Size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, Size> value{};
        std::ranges::copy(input_.subspan(offset_, Size), value.begin());
        offset_ += Size;
        return value;
    }

    [[nodiscard]] auto blob(const std::size_t maximum) -> Result<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size == 0U || *size > maximum ||
            *size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        const auto length = static_cast<std::size_t>(*size);
        const ByteView value = input_.subspan(offset_, length);
        offset_ += length;
        return Bytes{value.begin(), value.end()};
    }

  private:
    ByteView input_;
    std::size_t offset_{};
};

[[nodiscard]] auto request_operation(const StatusWireRequest &request) -> StatusWireOperation {
    return std::holds_alternative<StatusIssueWireRequest>(request) ? StatusWireOperation::issue
                                                                   : StatusWireOperation::answer;
}

[[nodiscard]] auto response_operation(const StatusWireResponse &response)
    -> std::optional<StatusWireOperation> {
    if (const auto *const refused = std::get_if<StatusWireRefusal>(&response); refused != nullptr) {
        return refused->operation;
    }
    return std::holds_alternative<StatusIssueWireResponse>(response)
               ? std::optional<StatusWireOperation>{StatusWireOperation::issue}
               : std::optional<StatusWireOperation>{StatusWireOperation::answer};
}

[[nodiscard]] auto canonical_challenge(const SignedStatusChallenge &value) -> bool {
    const auto record = encode_status_challenge(value.challenge);
    return record.has_value() && *record == value.record &&
           nonzero(value.challenge.request_id.value) && !value.signature.empty() &&
           value.signature.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto canonical_proof(const StatusProofSubmission &value) -> bool {
    const auto proof = decode_status_proof(value.record);
    const auto record = proof.has_value() ? encode_status_proof(*proof)
                                          : Result<Bytes>{std::unexpected{Error::invalid_input}};
    return record.has_value() && *record == value.record && !value.signature.empty() &&
           value.signature.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto canonical_outcome(const SignedStatusOutcome &value) -> bool {
    const auto record = encode_status_outcome(value.outcome);
    return record.has_value() && *record == value.record &&
           nonzero(value.outcome.request_id.value) && !value.signature.empty() &&
           value.signature.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto decoded_challenge(const Bytes &record, const Bytes &signature)
    -> Result<StatusIssueWireResponse> {
    const auto challenge = decode_status_challenge(record);
    const auto canonical = challenge.has_value()
                               ? encode_status_challenge(*challenge)
                               : Result<Bytes>{std::unexpected{Error::invalid_input}};
    if (!canonical.has_value() || *canonical != record || !nonzero(challenge->request_id.value) ||
        signature.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    return StatusIssueWireResponse{
        .challenge = {.challenge = *challenge, .record = record, .signature = signature},
    };
}

[[nodiscard]] auto decoded_proof(const Bytes &record, const Bytes &signature)
    -> Result<StatusAnswerWireRequest> {
    const StatusProofSubmission result{.record = record, .signature = signature};
    return canonical_proof(result)
               ? Result<StatusAnswerWireRequest>{StatusAnswerWireRequest{.proof = result}}
               : Result<StatusAnswerWireRequest>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto decoded_outcome(const Bytes &record, const Bytes &signature)
    -> Result<StatusAnswerWireResponse> {
    const auto outcome = decode_status_outcome(record);
    const auto canonical = outcome.has_value()
                               ? encode_status_outcome(*outcome)
                               : Result<Bytes>{std::unexpected{Error::invalid_input}};
    if (!canonical.has_value() || *canonical != record || !nonzero(outcome->request_id.value) ||
        signature.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    return StatusAnswerWireResponse{
        .outcome = {.outcome = *outcome, .record = record, .signature = signature},
    };
}

[[nodiscard]] auto frame_has_header(const ByteView frame, const ByteView magic) -> bool {
    return frame.size() >= header_bytes && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

} // namespace

auto encode_status_wire_request(const StatusWireRequest &request) -> Result<Bytes> {
    const auto operation = operation_to_byte(request_operation(request));
    Writer writer;
    if (!operation.has_value() || !writer.bytes(request_magic) || !writer.byte(*operation)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const issue = std::get_if<StatusIssueWireRequest>(&request); issue != nullptr) {
        if (!nonzero(issue->request_id.value) || !writer.bytes(issue->request_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        const auto *const answer = std::get_if<StatusAnswerWireRequest>(&request);
        if (answer == nullptr || !canonical_proof(answer->proof) ||
            !writer.blob(answer->proof.record, maximum_status_record_bytes) ||
            !writer.blob(answer->proof.signature, Limits::maximum_frame_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return std::move(writer).release();
}

auto decode_status_wire_request(const ByteView frame) -> Result<StatusWireRequest> {
    if (!frame_has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto operation = reader.byte();
    if (!operation.has_value()) {
        return std::unexpected{operation.error()};
    }
    const auto decoded = operation_from_byte(*operation);
    if (!decoded.has_value()) {
        return std::unexpected{Error::unsupported_operation};
    }
    if (*decoded == StatusWireOperation::issue) {
        const auto request_id = reader.identifier<16U>();
        if (!request_id.has_value() || !reader.at_end() || !nonzero(*request_id)) {
            return std::unexpected{Error::invalid_input};
        }
        return StatusWireRequest{StatusIssueWireRequest{.request_id = {.value = *request_id}}};
    }
    const auto record = reader.blob(maximum_status_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto answer = decoded_proof(*record, *signature);
    return answer.has_value() ? StatusWireRequest{*answer}
                              : Result<StatusWireRequest>{std::unexpected{answer.error()}};
}

auto encode_status_wire_response(const StatusWireResponse &response) -> Result<Bytes> {
    const auto operation = response_operation(response);
    if (!operation.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation_byte = operation_to_byte(*operation);
    Writer writer;
    if (!operation_byte.has_value() || !writer.bytes(response_magic) ||
        !writer.byte(*operation_byte)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const refused = std::get_if<StatusWireRefusal>(&response); refused != nullptr) {
        const auto error = error_to_byte(refused->error);
        if (!error.has_value() || !writer.byte(refusal_tag) || !writer.byte(*error)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    if (!writer.byte(success_tag)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const issue = std::get_if<StatusIssueWireResponse>(&response);
        issue != nullptr) {
        if (!canonical_challenge(issue->challenge) ||
            !writer.blob(issue->challenge.record, maximum_status_record_bytes) ||
            !writer.blob(issue->challenge.signature, Limits::maximum_frame_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        const auto *const answer = std::get_if<StatusAnswerWireResponse>(&response);
        if (answer == nullptr || !canonical_outcome(answer->outcome) ||
            !writer.blob(answer->outcome.record, maximum_status_record_bytes) ||
            !writer.blob(answer->outcome.signature, Limits::maximum_frame_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return std::move(writer).release();
}

auto decode_status_wire_response(const ByteView frame, const StatusWireOperation expected)
    -> Result<StatusWireResponse> {
    if (!frame_has_header(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(response_magic.size())};
    const auto operation = reader.byte();
    const auto disposition = operation.has_value()
                                 ? reader.byte()
                                 : Result<std::byte>{std::unexpected{operation.error()}};
    const auto decoded = operation.has_value() ? operation_from_byte(*operation)
                                               : std::optional<StatusWireOperation>{};
    if (!operation.has_value() || !disposition.has_value() || !decoded.has_value() ||
        *decoded != expected) {
        return std::unexpected{Error::invalid_input};
    }
    if (*disposition == refusal_tag) {
        const auto error = reader.byte();
        const auto parsed = error.has_value() ? error_from_byte(*error) : std::optional<Error>{};
        if (!parsed.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return StatusWireResponse{StatusWireRefusal{.operation = *decoded, .error = *parsed}};
    }
    if (*disposition != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record = reader.blob(maximum_status_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*decoded == StatusWireOperation::issue) {
        const auto issue = decoded_challenge(*record, *signature);
        return issue.has_value() ? StatusWireResponse{*issue}
                                 : Result<StatusWireResponse>{std::unexpected{issue.error()}};
    }
    const auto answer = decoded_outcome(*record, *signature);
    return answer.has_value() ? StatusWireResponse{*answer}
                              : Result<StatusWireResponse>{std::unexpected{answer.error()}};
}

} // namespace omarchy::privilege

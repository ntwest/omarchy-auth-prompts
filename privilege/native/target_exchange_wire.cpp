#include "target_exchange_wire.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "status_protocol.hpp"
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
    std::byte{'P'}, std::byte{'T'}, std::byte{'X'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'P'}, std::byte{'T'}, std::byte{'X'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array result_magic{
    std::byte{'P'}, std::byte{'T'}, std::byte{'X'}, std::byte{'R'}, std::byte{1},
};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};
constexpr std::size_t maximum_machine_identity_bytes{512U};
constexpr std::size_t maximum_origin_record_bytes{2'048U};
constexpr std::size_t maximum_approval_record_bytes{2'048U};
constexpr std::size_t maximum_status_outcome_record_bytes{2'048U};
constexpr std::size_t maximum_result_record_bytes{4'096U};
constexpr std::size_t maximum_seat_record_bytes{4'096U};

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

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_metadata(const TargetExchangePacketMetadata &metadata) noexcept -> bool {
    return metadata.received_file_descriptors == 0U && !metadata.packet_truncated &&
           !metadata.control_truncated;
}

[[nodiscard]] auto operation_from_byte(const std::byte value)
    -> std::optional<TargetExchangeOperation> {
    switch (std::to_integer<std::uint8_t>(value)) {
    case 1U:
        return TargetExchangeOperation::prepare;
    case 2U:
        return TargetExchangeOperation::approve;
    case 3U:
        return TargetExchangeOperation::cancel;
    case 4U:
        return TargetExchangeOperation::active_result;
    case 5U:
        return TargetExchangeOperation::seat_boot_proof;
    case 6U:
        return TargetExchangeOperation::seat_observation;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] auto operation_to_byte(const TargetExchangeOperation value)
    -> std::optional<std::byte> {
    switch (value) {
    case TargetExchangeOperation::prepare:
        return std::byte{1U};
    case TargetExchangeOperation::approve:
        return std::byte{2U};
    case TargetExchangeOperation::cancel:
        return std::byte{3U};
    case TargetExchangeOperation::active_result:
        return std::byte{4U};
    case TargetExchangeOperation::seat_boot_proof:
        return std::byte{5U};
    case TargetExchangeOperation::seat_observation:
        return std::byte{6U};
    }
    return std::nullopt;
}

[[nodiscard]] auto valid_error(const Error value) noexcept -> bool {
    switch (value) {
    case Error::invalid_input:
    case Error::unsupported_operation:
    case Error::denied:
    case Error::expired:
    case Error::cancelled:
    case Error::unavailable:
    case Error::unknown_execution_outcome:
        return true;
    }
    return false;
}

[[nodiscard]] auto error_from_byte(const std::byte value) -> std::optional<Error> {
    const auto raw = std::to_integer<std::uint8_t>(value);
    if (raw > static_cast<std::uint8_t>(Error::unknown_execution_outcome)) {
        return std::nullopt;
    }
    return static_cast<Error>(raw);
}

[[nodiscard]] auto frame_has_header(const ByteView frame, const ByteView magic) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && frame.size() >= magic.size() + 1U &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_request_id(const RequestId &value) noexcept -> bool {
    return nonzero(value.value);
}

[[nodiscard]] auto valid_result_operation(const TargetExchangeOperation operation) noexcept
    -> bool {
    return operation == TargetExchangeOperation::approve ||
           operation == TargetExchangeOperation::cancel ||
           operation == TargetExchangeOperation::active_result;
}

[[nodiscard]] auto canonical_prepare(const TargetPrepareWireRequest &request) -> bool {
    const auto invocation_record = encode_invocation_record(request.invocation);
    const auto digest = invocation_record.has_value()
                            ? invocation_digest(request.invocation)
                            : Result<ChallengeDigest>{std::unexpected{invocation_record.error()}};
    const auto decoded =
        decode_origin_attestation_record(request.origin_record, request.origin_signature);
    const auto record = decoded.has_value() ? encode_origin_attestation_record(*decoded)
                                            : Result<Bytes>{std::unexpected{Error::invalid_input}};
    return invocation_record.has_value() && digest.has_value() && decoded.has_value() &&
           record.has_value() && *record == request.origin_record &&
           decoded->signature == request.origin_signature &&
           decoded->route_id.value == request.attestation.route_id.value &&
           decoded->request_id.value == request.attestation.request_id.value &&
           decoded->target_nonce.value == request.attestation.target_nonce.value &&
           decoded->requester_caller.uid == request.attestation.requester_caller.uid &&
           decoded->requester_caller.pid == request.attestation.requester_caller.pid &&
           decoded->requester_caller.start_identity ==
               request.attestation.requester_caller.start_identity &&
           decoded->requester_broker.pinned_key ==
               request.attestation.requester_broker.pinned_key &&
           decoded->invocation_digest.value == digest->value &&
           request.origin_record.size() <= maximum_origin_record_bytes;
}

[[nodiscard]] auto approval_record_for(const Approval &approval) -> ApprovalRecordV2 {
    return {
        .protocol_version = approval.protocol_version,
        .request_id = approval.request_id,
        .route_id = approval.route_id,
        .target_nonce = approval.nonce,
        .selected_key = approval.selected_key,
        .challenge_digest = approval.challenge_digest,
    };
}

[[nodiscard]] auto canonical_approval(const Approval &approval) -> bool {
    const auto record = encode_approval_record_v2(approval_record_for(approval));
    return record.has_value() && approval.protocol_version == 2U &&
           approval.purpose == SignedPurpose::approval_v2 &&
           valid_request_id(approval.request_id) && nonzero(approval.route_id.value) &&
           nonzero(approval.nonce.value) && approval.challenge_digest.value.size() == 32U &&
           !approval.selected_key.value.empty() && !approval.signature.empty() &&
           approval.signature.size() <= Limits::maximum_frame_bytes && approval.user_present &&
           approval.user_verified;
}

[[nodiscard]] auto canonical_signed_result(const SignedTargetExecutionResult &value) -> bool {
    const auto record = encode_target_execution_result_record(value.state);
    return record.has_value() && *record == value.record &&
           valid_request_id(value.state.outcome.request_id) &&
           nonzero(value.state.outcome.route_id.value) &&
           nonzero(value.state.outcome.target_nonce.value) &&
           value.state.outcome.challenge_digest.value.size() == 32U && !value.signature.empty() &&
           value.signature.size() <= Limits::maximum_frame_bytes &&
           !value.signer.pinned_key.empty() &&
           value.signer.pinned_key.size() <= maximum_machine_identity_bytes;
}

[[nodiscard]] auto canonical_signed_challenge(const SignedChallengeV2 &value) -> bool {
    const auto frame = encode_challenge_v2(value.challenge);
    const auto decoded_origin =
        decode_origin_attestation_record(value.origin_record, value.origin_signature);
    const auto origin_record = decoded_origin.has_value()
                                   ? encode_origin_attestation_record(*decoded_origin)
                                   : Result<Bytes>{std::unexpected{Error::invalid_input}};
    const auto binding =
        decoded_origin.has_value()
            ? origin_proof_binding_digest(value.origin_record, value.origin_signature)
            : Result<OriginProofBindingDigest>{std::unexpected{Error::invalid_input}};
    const auto invocation = decoded_origin.has_value()
                                ? invocation_digest(value.challenge.invocation)
                                : Result<ChallengeDigest>{std::unexpected{Error::invalid_input}};
    return frame.has_value() && *frame == value.frame && decoded_origin.has_value() &&
           origin_record.has_value() && *origin_record == value.origin_record &&
           binding.has_value() && invocation.has_value() &&
           value.challenge.origin_proof_binding.value == binding->value &&
           decoded_origin->request_id.value == value.challenge.request_id.value &&
           decoded_origin->route_id.value == value.challenge.route_id.value &&
           decoded_origin->target_nonce.value == value.challenge.target_nonce.value &&
           decoded_origin->invocation_digest.value == invocation->value &&
           decoded_origin->requester_broker.pinned_key == value.origin_signer.pinned_key &&
           value.challenge.target.pinned_key == value.signer.pinned_key &&
           !value.signature.empty() && !value.origin_signature.empty() &&
           value.signature.size() <= Limits::maximum_frame_bytes &&
           value.origin_signature.size() <= Limits::maximum_frame_bytes &&
           !value.signer.pinned_key.empty() && !value.origin_signer.pinned_key.empty() &&
           value.signer.pinned_key.size() <= maximum_machine_identity_bytes &&
           value.origin_signer.pinned_key.size() <= maximum_machine_identity_bytes;
}

[[nodiscard]] auto request_operation(const TargetExchangeWireRequest &request)
    -> TargetExchangeOperation {
    if (std::holds_alternative<TargetPrepareWireRequest>(request)) {
        return TargetExchangeOperation::prepare;
    }
    if (std::holds_alternative<TargetApproveWireRequest>(request)) {
        return TargetExchangeOperation::approve;
    }
    if (std::holds_alternative<TargetSeatBootProofWireRequest>(request)) {
        return TargetExchangeOperation::seat_boot_proof;
    }
    if (std::holds_alternative<TargetSeatObservationWireRequest>(request)) {
        return TargetExchangeOperation::seat_observation;
    }
    if (std::holds_alternative<TargetCancelWireRequest>(request)) {
        return TargetExchangeOperation::cancel;
    }
    return TargetExchangeOperation::active_result;
}

[[nodiscard]] auto response_operation(const TargetExchangeWireResponse &response)
    -> std::optional<TargetExchangeOperation> {
    if (const auto *const refusal = std::get_if<TargetExchangeWireRefusal>(&response);
        refusal != nullptr) {
        return refusal->operation;
    }
    if (std::holds_alternative<TargetPrepareWireSuccess>(response)) {
        return TargetExchangeOperation::prepare;
    }
    if (std::holds_alternative<TargetApproveWireSuccess>(response)) {
        return TargetExchangeOperation::approve;
    }
    if (std::holds_alternative<TargetSeatBootProofWireSuccess>(response)) {
        return TargetExchangeOperation::seat_boot_proof;
    }
    if (std::holds_alternative<TargetSeatObservationWireSuccess>(response)) {
        return TargetExchangeOperation::seat_observation;
    }
    if (std::holds_alternative<TargetCancelWireSuccess>(response)) {
        return TargetExchangeOperation::cancel;
    }
    if (std::holds_alternative<TargetActiveResultWireSuccess>(response)) {
        return TargetExchangeOperation::active_result;
    }
    return std::nullopt;
}

[[nodiscard]] auto write_signed_challenge(Writer &writer, const SignedChallengeV2 &value) -> bool {
    return canonical_signed_challenge(value) &&
           writer.blob(value.frame, Limits::maximum_frame_bytes) &&
           writer.blob(value.signature, Limits::maximum_frame_bytes) &&
           writer.blob(value.signer.pinned_key, maximum_machine_identity_bytes) &&
           writer.blob(value.origin_record, maximum_origin_record_bytes) &&
           writer.blob(value.origin_signature, Limits::maximum_frame_bytes) &&
           writer.blob(value.origin_signer.pinned_key, maximum_machine_identity_bytes);
}

[[nodiscard]] auto read_signed_challenge(Reader &reader) -> Result<SignedChallengeV2> {
    const auto frame = reader.blob(Limits::maximum_frame_bytes);
    const auto signature = frame.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                             : Result<Bytes>{std::unexpected{frame.error()}};
    const auto signer = signature.has_value() ? reader.blob(maximum_machine_identity_bytes)
                                              : Result<Bytes>{std::unexpected{signature.error()}};
    const auto origin_record = signer.has_value() ? reader.blob(maximum_origin_record_bytes)
                                                  : Result<Bytes>{std::unexpected{signer.error()}};
    const auto origin_signature = origin_record.has_value()
                                      ? reader.blob(Limits::maximum_frame_bytes)
                                      : Result<Bytes>{std::unexpected{origin_record.error()}};
    const auto origin_signer = origin_signature.has_value()
                                   ? reader.blob(maximum_machine_identity_bytes)
                                   : Result<Bytes>{std::unexpected{origin_signature.error()}};
    const auto challenge = frame.has_value() ? decode_challenge_v2(*frame)
                                             : Result<ChallengeV2>{std::unexpected{frame.error()}};
    if (!frame.has_value() || !signature.has_value() || !signer.has_value() ||
        !origin_record.has_value() || !origin_signature.has_value() || !origin_signer.has_value() ||
        !challenge.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    SignedChallengeV2 result{
        .challenge = *challenge,
        .frame = *frame,
        .signature = *signature,
        .signer = {.pinned_key = *signer},
        .origin_record = *origin_record,
        .origin_signature = *origin_signature,
        .origin_signer = {.pinned_key = *origin_signer},
    };
    return canonical_signed_challenge(result)
               ? Result<SignedChallengeV2>{std::move(result)}
               : Result<SignedChallengeV2>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto write_signed_result(Writer &writer, const SignedTargetExecutionResult &value)
    -> bool {
    return canonical_signed_result(value) &&
           writer.blob(value.record, maximum_result_record_bytes) &&
           writer.blob(value.signature, Limits::maximum_frame_bytes) &&
           writer.blob(value.signer.pinned_key, maximum_machine_identity_bytes);
}

[[nodiscard]] auto read_signed_result(Reader &reader, const TargetExchangeOperation expected)
    -> Result<SignedTargetExecutionResult> {
    const auto record = reader.blob(maximum_result_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    const auto signer = signature.has_value() ? reader.blob(maximum_machine_identity_bytes)
                                              : Result<Bytes>{std::unexpected{signature.error()}};
    const auto state = record.has_value()
                           ? decode_target_execution_result_record(*record)
                           : Result<TargetExecutionResult>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !signer.has_value() ||
        !state.has_value() || state->operation != expected) {
        return std::unexpected{Error::invalid_input};
    }
    SignedTargetExecutionResult decoded{
        .state = *state,
        .record = *record,
        .signature = *signature,
        .signer = {.pinned_key = *signer},
    };
    return canonical_signed_result(decoded)
               ? Result<SignedTargetExecutionResult>{std::move(decoded)}
               : Result<SignedTargetExecutionResult>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto write_freshness(Writer &writer, const SeatFreshnessChallenge &challenge)
    -> bool {
    const auto frame = encode_seat_observation_wire_request({.challenge = challenge});
    return frame.has_value() && writer.blob(*frame, maximum_seat_record_bytes);
}

[[nodiscard]] auto read_freshness(Reader &reader) -> Result<SeatFreshnessChallenge> {
    const auto frame = reader.blob(maximum_seat_record_bytes);
    const auto decoded = frame.has_value()
                             ? decode_seat_observation_wire_request(*frame, {})
                             : Result<SeatObservationWireRequest>{std::unexpected{frame.error()}};
    return decoded.has_value()
               ? Result<SeatFreshnessChallenge>{decoded->challenge}
               : Result<SeatFreshnessChallenge>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto write_seat_boot_request(Writer &writer,
                                           const TargetSeatBootProofWireRequest &request) -> bool {
    const auto record = encode_seat_boot_proof_record(request.proof.proof);
    return record.has_value() && writer.blob(*record, maximum_seat_record_bytes) &&
           writer.blob(request.proof.signature, Limits::maximum_frame_bytes);
}

[[nodiscard]] auto write_seat_observation_request(Writer &writer,
                                                  const TargetSeatObservationWireRequest &request)
    -> bool {
    const auto record = encode_seat_observation_record(request.observation.observation);
    return record.has_value() && writer.blob(*record, maximum_seat_record_bytes) &&
           writer.blob(request.observation.signature, Limits::maximum_frame_bytes);
}

[[nodiscard]] auto write_seat_success(Writer &writer, const TargetExchangeWireResponse &response)
    -> bool {
    if (const auto *const boot = std::get_if<TargetSeatBootProofWireSuccess>(&response);
        boot != nullptr) {
        return write_freshness(writer, boot->challenge);
    }
    const auto *const observation = std::get_if<TargetSeatObservationWireSuccess>(&response);
    return observation != nullptr && write_freshness(writer, observation->next_challenge);
}

[[nodiscard]] auto read_seat_success(Reader &reader, const TargetExchangeOperation operation)
    -> Result<TargetExchangeWireResponse> {
    const auto challenge = read_freshness(reader);
    if (!challenge.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    if (operation == TargetExchangeOperation::seat_boot_proof) {
        return TargetSeatBootProofWireSuccess{.challenge = *challenge};
    }
    return TargetSeatObservationWireSuccess{.next_challenge = *challenge};
}

} // namespace

auto target_execution_result_for_challenge(const TargetExchangeOperation operation,
                                           const SignedChallengeV2 &prepared,
                                           const ExecutionResult &execution)
    -> Result<TargetExecutionResult> {
    if (!valid_result_operation(operation) || !canonical_signed_challenge(prepared) ||
        execution.request_id.value != prepared.challenge.request_id.value) {
        return std::unexpected{Error::denied};
    }
    const auto approval_record = approval_record_v2_for_challenge(prepared.challenge);
    if (!approval_record.has_value()) {
        return std::unexpected{approval_record.error()};
    }
    return TargetExecutionResult{
        .operation = operation,
        .outcome =
            {
                .request_id = prepared.challenge.request_id,
                .route_id = prepared.challenge.route_id,
                .target_nonce = prepared.challenge.target_nonce,
                .challenge_digest = approval_record->challenge_digest,
                .outcome = execution.outcome,
            },
    };
}

auto encode_target_execution_result_record(const TargetExecutionResult &result) -> Result<Bytes> {
    const auto operation = operation_to_byte(result.operation);
    const auto outcome = encode_status_outcome(result.outcome);
    if (!valid_result_operation(result.operation) || !operation.has_value() ||
        !outcome.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(result_magic) ||
        !writer.byte(static_cast<std::byte>(
            TargetExchangeResultSignaturePurpose::target_exchange_result_v1)) ||
        !writer.byte(*operation) || !writer.blob(*outcome, maximum_status_outcome_record_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_target_execution_result_record(const ByteView record) -> Result<TargetExecutionResult> {
    if (record.size() > maximum_result_record_bytes || record.size() < result_magic.size() + 6U ||
        !std::ranges::equal(record.first(result_magic.size()), result_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record.subspan(result_magic.size())};
    const auto purpose = reader.byte();
    const auto operation_byte =
        purpose.has_value() ? reader.byte() : Result<std::byte>{std::unexpected{purpose.error()}};
    const auto operation =
        operation_byte.has_value() ? operation_from_byte(*operation_byte) : std::nullopt;
    const auto outcome_record = operation.has_value()
                                    ? reader.blob(maximum_status_outcome_record_bytes)
                                    : Result<Bytes>{std::unexpected{Error::invalid_input}};
    const auto outcome = outcome_record.has_value()
                             ? decode_status_outcome(*outcome_record)
                             : Result<StatusOutcome>{std::unexpected{outcome_record.error()}};
    if (!purpose.has_value() ||
        *purpose != static_cast<std::byte>(
                        TargetExchangeResultSignaturePurpose::target_exchange_result_v1) ||
        !operation.has_value() || !valid_result_operation(*operation) ||
        !outcome_record.has_value() || !outcome.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    TargetExecutionResult decoded{.operation = *operation, .outcome = *outcome};
    const auto canonical = encode_target_execution_result_record(decoded);
    return canonical.has_value() && std::ranges::equal(*canonical, record)
               ? Result<TargetExecutionResult>{std::move(decoded)}
               : Result<TargetExecutionResult>{std::unexpected{Error::invalid_input}};
}

auto is_target_exchange_wire_request(const ByteView frame) -> bool {
    return frame_has_header(frame, request_magic);
}

auto is_target_exchange_wire_response(const ByteView frame) -> bool {
    return frame_has_header(frame, response_magic);
}

auto encode_target_exchange_wire_request(const TargetExchangeWireRequest &request)
    -> Result<Bytes> {
    Writer writer;
    const auto operation = operation_to_byte(request_operation(request));
    if (!operation.has_value() || !writer.bytes(request_magic) || !writer.byte(*operation)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const prepare = std::get_if<TargetPrepareWireRequest>(&request);
        prepare != nullptr) {
        const auto invocation = encode_invocation_record(prepare->invocation);
        if (!invocation.has_value() || !canonical_prepare(*prepare) ||
            !writer.blob(*invocation, Limits::maximum_frame_bytes) ||
            !writer.blob(prepare->origin_record, maximum_origin_record_bytes) ||
            !writer.blob(prepare->origin_signature, Limits::maximum_frame_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const approve = std::get_if<TargetApproveWireRequest>(&request);
               approve != nullptr) {
        const auto record = encode_approval_record_v2(approval_record_for(approve->approval));
        if (!record.has_value() || !canonical_approval(approve->approval) ||
            !writer.blob(*record, maximum_approval_record_bytes) ||
            !writer.byte(std::byte{0x03U}) ||
            !writer.blob(approve->approval.signature, Limits::maximum_frame_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const boot = std::get_if<TargetSeatBootProofWireRequest>(&request);
               boot != nullptr) {
        if (!write_seat_boot_request(writer, *boot)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const observation =
                   std::get_if<TargetSeatObservationWireRequest>(&request);
               observation != nullptr) {
        if (!write_seat_observation_request(writer, *observation)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const cancel = std::get_if<TargetCancelWireRequest>(&request);
               cancel != nullptr) {
        if (!valid_request_id(cancel->request_id) || !writer.bytes(cancel->request_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const active = std::get_if<TargetActiveResultWireRequest>(&request);
               active != nullptr) {
        if (!valid_request_id(active->request_id) || !writer.bytes(active->request_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

namespace {

[[nodiscard]] auto decode_prepare_request(Reader &reader) -> Result<TargetExchangeWireRequest> {
    const auto invocation_record = reader.blob(Limits::maximum_frame_bytes);
    const auto origin_record = invocation_record.has_value()
                                   ? reader.blob(maximum_origin_record_bytes)
                                   : Result<Bytes>{std::unexpected{invocation_record.error()}};
    const auto origin_signature = origin_record.has_value()
                                      ? reader.blob(Limits::maximum_frame_bytes)
                                      : Result<Bytes>{std::unexpected{origin_record.error()}};
    const auto invocation = invocation_record.has_value()
                                ? decode_invocation_record(*invocation_record)
                                : Result<Invocation>{std::unexpected{invocation_record.error()}};
    const auto attestation =
        origin_record.has_value() && origin_signature.has_value()
            ? decode_origin_attestation_record(*origin_record, *origin_signature)
            : Result<OriginAttestation>{std::unexpected{Error::invalid_input}};
    const auto canonical_invocation = invocation.has_value()
                                          ? encode_invocation_record(*invocation)
                                          : Result<Bytes>{std::unexpected{Error::invalid_input}};
    if (!invocation_record.has_value() || !origin_record.has_value() ||
        !origin_signature.has_value() || !invocation.has_value() || !attestation.has_value() ||
        !canonical_invocation.has_value() || *canonical_invocation != *invocation_record ||
        !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    TargetPrepareWireRequest decoded{
        .invocation = *invocation,
        .attestation = *attestation,
        .origin_record = *origin_record,
        .origin_signature = *origin_signature,
    };
    return canonical_prepare(decoded)
               ? Result<TargetExchangeWireRequest>{std::move(decoded)}
               : Result<TargetExchangeWireRequest>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto decode_seat_boot_request(Reader &reader) -> Result<TargetExchangeWireRequest> {
    const auto record = reader.blob(maximum_seat_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    const auto proof = record.has_value() ? decode_seat_boot_proof_record(*record)
                                          : Result<SeatBootProof>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !proof.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return TargetSeatBootProofWireRequest{.proof = {.proof = *proof, .signature = *signature}};
}

[[nodiscard]] auto decode_seat_observation_request(Reader &reader)
    -> Result<TargetExchangeWireRequest> {
    const auto record = reader.blob(maximum_seat_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    const auto observation = record.has_value()
                                 ? decode_seat_observation_record(*record)
                                 : Result<SeatObservation>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !observation.has_value() ||
        !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    SignedSeatObservation signed_observation{
        .observation = *observation,
        .signature = *signature,
    };
    return TargetSeatObservationWireRequest{.observation = std::move(signed_observation)};
}

} // namespace

auto decode_target_exchange_wire_request(const ByteView frame,
                                         const TargetExchangePacketMetadata &metadata)
    -> Result<TargetExchangeWireRequest> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto operation_byte = reader.byte();
    const auto operation =
        operation_byte.has_value() ? operation_from_byte(*operation_byte) : std::nullopt;
    if (!operation.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*operation == TargetExchangeOperation::prepare) {
        return decode_prepare_request(reader);
    }
    if (*operation == TargetExchangeOperation::approve) {
        const auto record = reader.blob(maximum_approval_record_bytes);
        const auto flags =
            record.has_value() ? reader.byte() : Result<std::byte>{std::unexpected{record.error()}};
        const auto signature = flags.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                                 : Result<Bytes>{std::unexpected{flags.error()}};
        const auto approval_record =
            record.has_value() ? decode_approval_record_v2(*record)
                               : Result<ApprovalRecordV2>{std::unexpected{record.error()}};
        if (!record.has_value() || !flags.has_value() || *flags != std::byte{0x03U} ||
            !signature.has_value() || !approval_record.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        Approval approval{
            .protocol_version = approval_record->protocol_version,
            .purpose = SignedPurpose::approval_v2,
            .request_id = approval_record->request_id,
            .route_id = approval_record->route_id,
            .nonce = approval_record->target_nonce,
            .challenge_digest = approval_record->challenge_digest,
            .selected_key = approval_record->selected_key,
            .signature = *signature,
            .user_present = true,
            .user_verified = true,
        };
        return canonical_approval(approval)
                   ? Result<TargetExchangeWireRequest>{TargetApproveWireRequest{
                         .approval = std::move(approval),
                     }}
                   : Result<TargetExchangeWireRequest>{std::unexpected{Error::invalid_input}};
    }
    if (*operation == TargetExchangeOperation::seat_boot_proof) {
        return decode_seat_boot_request(reader);
    }
    if (*operation == TargetExchangeOperation::seat_observation) {
        return decode_seat_observation_request(reader);
    }
    const auto request_id = reader.identifier<16U>();
    if (!request_id.has_value() || !reader.at_end() || !nonzero(*request_id)) {
        return std::unexpected{Error::invalid_input};
    }
    const RequestId id{.value = *request_id};
    return *operation == TargetExchangeOperation::cancel
               ? Result<TargetExchangeWireRequest>{TargetCancelWireRequest{.request_id = id}}
               : Result<TargetExchangeWireRequest>{TargetActiveResultWireRequest{.request_id = id}};
}

auto encode_target_exchange_wire_response(const TargetExchangeWireResponse &response)
    -> Result<Bytes> {
    const auto operation = response_operation(response);
    const auto operation_byte =
        operation.has_value() ? operation_to_byte(*operation) : std::nullopt;
    Writer writer;
    if (!operation_byte.has_value() || !writer.bytes(response_magic) ||
        !writer.byte(*operation_byte)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const refusal = std::get_if<TargetExchangeWireRefusal>(&response);
        refusal != nullptr) {
        if (!valid_error(refusal->error) || !writer.byte(refusal_tag) ||
            !writer.byte(static_cast<std::byte>(refusal->error))) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const prepare = std::get_if<TargetPrepareWireSuccess>(&response);
               prepare != nullptr) {
        if (!writer.byte(success_tag) || !write_signed_challenge(writer, prepare->challenge)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (std::holds_alternative<TargetSeatBootProofWireSuccess>(response) ||
               std::holds_alternative<TargetSeatObservationWireSuccess>(response)) {
        if (!writer.byte(success_tag) || !write_seat_success(writer, response)) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        const SignedTargetExecutionResult *result{};
        if (const auto *const approve = std::get_if<TargetApproveWireSuccess>(&response);
            approve != nullptr) {
            result = &approve->result;
        } else if (const auto *const cancel = std::get_if<TargetCancelWireSuccess>(&response);
                   cancel != nullptr) {
            result = &cancel->result;
        } else if (const auto *const active = std::get_if<TargetActiveResultWireSuccess>(&response);
                   active != nullptr) {
            result = &active->result;
        }
        if (result == nullptr || result->state.operation != *operation ||
            !writer.byte(success_tag) || !write_signed_result(writer, *result)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return std::move(writer).release();
}

auto decode_target_exchange_wire_response(const ByteView frame,
                                          const TargetExchangePacketMetadata &metadata,
                                          const TargetExchangeOperation expected)
    -> Result<TargetExchangeWireResponse> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(response_magic.size())};
    const auto operation_byte = reader.byte();
    const auto operation =
        operation_byte.has_value() ? operation_from_byte(*operation_byte) : std::nullopt;
    const auto tag = operation.has_value()
                         ? reader.byte()
                         : Result<std::byte>{std::unexpected{Error::invalid_input}};
    if (!operation.has_value() || *operation != expected || !tag.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == refusal_tag) {
        const auto error_byte = reader.byte();
        const auto error = error_byte.has_value() ? error_from_byte(*error_byte) : std::nullopt;
        if (!error.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return TargetExchangeWireRefusal{.operation = *operation, .error = *error};
    }
    if (*tag != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    if (*operation == TargetExchangeOperation::prepare) {
        const auto challenge = read_signed_challenge(reader);
        if (!challenge.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return TargetPrepareWireSuccess{.challenge = *challenge};
    }
    if (*operation == TargetExchangeOperation::seat_boot_proof ||
        *operation == TargetExchangeOperation::seat_observation) {
        return read_seat_success(reader, *operation);
    }
    const auto result = read_signed_result(reader, *operation);
    if (!result.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*operation == TargetExchangeOperation::approve) {
        return TargetApproveWireSuccess{.result = *result};
    }
    if (*operation == TargetExchangeOperation::cancel) {
        return TargetCancelWireSuccess{.result = *result};
    }
    return TargetActiveResultWireSuccess{.result = *result};
}

} // namespace omarchy::privilege

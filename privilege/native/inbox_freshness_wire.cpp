#include "inbox_freshness_wire.hpp"
#include "broker.hpp"

#include "protocol.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {
constexpr std::array<std::byte, 5U> pifa{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifb{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'B'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifo{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'O'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifc{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'C'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifm{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'M'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifd{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'D'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifu{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'U'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifr{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'R'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pifk{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'K'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> pift{
    std::byte{'P'}, std::byte{'I'}, std::byte{'F'}, std::byte{'T'}, std::byte{1},
};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto nonzero(const ByteView value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_binding(const InboxBinding &binding) noexcept -> bool {
    return nonzero(binding.route_id.value) && nonzero(binding.scope_id.value) &&
           nonzero(binding.inbox_nonce.value) && nonzero(binding.approval_session_nonce.value) &&
           nonzero(binding.request_id.value) && nonzero(binding.target_preflight_nonce.value) &&
           binding.challenge_digest.value.size() == 32U && nonzero(binding.challenge_digest.value);
}

[[nodiscard]] auto valid_field(const ByteView field) noexcept -> bool {
    return !field.empty() && field.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto canonical_approval_envelope(const InboxApprovalEnvelope &envelope)
    -> Result<SignedChallengeV2> {
    if (!valid_binding(envelope.binding) ||
        !valid_field(envelope.canonical_signed_target_challenge) ||
        !valid_field(envelope.origin_sidecar_record) ||
        !valid_field(envelope.origin_sidecar_signature) ||
        !valid_field(envelope.requester_broker_pin)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto challenge =
        decode_target_prepare_success_tuple(envelope.canonical_signed_target_challenge);
    const auto canonical_tuple = challenge.has_value()
                                     ? encode_target_prepare_success_tuple(*challenge)
                                     : Result<Bytes>{std::unexpected{challenge.error()}};
    const auto digest = challenge.has_value()
                            ? onward_challenge_digest(challenge->challenge)
                            : Result<ChallengeDigest>{std::unexpected{challenge.error()}};
    if (!challenge.has_value() || !canonical_tuple.has_value() || !digest.has_value() ||
        *canonical_tuple != envelope.canonical_signed_target_challenge ||
        envelope.binding.request_id.value != challenge->challenge.request_id.value ||
        envelope.binding.route_id.value != challenge->challenge.route_id.value ||
        envelope.binding.target_preflight_nonce.value != challenge->challenge.target_nonce.value ||
        envelope.binding.challenge_digest.value != digest->value ||
        envelope.origin_sidecar_record != challenge->origin_record ||
        envelope.origin_sidecar_signature != challenge->origin_signature ||
        envelope.requester_broker_pin != challenge->origin_signer.pinned_key) {
        return std::unexpected{Error::invalid_input};
    }
    return *challenge;
}

class Writer final {
  public:
    [[nodiscard]] auto bytes(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - bytes_.size()) {
            return false;
        }
        bytes_.insert(bytes_.end(), value.begin(), value.end());
        return true;
    }

    [[nodiscard]] auto u32(const std::uint32_t value) -> bool {
        const std::array<std::byte, 4U> encoded{
            static_cast<std::byte>(value >> 24U),
            static_cast<std::byte>(value >> 16U),
            static_cast<std::byte>(value >> 8U),
            static_cast<std::byte>(value),
        };
        return bytes(encoded);
    }

    [[nodiscard]] auto release() && -> Bytes { return std::move(bytes_); }

  private:
    Bytes bytes_;
};

class Reader final {
  public:
    explicit Reader(const ByteView input) noexcept : input_{input} {}

    [[nodiscard]] auto end() const noexcept -> bool { return position_ == input_.size(); }

    template <std::size_t Size> [[nodiscard]] auto fixed() -> Result<std::array<std::byte, Size>> {
        if (Size > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, Size> result{};
        std::ranges::copy(input_.subspan(position_, Size), result.begin());
        position_ += Size;
        return result;
    }

    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        const auto encoded = fixed<4U>();
        if (!encoded.has_value()) {
            return std::unexpected{encoded.error()};
        }
        std::uint32_t result{};
        for (const std::byte byte : *encoded) {
            result = (result << 8U) | std::to_integer<std::uint32_t>(byte);
        }
        return result;
    }

    [[nodiscard]] auto field() -> Result<Bytes> {
        const auto length = u32();
        if (!length.has_value() || *length == 0U || *length > Limits::maximum_frame_bytes ||
            *length > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        Bytes result(input_.begin() + static_cast<std::ptrdiff_t>(position_),
                     input_.begin() + static_cast<std::ptrdiff_t>(position_ + *length));
        position_ += *length;
        return result;
    }

  private:
    ByteView input_;
    std::size_t position_{};
};

[[nodiscard]] auto write_binding(Writer &writer, const InboxBinding &binding) -> bool {
    return writer.bytes(binding.route_id.value) && writer.bytes(binding.scope_id.value) &&
           writer.bytes(binding.inbox_nonce.value) &&
           writer.bytes(binding.approval_session_nonce.value) &&
           writer.bytes(binding.request_id.value) &&
           writer.bytes(binding.target_preflight_nonce.value) &&
           writer.bytes(binding.challenge_digest.value);
}

[[nodiscard]] auto read_binding(Reader &reader) -> Result<InboxBinding> {
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    const auto session = reader.fixed<32U>();
    const auto request = reader.fixed<16U>();
    const auto target = reader.fixed<32U>();
    const auto digest = reader.fixed<32U>();
    if (!route.has_value() || !scope.has_value() || !inbox.has_value() || !session.has_value() ||
        !request.has_value() || !target.has_value() || !digest.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    InboxBinding binding{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .inbox_nonce = {.value = *inbox},
        .approval_session_nonce = {.value = *session},
        .request_id = {.value = *request},
        .target_preflight_nonce = {.value = *target},
        .challenge_digest = {.value = Bytes{digest->begin(), digest->end()}},
    };
    return valid_binding(binding) ? Result<InboxBinding>{std::move(binding)}
                                  : Result<InboxBinding>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto append_field(Writer &writer, const ByteView field) -> bool {
    return valid_field(field) && field.size() <= std::numeric_limits<std::uint32_t>::max() &&
           writer.u32(static_cast<std::uint32_t>(field.size())) && writer.bytes(field);
}

[[nodiscard]] auto replace_magic(const Bytes &frame, const std::array<std::byte, 5U> &magic)
    -> Result<Bytes> {
    if (frame.size() < magic.size()) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result{frame};
    std::ranges::copy(magic, result.begin());
    return result;
}

[[nodiscard]] auto metadata_ok(const InboxFreshnessPacketMetadata &metadata) noexcept -> bool {
    return metadata.received_file_descriptors == 0U && !metadata.packet_truncated &&
           !metadata.control_truncated;
}

[[nodiscard]] auto canonical_admission_request(const InboxBinding &binding, const ByteView frame)
    -> Result<void> {
    const auto decoded = decode_target_exchange_wire_request(frame, {});
    const auto *const admission =
        decoded.has_value() ? std::get_if<TargetAdmissionProbeWireRequest>(&*decoded) : nullptr;
    if (admission == nullptr || admission->request_id.value != binding.request_id.value ||
        admission->route_id.value != binding.route_id.value) {
        return std::unexpected{Error::invalid_input};
    }
    const auto canonical = encode_target_exchange_wire_request(*admission);
    if (!canonical.has_value() || canonical->size() != frame.size() ||
        !std::ranges::equal(*canonical, frame)) {
        return std::unexpected{Error::invalid_input};
    }
    return {};
}

[[nodiscard]] auto magic_for_request(const TargetExchangeOperation operation)
    -> std::optional<std::array<std::byte, 5U>> {
    if (operation == TargetExchangeOperation::seat_boot_proof) {
        return pifb;
    }
    if (operation == TargetExchangeOperation::seat_observation) {
        return pifo;
    }
    if (operation == TargetExchangeOperation::admission_probe) {
        return pifa;
    }
    return std::nullopt;
}

[[nodiscard]] auto request_operation(const TargetExchangeWireRequest &request)
    -> TargetExchangeOperation {
    if (std::holds_alternative<TargetSeatBootProofWireRequest>(request)) {
        return TargetExchangeOperation::seat_boot_proof;
    }
    if (std::holds_alternative<TargetSeatObservationWireRequest>(request)) {
        return TargetExchangeOperation::seat_observation;
    }
    return TargetExchangeOperation::admission_probe;
}

[[nodiscard]] auto canonical_request(const InboxTargetRequest &request) -> Result<void> {
    const auto decoded = decode_target_exchange_wire_request(request.canonical_target_request, {});
    if (!decoded.has_value() || request_operation(*decoded) != request.operation) {
        return std::unexpected{Error::invalid_input};
    }
    const bool binding_matches = std::visit(
        [&request](const auto &value) -> bool {
            using Value = std::decay_t<decltype(value)>;
            if constexpr (std::same_as<Value, TargetSeatBootProofWireRequest>) {
                return value.proof.proof.request_id.value == request.binding.request_id.value &&
                       value.proof.proof.route_id.value == request.binding.route_id.value &&
                       value.proof.proof.target_preflight_nonce.value ==
                           request.binding.target_preflight_nonce.value;
            }
            if constexpr (std::same_as<Value, TargetSeatObservationWireRequest>) {
                return value.observation.observation.context.request_id.value ==
                           request.binding.request_id.value &&
                       value.observation.observation.context.route_id.value ==
                           request.binding.route_id.value &&
                       value.observation.observation.context.target_preflight_nonce.value ==
                           request.binding.target_preflight_nonce.value;
            }
            return true;
        },
        *decoded);
    if (!binding_matches) {
        return std::unexpected{Error::invalid_input};
    }
    const auto encoded = encode_target_exchange_wire_request(*decoded);
    if (!encoded.has_value() || *encoded != request.canonical_target_request) {
        return std::unexpected{Error::invalid_input};
    }
    return request.operation == TargetExchangeOperation::admission_probe
               ? canonical_admission_request(request.binding, request.canonical_target_request)
               : Result<void>{};
}

[[nodiscard]] auto response_operation(const ByteView frame) -> Result<TargetExchangeOperation> {
    if (frame.size() < 6U) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation =
        static_cast<TargetExchangeOperation>(std::to_integer<std::uint8_t>(frame[5]));
    return operation == TargetExchangeOperation::approve ||
                   operation == TargetExchangeOperation::cancel ||
                   operation == TargetExchangeOperation::seat_boot_proof ||
                   operation == TargetExchangeOperation::seat_observation ||
                   operation == TargetExchangeOperation::admission_probe
               ? Result<TargetExchangeOperation>{operation}
               : Result<TargetExchangeOperation>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto canonical_target_response(const InboxTargetResponse &response) -> Result<void> {
    const TargetExchangePacketMetadata metadata{};
    const auto decoded = decode_target_exchange_wire_response(response.canonical_target_response,
                                                              metadata, response.operation);
    const auto encoded = decoded.has_value() ? encode_target_exchange_wire_response(*decoded)
                                             : Result<Bytes>{std::unexpected{decoded.error()}};
    return decoded.has_value() && encoded.has_value() &&
                   encoded->size() == response.canonical_target_response.size() &&
                   std::ranges::equal(*encoded, response.canonical_target_response)
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto pifc_operation_permitted(const TargetExchangeOperation operation) noexcept
    -> bool {
    return operation == TargetExchangeOperation::cancel ||
           operation == TargetExchangeOperation::seat_boot_proof ||
           operation == TargetExchangeOperation::seat_observation ||
           operation == TargetExchangeOperation::admission_probe;
}
} // namespace

auto encode_inbox_target_request(const InboxTargetRequest &request) -> Result<Bytes> {
    const auto magic = magic_for_request(request.operation);
    if (!magic.has_value() || !valid_binding(request.binding) ||
        request.canonical_target_request.size() > Limits::maximum_frame_bytes ||
        !canonical_request(request).has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(*magic) || !writer.bytes(request.binding.route_id.value) ||
        !writer.bytes(request.binding.scope_id.value) ||
        !writer.bytes(request.binding.inbox_nonce.value) ||
        !writer.bytes(request.binding.approval_session_nonce.value) ||
        !writer.bytes(request.binding.request_id.value) ||
        !writer.bytes(request.binding.target_preflight_nonce.value) ||
        !writer.bytes(request.binding.challenge_digest.value) ||
        request.canonical_target_request.size() > std::numeric_limits<std::uint32_t>::max() ||
        !writer.u32(static_cast<std::uint32_t>(request.canonical_target_request.size())) ||
        !writer.bytes(request.canonical_target_request)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_inbox_target_request(const ByteView frame, const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetRequest> {
    if (!metadata_ok(metadata) || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const auto magic = reader.fixed<5U>();
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    const auto session = reader.fixed<32U>();
    const auto request = reader.fixed<16U>();
    const auto target = reader.fixed<32U>();
    const auto digest = reader.fixed<32U>();
    const auto canonical = reader.field();
    if (!magic.has_value() || !route.has_value() || !scope.has_value() || !inbox.has_value() ||
        !session.has_value() || !request.has_value() || !target.has_value() ||
        !digest.has_value() || !canonical.has_value() || !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = *magic == pifb   ? TargetExchangeOperation::seat_boot_proof
                           : *magic == pifo ? TargetExchangeOperation::seat_observation
                           : *magic == pifa ? TargetExchangeOperation::admission_probe
                                            : TargetExchangeOperation::prepare;
    InboxTargetRequest result{
        .binding =
            {
                .route_id = {.value = *route},
                .scope_id = {.value = *scope},
                .inbox_nonce = {.value = *inbox},
                .approval_session_nonce = {.value = *session},
                .request_id = {.value = *request},
                .target_preflight_nonce = {.value = *target},
                .challenge_digest = {.value = Bytes{digest->begin(), digest->end()}},
            },
        .operation = operation,
        .canonical_target_request = *canonical,
    };
    const auto canonicalized = canonical_request(result);
    return valid_binding(result.binding) && magic_for_request(result.operation).has_value() &&
                   canonicalized.has_value()
               ? Result<InboxTargetRequest>{std::move(result)}
               : Result<InboxTargetRequest>{std::unexpected{Error::invalid_input}};
}

auto encode_inbox_admission_request(const InboxTargetRequest &request) -> Result<Bytes> {
    return request.operation == TargetExchangeOperation::admission_probe
               ? encode_inbox_target_request(request)
               : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

auto decode_inbox_admission_request(const ByteView frame,
                                    const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetRequest> {
    const auto decoded = decode_inbox_target_request(frame, metadata);
    return decoded.has_value() && decoded->operation == TargetExchangeOperation::admission_probe
               ? decoded
               : Result<InboxTargetRequest>{
                     std::unexpected{decoded.has_value() ? Error::invalid_input : decoded.error()}};
}

auto encode_inbox_target_response(const InboxTargetResponse &response) -> Result<Bytes> {
    if (!valid_binding(response.binding) || !pifc_operation_permitted(response.operation) ||
        !canonical_target_response(response).has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(pifc) || !writer.bytes(response.binding.route_id.value) ||
        !writer.bytes(response.binding.scope_id.value) ||
        !writer.bytes(response.binding.inbox_nonce.value) ||
        !writer.bytes(response.binding.approval_session_nonce.value) ||
        !writer.bytes(response.binding.request_id.value) ||
        !writer.bytes(response.binding.target_preflight_nonce.value) ||
        !writer.bytes(response.binding.challenge_digest.value) ||
        !writer.bytes(std::array<std::byte, 1U>{static_cast<std::byte>(response.operation)}) ||
        response.canonical_target_response.size() > std::numeric_limits<std::uint32_t>::max() ||
        !writer.u32(static_cast<std::uint32_t>(response.canonical_target_response.size())) ||
        !writer.bytes(response.canonical_target_response)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_inbox_target_response(const ByteView frame,
                                  const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetResponse> {
    if (!metadata_ok(metadata) || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const auto magic = reader.fixed<5U>();
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    const auto session = reader.fixed<32U>();
    const auto request = reader.fixed<16U>();
    const auto target = reader.fixed<32U>();
    const auto digest = reader.fixed<32U>();
    const auto operation_byte = reader.fixed<1U>();
    const auto canonical = reader.field();
    if (!magic.has_value() || *magic != pifc || !route.has_value() || !scope.has_value() ||
        !inbox.has_value() || !session.has_value() || !request.has_value() || !target.has_value() ||
        !digest.has_value() || !operation_byte.has_value() || !canonical.has_value() ||
        !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = response_operation(*canonical);
    if (!operation.has_value() || !pifc_operation_permitted(*operation) ||
        static_cast<std::byte>(*operation) != (*operation_byte)[0]) {
        return std::unexpected{Error::invalid_input};
    }
    InboxTargetResponse response{
        .binding =
            {
                .route_id = {.value = *route},
                .scope_id = {.value = *scope},
                .inbox_nonce = {.value = *inbox},
                .approval_session_nonce = {.value = *session},
                .request_id = {.value = *request},
                .target_preflight_nonce = {.value = *target},
                .challenge_digest = {.value = Bytes{digest->begin(), digest->end()}},
            },
        .operation = *operation,
        .canonical_target_response = *canonical,
    };
    const auto reencoded = encode_inbox_target_response(response);
    return valid_binding(response.binding) && reencoded.has_value() &&
                   reencoded->size() == frame.size() && std::ranges::equal(*reencoded, frame)
               ? Result<InboxTargetResponse>{std::move(response)}
               : Result<InboxTargetResponse>{std::unexpected{Error::invalid_input}};
}

auto encode_inbox_approval_envelope(const InboxApprovalEnvelope &envelope) -> Result<Bytes> {
    const auto canonical = canonical_approval_envelope(envelope);
    if (!canonical.has_value()) {
        return std::unexpected{canonical.error()};
    }
    Writer writer;
    if (!writer.bytes(pifm) || !write_binding(writer, envelope.binding) ||
        !append_field(writer, envelope.canonical_signed_target_challenge) ||
        !append_field(writer, envelope.origin_sidecar_record) ||
        !append_field(writer, envelope.origin_sidecar_signature) ||
        !append_field(writer, envelope.requester_broker_pin)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

[[nodiscard]] static auto decode_inbox_approval_envelope_for_magic(
    const ByteView frame, const InboxFreshnessPacketMetadata &metadata,
    const std::array<std::byte, 5U> &expected_magic) -> Result<InboxApprovalEnvelope> {
    if (!metadata_ok(metadata) || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const auto magic = reader.fixed<5U>();
    const auto binding = read_binding(reader);
    const auto challenge = reader.field();
    const auto origin = reader.field();
    const auto origin_signature = reader.field();
    const auto requester_pin = reader.field();
    if (!magic.has_value() || *magic != expected_magic || !binding.has_value() ||
        !challenge.has_value() || !origin.has_value() || !origin_signature.has_value() ||
        !requester_pin.has_value() || !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    InboxApprovalEnvelope envelope{
        .binding = *binding,
        .canonical_signed_target_challenge = *challenge,
        .origin_sidecar_record = *origin,
        .origin_sidecar_signature = *origin_signature,
        .requester_broker_pin = *requester_pin,
    };
    const auto encoded_envelope = encode_inbox_approval_envelope(envelope);
    const auto reencoded = expected_magic == pifm ? encoded_envelope
                           : encoded_envelope.has_value()
                               ? replace_magic(*encoded_envelope, expected_magic)
                               : Result<Bytes>{std::unexpected{encoded_envelope.error()}};
    return reencoded.has_value() && reencoded->size() == frame.size() &&
                   std::ranges::equal(*reencoded, frame)
               ? Result<InboxApprovalEnvelope>{std::move(envelope)}
               : Result<InboxApprovalEnvelope>{std::unexpected{Error::invalid_input}};
}

auto decode_inbox_approval_envelope(const ByteView frame,
                                    const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalEnvelope> {
    return decode_inbox_approval_envelope_for_magic(frame, metadata, pifm);
}

auto encode_inbox_approval_delivery(const InboxApprovalEnvelope &envelope) -> Result<Bytes> {
    const auto encoded = encode_inbox_approval_envelope(envelope);
    return encoded.has_value() ? replace_magic(*encoded, pifd)
                               : Result<Bytes>{std::unexpected{encoded.error()}};
}

auto decode_inbox_approval_delivery(const ByteView frame,
                                    const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalEnvelope> {
    return decode_inbox_approval_envelope_for_magic(frame, metadata, pifd);
}

auto encode_inbox_approval_reply(const InboxApprovalReply &reply) -> Result<Bytes> {
    if (!valid_binding(reply.binding) || !valid_field(reply.canonical_approval_record) ||
        !valid_field(reply.approval_signature)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(pifu) || !write_binding(writer, reply.binding) ||
        !append_field(writer, reply.canonical_approval_record) ||
        !append_field(writer, reply.approval_signature)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

[[nodiscard]] static auto decode_inbox_approval_reply_for_magic(
    const ByteView frame, const InboxFreshnessPacketMetadata &metadata,
    const std::array<std::byte, 5U> &expected_magic) -> Result<InboxApprovalReply> {
    if (!metadata_ok(metadata) || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const auto magic = reader.fixed<5U>();
    const auto binding = read_binding(reader);
    const auto record = reader.field();
    const auto signature = reader.field();
    if (!magic.has_value() || *magic != expected_magic || !binding.has_value() ||
        !record.has_value() || !signature.has_value() || !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    InboxApprovalReply reply{
        .binding = *binding,
        .canonical_approval_record = *record,
        .approval_signature = *signature,
    };
    const auto encoded_reply = encode_inbox_approval_reply(reply);
    const auto reencoded = expected_magic == pifu ? encoded_reply
                           : encoded_reply.has_value()
                               ? replace_magic(*encoded_reply, expected_magic)
                               : Result<Bytes>{std::unexpected{encoded_reply.error()}};
    return reencoded.has_value() && reencoded->size() == frame.size() &&
                   std::ranges::equal(*reencoded, frame)
               ? Result<InboxApprovalReply>{std::move(reply)}
               : Result<InboxApprovalReply>{std::unexpected{Error::invalid_input}};
}

auto decode_inbox_approval_reply(const ByteView frame, const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalReply> {
    return decode_inbox_approval_reply_for_magic(frame, metadata, pifu);
}

auto encode_inbox_approval_reply_delivery(const InboxApprovalReply &reply) -> Result<Bytes> {
    const auto encoded = encode_inbox_approval_reply(reply);
    return encoded.has_value() ? replace_magic(*encoded, pifr)
                               : Result<Bytes>{std::unexpected{encoded.error()}};
}

auto decode_inbox_approval_reply_delivery(const ByteView frame,
                                          const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxApprovalReply> {
    return decode_inbox_approval_reply_for_magic(frame, metadata, pifr);
}

auto encode_inbox_cancel_request(const InboxBinding &binding) -> Result<Bytes> {
    if (!valid_binding(binding)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(pifk) || !write_binding(writer, binding)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_inbox_cancel_request(const ByteView frame, const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxBinding> {
    if (!metadata_ok(metadata) || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const auto magic = reader.fixed<5U>();
    const auto binding = read_binding(reader);
    if (!magic.has_value() || *magic != pifk || !binding.has_value() || !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto reencoded = encode_inbox_cancel_request(*binding);
    return reencoded.has_value() && reencoded->size() == frame.size() &&
                   std::ranges::equal(*reencoded, frame)
               ? binding
               : Result<InboxBinding>{std::unexpected{Error::invalid_input}};
}

auto encode_inbox_approval_result(const InboxTargetResponse &response) -> Result<Bytes> {
    if (!valid_binding(response.binding) ||
        response.operation != TargetExchangeOperation::approve ||
        !canonical_target_response(response).has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(pift) || !write_binding(writer, response.binding) ||
        !append_field(writer, response.canonical_target_response)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_inbox_approval_result(const ByteView frame,
                                  const InboxFreshnessPacketMetadata &metadata)
    -> Result<InboxTargetResponse> {
    if (!metadata_ok(metadata) || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const auto magic = reader.fixed<5U>();
    const auto binding = read_binding(reader);
    const auto response = reader.field();
    if (!magic.has_value() || *magic != pift || !binding.has_value() || !response.has_value() ||
        !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    InboxTargetResponse decoded{
        .binding = *binding,
        .operation = TargetExchangeOperation::approve,
        .canonical_target_response = *response,
    };
    const auto reencoded = encode_inbox_approval_result(decoded);
    return reencoded.has_value() && reencoded->size() == frame.size() &&
                   std::ranges::equal(*reencoded, frame)
               ? Result<InboxTargetResponse>{std::move(decoded)}
               : Result<InboxTargetResponse>{std::unexpected{Error::invalid_input}};
}

namespace {
constexpr std::array<std::byte, 5U> ready_frame{
    std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'R'}, std::byte{1},
};
constexpr std::array<std::byte, 6U> helper_call{
    std::byte{'S'}, std::byte{'I'}, std::byte{'H'}, std::byte{'A'}, std::byte{1}, std::byte{1},
};
constexpr std::array<std::byte, 5U> discovery_frame{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'D'}, std::byte{1},
};

[[nodiscard]] auto operation_token(const std::byte value) noexcept -> const char * {
    switch (std::to_integer<unsigned int>(value)) {
    case 1U:
        return "prepare";
    case 2U:
        return "approve";
    case 3U:
        return "cancel";
    case 4U:
        return "active_result";
    case 5U:
        return "seat_boot_proof";
    case 6U:
        return "seat_observation";
    case 7U:
        return "admission_probe";
    default:
        return "unknown";
    }
}

[[nodiscard]] auto helper_operation_token(const std::byte value) noexcept -> const char * {
    switch (std::to_integer<unsigned int>(value)) {
    case 1U:
        return "seat_boot_proof";
    case 2U:
        return "seat_observation";
    case 3U:
        return "admission_probe";
    case 4U:
        return "approval";
    case 5U:
        return "cancel";
    default:
        return "unknown";
    }
}

[[nodiscard]] auto skip_binding(Reader &reader) -> bool {
    return reader.fixed<16U>().has_value() && reader.fixed<16U>().has_value() &&
           reader.fixed<32U>().has_value() && reader.fixed<32U>().has_value() &&
           reader.fixed<16U>().has_value() && reader.fixed<32U>().has_value() &&
           reader.fixed<32U>().has_value();
}

[[nodiscard]] auto target_response_operation(const ByteView frame) -> const char * {
    Reader reader{frame};
    if (!reader.fixed<5U>().has_value() || !skip_binding(reader)) {
        return "truncated";
    }
    const auto operation = reader.fixed<1U>();
    return operation.has_value() ? operation_token((*operation)[0]) : "truncated";
}

[[nodiscard]] auto known_kind(const std::array<std::byte, 5U> &magic) noexcept -> const char * {
    if (magic == pifc) {
        return "target_response";
    }
    if (magic == pifb) {
        return "seat_boot_request";
    }
    if (magic == pifo) {
        return "seat_observation_request";
    }
    if (magic == pifa) {
        return "admission_probe_request";
    }
    if (magic == pifd) {
        return "approval_delivery";
    }
    if (magic == pifm) {
        return "approval_envelope";
    }
    if (magic == pifu) {
        return "approval_reply";
    }
    if (magic == pifr) {
        return "approval_reply_delivery";
    }
    if (magic == pifk) {
        return "cancel";
    }
    if (magic == pift) {
        return "approval_result";
    }
    return nullptr;
}

[[nodiscard]] auto implied_operation(const char *const kind, const ByteView frame) -> const char * {
    if (std::string_view{kind} == "target_response") {
        return target_response_operation(frame);
    }
    if (std::string_view{kind} == "seat_boot_request") {
        return "seat_boot_proof";
    }
    if (std::string_view{kind} == "seat_observation_request") {
        return "seat_observation";
    }
    if (std::string_view{kind} == "admission_probe_request") {
        return "admission_probe";
    }
    if (std::string_view{kind} == "approval_result") {
        return "approve";
    }
    if (std::string_view{kind} == "cancel") {
        return "cancel";
    }
    return "none";
}

[[nodiscard]] auto frame_decodes(const char *const kind, const ByteView frame) -> bool {
    const InboxFreshnessPacketMetadata metadata{};
    if (std::string_view{kind} == "target_response") {
        return decode_inbox_target_response(frame, metadata).has_value();
    }
    if (std::string_view{kind} == "seat_boot_request" ||
        std::string_view{kind} == "seat_observation_request" ||
        std::string_view{kind} == "admission_probe_request") {
        const auto request = decode_inbox_target_request(frame, metadata);
        return request.has_value() &&
               std::string_view{implied_operation(kind, frame)} ==
                   operation_token(static_cast<std::byte>(request->operation));
    }
    if (std::string_view{kind} == "approval_delivery") {
        return decode_inbox_approval_delivery(frame, metadata).has_value();
    }
    if (std::string_view{kind} == "approval_envelope") {
        return decode_inbox_approval_envelope(frame, metadata).has_value();
    }
    if (std::string_view{kind} == "approval_reply") {
        return decode_inbox_approval_reply(frame, metadata).has_value();
    }
    if (std::string_view{kind} == "approval_reply_delivery") {
        return decode_inbox_approval_reply_delivery(frame, metadata).has_value();
    }
    if (std::string_view{kind} == "cancel") {
        return decode_inbox_cancel_request(frame, metadata).has_value();
    }
    if (std::string_view{kind} == "approval_result") {
        return decode_inbox_approval_result(frame, metadata).has_value();
    }
    return false;
}
} // namespace

auto describe_pending_inbox_frame(const ByteView frame) -> PendingInboxFrame {
    PendingInboxFrame described{.kind = "unrecognized", .operation = "none", .decoded = false};
    if (frame.size() < 5U) {
        described.kind = "short";
        return described;
    }
    if (frame.size() >= helper_call.size() &&
        std::ranges::equal(frame.first(helper_call.size()), helper_call)) {
        described.kind = "helper_call";
        described.operation = frame.size() < 39U ? "truncated" : helper_operation_token(frame[38U]);
        return described;
    }
    if (std::ranges::equal(frame.first(ready_frame.size()), ready_frame)) {
        described.kind = "ready";
        return described;
    }
    if (std::ranges::equal(frame.first(discovery_frame.size()), discovery_frame)) {
        described.kind = "discovery";
        if (frame.size() < 6U) {
            described.operation = "truncated";
        } else if (frame[5U] == std::byte{1}) {
            described.kind = "discovery_refusal";
        } else if (frame[5U] != std::byte{0}) {
            described.operation = "unknown";
        }
        return described;
    }
    std::array<std::byte, 5U> magic{};
    std::ranges::copy_n(frame.begin(), 5, magic.begin());
    const char *const kind = known_kind(magic);
    if (kind == nullptr) {
        return described;
    }
    described.kind = kind;
    described.operation = implied_operation(kind, frame);
    described.decoded = frame_decodes(kind, frame);
    return described;
}

} // namespace omarchy::privilege

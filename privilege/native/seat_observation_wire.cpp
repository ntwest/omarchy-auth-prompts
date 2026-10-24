#include "seat_observation_wire.hpp"

#include "seat_observation.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::array record_magic{
    std::byte{'S'},
    std::byte{'O'},
    std::byte{'B'},
    std::byte{1},
};
constexpr std::array request_magic{
    std::byte{'S'}, std::byte{'O'}, std::byte{'F'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'S'}, std::byte{'O'}, std::byte{'F'}, std::byte{'A'}, std::byte{1},
};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};
constexpr std::size_t maximum_seat_broker_bytes{512U};
constexpr std::size_t seat_boot_identity_bytes{32U};
constexpr std::size_t maximum_record_bytes{2'048U};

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

    [[nodiscard]] auto u64(const std::uint64_t value) -> bool {
        for (int shift{56}; shift >= 0; shift -= 8) {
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

    [[nodiscard]] auto u64() -> Result<std::uint64_t> {
        std::uint64_t value{};
        for (unsigned int index{}; index < 8U; ++index) {
            const auto item = byte();
            if (!item.has_value()) {
                return std::unexpected{item.error()};
            }
            value = (value << 8U) | std::to_integer<std::uint8_t>(*item);
        }
        return value;
    }

    [[nodiscard]] auto fixed(const std::size_t size) -> Result<Bytes> {
        if (size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        const ByteView value = input_.subspan(offset_, size);
        offset_ += size;
        return Bytes{value.begin(), value.end()};
    }

    [[nodiscard]] auto blob(const std::size_t maximum) -> Result<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size == 0U || *size > maximum ||
            *size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        return fixed(static_cast<std::size_t>(*size));
    }

  private:
    ByteView input_;
    std::size_t offset_{};
};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_context(const SeatObservationContext &context) noexcept -> bool {
    return nonzero(context.request_id.value) && nonzero(context.route_id.value) &&
           nonzero(context.target_preflight_nonce.value) &&
           !context.seat_broker.pinned_key.empty() &&
           context.seat_broker.pinned_key.size() <= maximum_seat_broker_bytes &&
           context.seat_boot_identity.value.size() == seat_boot_identity_bytes;
}

[[nodiscard]] auto valid_challenge(const SeatFreshnessChallenge &challenge) noexcept -> bool {
    return valid_context(challenge.context) && nonzero(challenge.freshness_nonce.value) &&
           challenge.sequence != 0U;
}

[[nodiscard]] auto valid_observation(const SeatObservation &observation) noexcept -> bool {
    return valid_challenge({
               .context = observation.context,
               .freshness_nonce = observation.freshness_nonce,
               .sequence = observation.sequence,
           }) &&
           (observation.state == SeatObservationState::unlocked ||
            observation.state == SeatObservationState::locked ||
            observation.state == SeatObservationState::uncertain);
}

[[nodiscard]] auto valid_metadata(const SeatObservationPacketMetadata &metadata) noexcept -> bool {
    return metadata.received_file_descriptors == 0U && !metadata.packet_truncated &&
           !metadata.control_truncated;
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

[[nodiscard]] auto error_to_byte(const Error value) -> std::byte {
    switch (value) {
    case Error::invalid_input:
        return std::byte{0U};
    case Error::unsupported_operation:
        return std::byte{1U};
    case Error::denied:
        return std::byte{2U};
    case Error::expired:
        return std::byte{3U};
    case Error::cancelled:
        return std::byte{4U};
    case Error::unavailable:
        return std::byte{5U};
    case Error::unknown_execution_outcome:
        return std::byte{6U};
    }
    return std::byte{0xFFU};
}

[[nodiscard]] auto error_from_byte(const std::byte value) -> Result<Error> {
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
        return std::unexpected{Error::invalid_input};
    }
}

[[nodiscard]] auto state_to_byte(const SeatObservationState state) -> std::byte {
    switch (state) {
    case SeatObservationState::unlocked:
        return std::byte{0U};
    case SeatObservationState::locked:
        return std::byte{1U};
    case SeatObservationState::uncertain:
        return std::byte{2U};
    }
    return std::byte{0xFFU};
}

[[nodiscard]] auto state_from_byte(const std::byte value) -> Result<SeatObservationState> {
    switch (std::to_integer<std::uint8_t>(value)) {
    case 0U:
        return SeatObservationState::unlocked;
    case 1U:
        return SeatObservationState::locked;
    case 2U:
        return SeatObservationState::uncertain;
    default:
        return std::unexpected{Error::invalid_input};
    }
}

[[nodiscard]] auto frame_has_header(const ByteView frame, const ByteView magic) -> bool {
    return frame.size() >= magic.size() && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto write_context(Writer &writer, const SeatObservationContext &context) -> bool {
    return writer.bytes(context.request_id.value) && writer.bytes(context.route_id.value) &&
           writer.bytes(context.target_preflight_nonce.value) &&
           writer.blob(context.seat_broker.pinned_key, maximum_seat_broker_bytes) &&
           writer.blob(context.seat_boot_identity.value, seat_boot_identity_bytes);
}

[[nodiscard]] auto read_context(Reader &reader) -> Result<SeatObservationContext> {
    const auto request = reader.fixed(16U);
    const auto route =
        request.has_value() ? reader.fixed(16U) : Result<Bytes>{std::unexpected{request.error()}};
    const auto preflight =
        route.has_value() ? reader.fixed(32U) : Result<Bytes>{std::unexpected{route.error()}};
    const auto broker = preflight.has_value() ? reader.blob(maximum_seat_broker_bytes)
                                              : Result<Bytes>{std::unexpected{preflight.error()}};
    const auto boot = broker.has_value() ? reader.blob(seat_boot_identity_bytes)
                                         : Result<Bytes>{std::unexpected{broker.error()}};
    if (!request.has_value() || !route.has_value() || !preflight.has_value() ||
        !broker.has_value() || !boot.has_value() || boot->size() != seat_boot_identity_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    SeatObservationContext context{};
    context.seat_broker.pinned_key = *broker;
    context.seat_boot_identity.value = *boot;
    std::ranges::copy(*request, context.request_id.value.begin());
    std::ranges::copy(*route, context.route_id.value.begin());
    std::ranges::copy(*preflight, context.target_preflight_nonce.value.begin());
    return valid_context(context)
               ? Result<SeatObservationContext>{std::move(context)}
               : Result<SeatObservationContext>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto write_challenge(Writer &writer, const SeatFreshnessChallenge &challenge)
    -> bool {
    return write_context(writer, challenge.context) &&
           writer.bytes(challenge.freshness_nonce.value) && writer.u64(challenge.sequence);
}

[[nodiscard]] auto read_challenge(Reader &reader) -> Result<SeatFreshnessChallenge> {
    const auto context = read_context(reader);
    const auto freshness =
        context.has_value() ? reader.fixed(32U) : Result<Bytes>{std::unexpected{context.error()}};
    const auto sequence = freshness.has_value()
                              ? reader.u64()
                              : Result<std::uint64_t>{std::unexpected{freshness.error()}};
    if (!context.has_value() || !freshness.has_value() || !sequence.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    SeatFreshnessChallenge challenge{};
    challenge.context = *context;
    challenge.sequence = *sequence;
    std::ranges::copy(*freshness, challenge.freshness_nonce.value.begin());
    return valid_challenge(challenge)
               ? Result<SeatFreshnessChallenge>{std::move(challenge)}
               : Result<SeatFreshnessChallenge>{std::unexpected{Error::invalid_input}};
}

} // namespace

auto encode_seat_observation_record(const SeatObservation &observation) -> Result<Bytes> {
    Writer writer;
    const auto purpose = static_cast<std::byte>(
        static_cast<std::uint8_t>(SeatObservationSignaturePurpose::seat_observation_v1));
    const SeatFreshnessChallenge challenge{
        .context = observation.context,
        .freshness_nonce = observation.freshness_nonce,
        .sequence = observation.sequence,
    };
    if (!valid_observation(observation) || !writer.bytes(record_magic) || !writer.byte(purpose) ||
        !write_challenge(writer, challenge) || !writer.byte(state_to_byte(observation.state))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_observation_record(const ByteView record) -> Result<SeatObservation> {
    if (!frame_has_header(record, record_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record.subspan(record_magic.size())};
    const auto purpose = reader.byte();
    const auto challenge = purpose.has_value()
                               ? read_challenge(reader)
                               : Result<SeatFreshnessChallenge>{std::unexpected{purpose.error()}};
    const auto state = challenge.has_value()
                           ? reader.byte()
                           : Result<std::byte>{std::unexpected{challenge.error()}};
    const auto decoded_state = state.has_value()
                                   ? state_from_byte(*state)
                                   : Result<SeatObservationState>{std::unexpected{state.error()}};
    const auto expected_purpose = static_cast<std::byte>(
        static_cast<std::uint8_t>(SeatObservationSignaturePurpose::seat_observation_v1));
    if (!purpose.has_value() || *purpose != expected_purpose || !challenge.has_value() ||
        !decoded_state.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const SeatObservation observation{
        .context = challenge->context,
        .freshness_nonce = challenge->freshness_nonce,
        .sequence = challenge->sequence,
        .state = *decoded_state,
    };
    const auto canonical = encode_seat_observation_record(observation);
    return canonical.has_value() && std::ranges::equal(*canonical, record)
               ? Result<SeatObservation>{observation}
               : Result<SeatObservation>{std::unexpected{Error::invalid_input}};
}

auto is_seat_observation_wire_request(const ByteView frame) -> bool {
    return frame.size() >= request_magic.size() &&
           std::ranges::equal(frame.first(request_magic.size()), request_magic);
}

auto is_seat_observation_wire_response(const ByteView frame) -> bool {
    return frame.size() >= response_magic.size() &&
           std::ranges::equal(frame.first(response_magic.size()), response_magic);
}

auto encode_seat_observation_wire_request(const SeatObservationWireRequest &request)
    -> Result<Bytes> {
    Writer writer;
    if (!valid_challenge(request.challenge) || !writer.bytes(request_magic) ||
        !write_challenge(writer, request.challenge)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_observation_wire_request(const ByteView frame,
                                          const SeatObservationPacketMetadata &metadata)
    -> Result<SeatObservationWireRequest> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto challenge = read_challenge(reader);
    if (!challenge.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatObservationWireRequest{.challenge = *challenge};
}

auto encode_seat_observation_wire_response(const SeatObservationWireResponse &response)
    -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const refusal = std::get_if<SeatObservationWireRefusal>(&response);
        refusal != nullptr) {
        if (!valid_error(refusal->error) || !writer.byte(refusal_tag) ||
            !writer.byte(error_to_byte(refusal->error))) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto *const success = std::get_if<SeatObservationWireSuccess>(&response);
    const auto record = success != nullptr
                            ? encode_seat_observation_record(success->observation.observation)
                            : Result<Bytes>{std::unexpected{Error::invalid_input}};
    if (success == nullptr || success->observation.signature.empty() ||
        success->observation.signature.size() > Limits::maximum_frame_bytes ||
        !record.has_value() || !writer.byte(success_tag) ||
        !writer.blob(*record, maximum_record_bytes) ||
        !writer.blob(success->observation.signature, Limits::maximum_frame_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_observation_wire_response(const ByteView frame,
                                           const SeatObservationPacketMetadata &metadata)
    -> Result<SeatObservationWireResponse> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(response_magic.size())};
    const auto tag = reader.byte();
    if (!tag.has_value()) {
        return std::unexpected{tag.error()};
    }
    if (*tag == refusal_tag) {
        const auto error = reader.byte();
        const auto decoded = error.has_value() ? error_from_byte(*error)
                                               : Result<Error>{std::unexpected{error.error()}};
        if (!decoded.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return SeatObservationWireResponse{SeatObservationWireRefusal{.error = *decoded}};
    }
    if (*tag != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record = reader.blob(maximum_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    const auto observation = record.has_value()
                                 ? decode_seat_observation_record(*record)
                                 : Result<SeatObservation>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || signature->empty() ||
        !observation.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatObservationWireResponse{SeatObservationWireSuccess{
        .observation =
            {
                .observation = *observation,
                .signature = *signature,
            },
    }};
}

} // namespace omarchy::privilege

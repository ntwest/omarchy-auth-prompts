#include "interactive_command_wire.hpp"
#include "broker.hpp"
#include "broker_wire.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "requester_origin_proof.hpp"
#include "seat_inbox_controller.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {
constexpr std::array<std::byte, 5> pich{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'H'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pica{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> picq{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5> picd{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'D'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pics{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'S'}, std::byte{1},
};
constexpr std::array<std::byte, 5> picv{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'V'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pirq{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pira{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pirn{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'N'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pird{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'D'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pirc{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'C'}, std::byte{1},
};
constexpr std::array<std::byte, 5> picc{
    std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'C'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pirw{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'W'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pirx{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'X'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pirt{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'T'}, std::byte{1},
};
constexpr std::array<std::byte, 5> piry{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'Y'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pita{
    std::byte{'P'}, std::byte{'I'}, std::byte{'T'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pity{
    std::byte{'P'}, std::byte{'I'}, std::byte{'T'}, std::byte{'Y'}, std::byte{1},
};
constexpr std::array<std::byte, 5> piro{
    std::byte{'P'}, std::byte{'I'}, std::byte{'R'}, std::byte{'O'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pios{
    std::byte{'P'}, std::byte{'I'}, std::byte{'O'}, std::byte{'S'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pipb{
    std::byte{'P'}, std::byte{'I'}, std::byte{'P'}, std::byte{'B'}, std::byte{1},
};
constexpr std::array<std::byte, 5> pipv{
    std::byte{'P'}, std::byte{'I'}, std::byte{'P'}, std::byte{'V'}, std::byte{1},
};
constexpr std::size_t maximum_field{65'536U};
constexpr std::size_t maximum_key_or_pin{512U};
constexpr std::size_t maximum_sic_record{4'096U};
constexpr std::size_t maximum_origin_record{2'048U};
constexpr std::size_t maximum_queue_invocation{
    Limits::maximum_frame_bytes - pirq.size() - 16U - sizeof(std::uint32_t) - sizeof(std::uint8_t),
};

template <std::size_t N>
[[nodiscard]] auto starts(ByteView value, const std::array<std::byte, N> &prefix) -> bool {
    return value.size() >= N && std::ranges::equal(value.first(N), prefix);
}
template <std::size_t N> [[nodiscard]] auto nonzero(const std::array<std::byte, N> &value) -> bool {
    return std::ranges::any_of(value, [](std::byte byte) { return byte != std::byte{}; });
}
[[nodiscard]] auto nonzero(const ByteView value) -> bool {
    return std::ranges::any_of(value, [](std::byte byte) { return byte != std::byte{}; });
}
[[nodiscard]] auto metadata_ok(const BrokerPacketMetadata &metadata,
                               const std::size_t descriptors = 0U) -> bool {
    return !metadata.packet_truncated && !metadata.control_truncated &&
           metadata.received_file_descriptors == descriptors;
}
template <std::size_t N>
[[nodiscard]] auto valid_frame(const ByteView frame, const std::array<std::byte, N> &magic,
                               const BrokerPacketMetadata &metadata,
                               const std::size_t descriptors = 0U) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, magic) &&
           metadata_ok(metadata, descriptors);
}
[[nodiscard]] auto valid_error(const Error error) -> bool {
    return error <= Error::unknown_execution_outcome;
}

class Writer final {
  public:
    explicit Writer(const ByteView prefix) : value_(prefix.begin(), prefix.end()) {}
    [[nodiscard]] auto byte(const std::byte value) -> bool {
        if (value_.size() == Limits::maximum_frame_bytes) {
            return false;
        }
        value_.push_back(value);
        return true;
    }
    [[nodiscard]] auto u16(std::uint16_t value) -> bool {
        return byte(static_cast<std::byte>(value >> 8U)) && byte(static_cast<std::byte>(value));
    }
    [[nodiscard]] auto u32(std::uint32_t value) -> bool {
        for (int shift{24}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned>(shift)))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto u64(std::uint64_t value) -> bool {
        for (int shift{56}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned>(shift)))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto bytes(ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - value_.size()) {
            return false;
        }
        value_.insert(value_.end(), value.begin(), value.end());
        return true;
    }
    [[nodiscard]] auto field(ByteView value) -> bool {
        return !value.empty() && value.size() <= maximum_field &&
               value.size() <= std::numeric_limits<std::uint32_t>::max() &&
               u32(static_cast<std::uint32_t>(value.size())) && bytes(value);
    }
    [[nodiscard]] auto release() && -> Bytes { return std::move(value_); }

  private:
    Bytes value_;
};
class Reader final {
  public:
    explicit Reader(ByteView value) : value_(value) {}
    [[nodiscard]] auto end() const -> bool { return position_ == value_.size(); }
    template <std::size_t N> [[nodiscard]] auto fixed() -> Result<std::array<std::byte, N>> {
        if (N > value_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, N> result{};
        std::ranges::copy(value_.subspan(position_, N), result.begin());
        position_ += N;
        return result;
    }
    [[nodiscard]] auto u16() -> Result<std::uint16_t> {
        const auto raw = fixed<2U>();
        if (!raw) {
            return std::unexpected{raw.error()};
        }
        const auto upper = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(std::to_integer<std::uint16_t>((*raw)[0])) << 8U);
        return static_cast<std::uint16_t>(upper | std::to_integer<std::uint16_t>((*raw)[1]));
    }
    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        const auto raw = fixed<4U>();
        if (!raw) {
            return std::unexpected{raw.error()};
        }
        std::uint32_t result{};
        for (auto const b : *raw) {
            result = (result << 8U) | std::to_integer<std::uint32_t>(b);
        }
        return result;
    }
    [[nodiscard]] auto u64() -> Result<std::uint64_t> {
        const auto raw = fixed<8U>();
        if (!raw) {
            return std::unexpected{raw.error()};
        }
        std::uint64_t result{};
        for (auto const b : *raw) {
            result = (result << 8U) | std::to_integer<std::uint64_t>(b);
        }
        return result;
    }
    [[nodiscard]] auto field(std::size_t maximum = maximum_field) -> Result<Bytes> {
        const auto n = u32();
        if (!n || *n == 0U || *n > maximum || *n > value_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        Bytes result(value_.begin() + static_cast<std::ptrdiff_t>(position_),
                     value_.begin() + static_cast<std::ptrdiff_t>(position_ + *n));
        position_ += *n;
        return result;
    }
    [[nodiscard]] auto bytes(const std::size_t length) -> Result<Bytes> {
        if (length > value_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        Bytes result(value_.begin() + static_cast<std::ptrdiff_t>(position_),
                     value_.begin() + static_cast<std::ptrdiff_t>(position_ + length));
        position_ += length;
        return result;
    }
    [[nodiscard]] auto remaining() const noexcept -> ByteView { return value_.subspan(position_); }

  private:
    ByteView value_;
    std::size_t position_{};
};

[[nodiscard]] auto refusal(Writer &writer, const InteractiveCommandWireRefusal &value) -> bool {
    return valid_error(value.error) && writer.byte(std::byte{1}) &&
           writer.byte(static_cast<std::byte>(value.error));
}
[[nodiscard]] auto decode_refusal(Reader &reader) -> Result<InteractiveCommandWireRefusal> {
    const auto error = reader.fixed<1U>();
    if (!error || !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto result = static_cast<Error>(std::to_integer<std::uint8_t>((*error)[0]));
    return valid_error(result)
               ? Result<InteractiveCommandWireRefusal>{InteractiveCommandWireRefusal{
                     .error = result,
                 }}
               : Result<InteractiveCommandWireRefusal>{std::unexpected{Error::invalid_input}};
}
[[nodiscard]] auto valid_mode(QueuedCommandMode mode) -> bool {
    return mode == QueuedCommandMode::direct || mode == QueuedCommandMode::onward;
}
[[nodiscard]] auto valid_queued_status(const QueuedCommandStatus status) -> bool {
    return status == QueuedCommandStatus::pending || status == QueuedCommandStatus::not_started ||
           status == QueuedCommandStatus::committed || status == QueuedCommandStatus::exited ||
           status == QueuedCommandStatus::signaled || status == QueuedCommandStatus::unknown;
}
[[nodiscard]] auto queued_status_requires_code(const QueuedCommandStatus status) -> bool {
    return status == QueuedCommandStatus::exited || status == QueuedCommandStatus::signaled;
}
[[nodiscard]] auto canonical_sic_record(ByteView record) -> bool {
    const auto decoded = decode_seat_inbox_controller_claim(record);
    if (!decoded) {
        return false;
    }
    const auto encoded = encode_seat_inbox_controller_claim(*decoded);
    return encoded && std::ranges::equal(*encoded, record);
}
[[nodiscard]] auto canonical_invocation_record(ByteView record) -> bool {
    const auto decoded = decode_invocation_record(record);
    if (!decoded) {
        return false;
    }
    const auto encoded = encode_invocation_record(*decoded);
    return encoded && std::ranges::equal(*encoded, record);
}
[[nodiscard]] auto valid_origin_notice(const OriginPreflightNotice &notice) -> bool {
    return nonzero(notice.request_id.value) && nonzero(notice.route_id.value) &&
           nonzero(notice.target_nonce.value) && notice.target_boot_identity.value.size() == 32U &&
           notice.target_policy_generation != 0U &&
           notice.invocation_digest.value.size() == InvocationDigest{}.value.size() &&
           std::ranges::any_of(notice.invocation_digest.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto canonical_queued_origin_success(const QueuedOriginProofSuccess &value) -> bool {
    const auto decoded = decode_origin_attestation_record(value.record, value.signature);
    const auto encoded = decoded.has_value() ? encode_origin_attestation_record(*decoded)
                                             : Result<Bytes>{std::unexpected{Error::invalid_input}};
    return decoded.has_value() && encoded.has_value() && *encoded == value.record &&
           decoded->route_id.value == value.attestation.route_id.value &&
           decoded->request_id.value == value.attestation.request_id.value &&
           decoded->target_nonce.value == value.attestation.target_nonce.value &&
           decoded->requester_caller.uid == value.attestation.requester_caller.uid &&
           decoded->requester_caller.pid == value.attestation.requester_caller.pid &&
           decoded->requester_caller.start_identity ==
               value.attestation.requester_caller.start_identity &&
           decoded->invocation_digest.value == value.attestation.invocation_digest.value &&
           decoded->requester_broker.pinned_key == value.attestation.requester_broker.pinned_key &&
           value.requester_broker.pinned_key == decoded->requester_broker.pinned_key &&
           value.attestation.signature == value.signature && !value.signature.empty() &&
           !value.requester_broker.pinned_key.empty() &&
           value.requester_broker.pinned_key.size() <= maximum_key_or_pin;
}
} // namespace

auto is_inbox_registration_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pich);
}
auto is_inbox_relay_query(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, picq);
}
auto is_inbox_claim_submission(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pics);
}
auto is_inbox_registration_verification(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, picv);
}
auto is_queue_interactive_command_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pirq);
}
auto is_read_queued_interactive_command_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pirn);
}
auto is_cancel_queued_interactive_command_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pirc);
}
auto is_query_queued_interactive_command_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pirw);
}
auto is_query_queued_interactive_readiness_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pirt);
}
auto is_confirm_queued_interactive_turn_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, pita);
}
auto is_queued_origin_proof_request(ByteView frame) -> bool {
    return frame.size() <= Limits::maximum_frame_bytes && starts(frame, piro);
}
auto encode_inbox_registration_request(const InboxRegistrationRequest &value) -> Result<Bytes> {
    if (!nonzero(value.route_id.value) || !nonzero(value.scope_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pich};
    if (!writer.bytes(value.route_id.value) || !writer.bytes(value.scope_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_registration_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationRequest> {
    if (!valid_frame(frame, pich, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pich.size())};
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    if (!route || !scope || !reader.end() || !nonzero(*route) || !nonzero(*scope)) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxRegistrationRequest{.route_id = {.value = *route}, .scope_id = {.value = *scope}};
}
auto encode_inbox_registration_reply(const InboxRegistrationReply &reply) -> Result<Bytes> {
    Writer writer{pica};
    if (const auto *refusal_value = std::get_if<InteractiveCommandWireRefusal>(&reply)) {
        if (!refusal(writer, *refusal_value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto &value = std::get<InboxRegistrationChallenge>(reply);
    if (!nonzero(value.route_id.value) || !nonzero(value.scope_id.value) ||
        !nonzero(value.inbox_nonce.value) || value.selected_key.value.empty() ||
        value.selected_key.value.size() > maximum_key_or_pin || value.common_generation == 0U ||
        !writer.byte(std::byte{0}) || !writer.bytes(value.route_id.value) ||
        !writer.bytes(value.scope_id.value) || !writer.bytes(value.inbox_nonce.value) ||
        !writer.u16(static_cast<std::uint16_t>(value.selected_key.value.size())) ||
        !writer.bytes(value.selected_key.value) || !writer.u64(value.common_generation)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_registration_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationReply> {
    if (!valid_frame(frame, pica, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pica.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto decoded = decode_refusal(reader);
        return decoded ? Result<InboxRegistrationReply>{InboxRegistrationReply{*decoded}}
                       : Result<InboxRegistrationReply>{std::unexpected{decoded.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    const auto n = reader.u16();
    if (!route || !scope || !inbox || !n || *n == 0U || *n > 512U) {
        return std::unexpected{Error::invalid_input};
    }
    const auto key = reader.bytes(*n);
    const auto generation = reader.u64();
    if (!key || key->size() != *n || !generation || !reader.end() || !nonzero(*route) ||
        !nonzero(*scope) || !nonzero(*inbox) || *generation == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxRegistrationChallenge{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .inbox_nonce = {.value = *inbox},
        .selected_key = {.value = *key},
        .common_generation = *generation,
    };
}
auto encode_inbox_relay_query(const InboxRelayQuery &value) -> Result<Bytes> {
    if (!nonzero(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{picq};
    if (!writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_relay_query(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRelayQuery> {
    if (!valid_frame(frame, picq, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(picq.size())};
    const auto route = reader.fixed<16U>();
    if (!route || !reader.end() || !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxRelayQuery{.route_id = {.value = *route}};
}
auto encode_inbox_relay_discovery_reply(const InboxRelayDiscoveryReply &reply) -> Result<Bytes> {
    Writer writer{picd};
    if (const auto *refusal_value = std::get_if<InteractiveCommandWireRefusal>(&reply)) {
        if (!refusal(writer, *refusal_value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto &value = std::get<InboxRelayDiscovery>(reply);
    if (!nonzero(value.route_id.value) || !nonzero(value.scope_id.value) ||
        !nonzero(value.inbox_nonce.value) || !nonzero(value.relay_nonce.value) ||
        value.selected_key.value.empty() || value.selected_key.value.size() > 512U ||
        value.common_generation == 0U || value.requester_broker.pinned_key.empty() ||
        value.requester_broker.pinned_key.size() > 512U || value.seat_broker.pinned_key.empty() ||
        value.seat_broker.pinned_key.size() > 512U || !writer.byte(std::byte{0}) ||
        !writer.bytes(value.route_id.value) || !writer.bytes(value.scope_id.value) ||
        !writer.bytes(value.inbox_nonce.value) || !writer.bytes(value.relay_nonce.value) ||
        !writer.u16(static_cast<std::uint16_t>(value.selected_key.value.size())) ||
        !writer.bytes(value.selected_key.value) || !writer.u64(value.common_generation) ||
        !writer.field(value.requester_broker.pinned_key) ||
        !writer.field(value.seat_broker.pinned_key)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_relay_discovery_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRelayDiscoveryReply> {
    if (!valid_frame(frame, picd, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(picd.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto decoded = decode_refusal(reader);
        return decoded ? Result<InboxRelayDiscoveryReply>{InboxRelayDiscoveryReply{*decoded}}
                       : Result<InboxRelayDiscoveryReply>{std::unexpected{decoded.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    const auto relay = reader.fixed<32U>();
    const auto key_size = reader.u16();
    if (!route || !scope || !inbox || !relay || !key_size || *key_size == 0U || *key_size > 512U) {
        return std::unexpected{Error::invalid_input};
    }
    const auto key = reader.bytes(*key_size);
    const auto generation = reader.u64();
    const auto requester = reader.field(512U);
    const auto seat = reader.field(512U);
    if (!key || !generation || !requester || !seat || !reader.end() || !nonzero(*route) ||
        !nonzero(*scope) || !nonzero(*inbox) || !nonzero(*relay) || *generation == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxRelayDiscovery{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .inbox_nonce = {.value = *inbox},
        .relay_nonce = {.value = *relay},
        .selected_key = {.value = *key},
        .common_generation = *generation,
        .requester_broker = {.pinned_key = *requester},
        .seat_broker = {.pinned_key = *seat},
    };
}
auto encode_inbox_claim_submission(const InboxClaimSubmission &value) -> Result<Bytes> {
    if (value.claim_record.empty() || value.claim_record.size() > maximum_sic_record ||
        !canonical_sic_record(value.claim_record) || value.signature.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pics};
    if (!writer.field(value.claim_record) || !writer.field(value.signature)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_claim_submission(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxClaimSubmission> {
    if (!valid_frame(frame, pics, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pics.size())};
    const auto record = reader.field(maximum_sic_record);
    const auto signature = reader.field();
    if (!record || !signature || !reader.end() || !canonical_sic_record(*record)) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxClaimSubmission{.claim_record = *record, .signature = *signature};
}
auto encode_inbox_registration_verification(const InboxRegistrationVerification &value)
    -> Result<Bytes> {
    if (!nonzero(value.route_id.value) || !nonzero(value.scope_id.value) ||
        !nonzero(value.inbox_nonce.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{picv};
    if (!writer.bytes(value.route_id.value) || !writer.bytes(value.scope_id.value) ||
        !writer.bytes(value.inbox_nonce.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_registration_verification(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationVerification> {
    if (!valid_frame(frame, picv, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(picv.size())};
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    if (!route || !scope || !inbox || !reader.end() || !nonzero(*route) || !nonzero(*scope) ||
        !nonzero(*inbox)) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxRegistrationVerification{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .inbox_nonce = {.value = *inbox},
    };
}
auto encode_inbox_registration_verification_reply(const InboxRegistrationVerificationReply &reply)
    -> Result<Bytes> {
    Writer writer{picv};
    if (const auto *refusal_value = std::get_if<InteractiveCommandWireRefusal>(&reply)) {
        if (!refusal(writer, *refusal_value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto &value = std::get<InboxRegistrationVerification>(reply);
    if (!nonzero(value.route_id.value) || !nonzero(value.scope_id.value) ||
        !nonzero(value.inbox_nonce.value) || !writer.byte(std::byte{0}) ||
        !writer.bytes(value.route_id.value) || !writer.bytes(value.scope_id.value) ||
        !writer.bytes(value.inbox_nonce.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_inbox_registration_verification_reply(ByteView frame,
                                                  const BrokerPacketMetadata &metadata)
    -> Result<InboxRegistrationVerificationReply> {
    if (!valid_frame(frame, picv, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(picv.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto decoded = decode_refusal(reader);
        return decoded
                   ? Result<InboxRegistrationVerificationReply>{InboxRegistrationVerificationReply{
                         *decoded}}
                   : Result<InboxRegistrationVerificationReply>{std::unexpected{decoded.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    if (!route || !scope || !inbox || !reader.end() || !nonzero(*route) || !nonzero(*scope) ||
        !nonzero(*inbox)) {
        return std::unexpected{Error::invalid_input};
    }
    return InboxRegistrationVerification{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .inbox_nonce = {.value = *inbox},
    };
}
auto encode_queue_interactive_command_request(const QueueInteractiveCommandRequest &value)
    -> Result<Bytes> {
    if (!nonzero(value.route_id.value) || value.canonical_invocation.empty() ||
        value.canonical_invocation.size() > maximum_queue_invocation ||
        !canonical_invocation_record(value.canonical_invocation) || !valid_mode(value.mode)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pirq};
    if (!writer.bytes(value.route_id.value) || !writer.field(value.canonical_invocation) ||
        !writer.byte(static_cast<std::byte>(value.mode))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_queue_interactive_command_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<QueueInteractiveCommandRequest> {
    if (!valid_frame(frame, pirq, metadata, 2U)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pirq.size())};
    const auto route = reader.fixed<16U>();
    const auto invocation = reader.field(maximum_queue_invocation);
    const auto mode = reader.fixed<1U>();
    if (!route || !invocation || !mode || !reader.end() || !nonzero(*route) ||
        !canonical_invocation_record(*invocation)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto parsed = static_cast<QueuedCommandMode>(std::to_integer<std::uint8_t>((*mode)[0]));
    if (!valid_mode(parsed)) {
        return std::unexpected{Error::invalid_input};
    }
    return QueueInteractiveCommandRequest{
        .route_id = {.value = *route},
        .canonical_invocation = *invocation,
        .mode = parsed,
    };
}
auto encode_queue_interactive_command_reply(const QueueInteractiveCommandReply &reply)
    -> Result<Bytes> {
    Writer writer{pira};
    if (const auto *refusal_value = std::get_if<InteractiveCommandWireRefusal>(&reply)) {
        if (!refusal(writer, *refusal_value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto &value = std::get<QueueInteractiveCommandReceipt>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.ticket.value) ||
        !nonzero(value.route_id.value) || !nonzero(value.invocation_digest.value) ||
        !valid_mode(value.mode) || !writer.byte(std::byte{0}) ||
        !writer.bytes(value.request_id.value) || !writer.bytes(value.ticket.value) ||
        !writer.bytes(value.route_id.value) || !writer.bytes(value.invocation_digest.value) ||
        !writer.byte(static_cast<std::byte>(value.mode))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}
auto decode_queue_interactive_command_reply(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<QueueInteractiveCommandReply> {
    if (!valid_frame(frame, pira, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pira.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto decoded = decode_refusal(reader);
        return decoded
                   ? Result<QueueInteractiveCommandReply>{QueueInteractiveCommandReply{*decoded}}
                   : Result<QueueInteractiveCommandReply>{std::unexpected{decoded.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto route = reader.fixed<16U>();
    const auto digest = reader.fixed<32U>();
    const auto mode = reader.fixed<1U>();
    if (!request || !ticket || !route || !digest || !mode || !reader.end() || !nonzero(*request) ||
        !nonzero(*ticket) || !nonzero(*route) || !nonzero(*digest)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto parsed = static_cast<QueuedCommandMode>(std::to_integer<std::uint8_t>((*mode)[0]));
    if (!valid_mode(parsed)) {
        return std::unexpected{Error::invalid_input};
    }
    return QueueInteractiveCommandReceipt{
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .route_id = {.value = *route},
        .invocation_digest = {.value = *digest},
        .mode = parsed,
    };
}

auto encode_read_queued_interactive_command_request(
    const ReadQueuedInteractiveCommandRequest &value) -> Result<Bytes> {
    if (!nonzero(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pirn};
    return writer.bytes(value.route_id.value)
               ? Result<Bytes>{std::move(writer).release()}
               : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

auto decode_read_queued_interactive_command_request(const ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<ReadQueuedInteractiveCommandRequest> {
    if (!valid_frame(frame, pirn, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pirn.size())};
    const auto route = reader.fixed<16U>();
    if (!route || !reader.end() || !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return ReadQueuedInteractiveCommandRequest{.route_id = {.value = *route}};
}

auto encode_read_queued_interactive_command_reply(const ReadQueuedInteractiveCommandReply &reply)
    -> Result<Bytes> {
    Writer writer{pird};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<QueuedInteractiveCommandDispatch>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.ticket.value) ||
        !nonzero(value.route_id.value) || value.canonical_invocation.empty() ||
        !canonical_invocation_record(value.canonical_invocation) ||
        !nonzero(value.invocation_digest.value) || value.target_broker.pinned_key.empty() ||
        value.target_broker.pinned_key.size() > maximum_key_or_pin ||
        value.recipient_broker.pinned_key.empty() ||
        value.recipient_broker.pinned_key.size() > maximum_key_or_pin || !valid_mode(value.mode) ||
        value.remaining_lifetime <= std::chrono::nanoseconds::zero()) {
        return std::unexpected{Error::invalid_input};
    }
    if (!writer.byte(std::byte{0}) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.ticket.value) || !writer.bytes(value.route_id.value) ||
        !writer.field(value.canonical_invocation) || !writer.bytes(value.invocation_digest.value) ||
        !writer.field(value.target_broker.pinned_key) ||
        !writer.field(value.recipient_broker.pinned_key) ||
        !writer.byte(static_cast<std::byte>(value.mode)) ||
        !writer.u64(static_cast<std::uint64_t>(value.remaining_lifetime.count()))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_read_queued_interactive_command_reply(const ByteView frame,
                                                  const BrokerPacketMetadata &metadata)
    -> Result<ReadQueuedInteractiveCommandReply> {
    if (!valid_frame(frame, pird, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pird.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused
                   ? Result<ReadQueuedInteractiveCommandReply>{*refused}
                   : Result<ReadQueuedInteractiveCommandReply>{std::unexpected{refused.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto route = reader.fixed<16U>();
    const auto invocation = reader.field();
    const auto digest = reader.fixed<32U>();
    const auto target = reader.field(maximum_key_or_pin);
    const auto recipient = reader.field(maximum_key_or_pin);
    const auto mode = reader.fixed<1U>();
    const auto remaining = reader.u64();
    if (!request || !ticket || !route || !invocation || !digest || !target || !recipient || !mode ||
        !remaining || !reader.end() || !nonzero(*request) || !nonzero(*ticket) ||
        !nonzero(*route) || !canonical_invocation_record(*invocation) || !nonzero(*digest) ||
        *remaining > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    const auto parsed = static_cast<QueuedCommandMode>(std::to_integer<std::uint8_t>((*mode)[0]));
    if (!valid_mode(parsed) || *remaining == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    return QueuedInteractiveCommandDispatch{
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .route_id = {.value = *route},
        .canonical_invocation = *invocation,
        .invocation_digest = {.value = *digest},
        .target_broker = {.pinned_key = *target},
        .recipient_broker = {.pinned_key = *recipient},
        .mode = parsed,
        .remaining_lifetime = std::chrono::nanoseconds{static_cast<std::int64_t>(*remaining)},
    };
}

auto encode_cancel_queued_interactive_command_request(
    const CancelQueuedInteractiveCommandRequest &value) -> Result<Bytes> {
    if (!nonzero(value.request_id.value) || !nonzero(value.ticket.value) ||
        !nonzero(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pirc};
    if (!writer.bytes(value.request_id.value) || !writer.bytes(value.ticket.value) ||
        !writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_cancel_queued_interactive_command_request(const ByteView frame,
                                                      const BrokerPacketMetadata &metadata)
    -> Result<CancelQueuedInteractiveCommandRequest> {
    if (!valid_frame(frame, pirc, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pirc.size())};
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto route = reader.fixed<16U>();
    if (!request || !ticket || !route || !reader.end() || !nonzero(*request) || !nonzero(*ticket) ||
        !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return CancelQueuedInteractiveCommandRequest{
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .route_id = {.value = *route},
    };
}

auto encode_cancel_queued_interactive_command_reply(
    const CancelQueuedInteractiveCommandResult &reply) -> Result<Bytes> {
    Writer writer{picc};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<CancelQueuedInteractiveCommandReply>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.route_id.value) ||
        !writer.byte(std::byte{0}) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_cancel_queued_interactive_command_reply(const ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<CancelQueuedInteractiveCommandResult> {
    if (!valid_frame(frame, picc, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(picc.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused
                   ? Result<CancelQueuedInteractiveCommandResult>{*refused}
                   : Result<CancelQueuedInteractiveCommandResult>{std::unexpected{refused.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = reader.fixed<16U>();
    const auto route = reader.fixed<16U>();
    if (!request || !route || !reader.end() || !nonzero(*request) || !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return CancelQueuedInteractiveCommandReply{
        .request_id = {.value = *request},
        .route_id = {.value = *route},
    };
}

auto encode_query_queued_interactive_command_request(
    const QueryQueuedInteractiveCommandRequest &value) -> Result<Bytes> {
    if (!nonzero(value.request_id.value) || !nonzero(value.ticket.value) ||
        !nonzero(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pirw};
    if (!writer.bytes(value.request_id.value) || !writer.bytes(value.ticket.value) ||
        !writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_query_queued_interactive_command_request(const ByteView frame,
                                                     const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandRequest> {
    if (!valid_frame(frame, pirw, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pirw.size())};
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto route = reader.fixed<16U>();
    if (!request || !ticket || !route || !reader.end() || !nonzero(*request) || !nonzero(*ticket) ||
        !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return QueryQueuedInteractiveCommandRequest{
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .route_id = {.value = *route},
    };
}

auto encode_query_queued_interactive_command_reply(const QueryQueuedInteractiveCommandReply &reply)
    -> Result<Bytes> {
    Writer writer{pirx};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<QueuedInteractiveCommandTerminal>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.route_id.value) ||
        !valid_queued_status(value.status) ||
        (queued_status_requires_code(value.status) != value.code.has_value()) ||
        !writer.byte(std::byte{0}) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.route_id.value) || !writer.byte(static_cast<std::byte>(value.status)) ||
        (value.code.has_value() && !writer.byte(static_cast<std::byte>(*value.code)))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_query_queued_interactive_command_reply(const ByteView frame,
                                                   const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandReply> {
    if (!valid_frame(frame, pirx, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pirx.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused
                   ? Result<QueryQueuedInteractiveCommandReply>{*refused}
                   : Result<QueryQueuedInteractiveCommandReply>{std::unexpected{refused.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = reader.fixed<16U>();
    const auto route = reader.fixed<16U>();
    const auto status_byte = reader.fixed<1U>();
    if (!request || !route || !status_byte || !nonzero(*request) || !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto status =
        static_cast<QueuedCommandStatus>(std::to_integer<std::uint8_t>((*status_byte)[0]));
    if (!valid_queued_status(status)) {
        return std::unexpected{Error::invalid_input};
    }
    std::optional<std::uint8_t> code;
    if (queued_status_requires_code(status)) {
        const auto detail = reader.fixed<1U>();
        if (!detail) {
            return std::unexpected{Error::invalid_input};
        }
        code = std::to_integer<std::uint8_t>((*detail)[0]);
    }
    if (!reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    return QueuedInteractiveCommandTerminal{
        .request_id = {.value = *request},
        .route_id = {.value = *route},
        .status = status,
        .code = code,
    };
}

auto encode_query_queued_interactive_readiness_request(
    const QueryQueuedInteractiveCommandRequest &value) -> Result<Bytes> {
    if (!nonzero(value.request_id.value) || !nonzero(value.ticket.value) ||
        !nonzero(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pirt};
    if (!writer.bytes(value.request_id.value) || !writer.bytes(value.ticket.value) ||
        !writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_query_queued_interactive_readiness_request(const ByteView frame,
                                                       const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandRequest> {
    if (!valid_frame(frame, pirt, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pirt.size())};
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto route = reader.fixed<16U>();
    if (!request || !ticket || !route || !reader.end() || !nonzero(*request) || !nonzero(*ticket) ||
        !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return QueryQueuedInteractiveCommandRequest{
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .route_id = {.value = *route},
    };
}

auto encode_query_queued_interactive_readiness_reply(
    const QueryQueuedInteractiveReadinessReply &reply) -> Result<Bytes> {
    Writer writer{piry};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<QueuedInteractiveCommandReadiness>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.route_id.value) ||
        value.remaining_lifetime <= std::chrono::nanoseconds::zero() ||
        value.phase > QueuedInteractiveReadinessPhase::turn_confirmed ||
        !writer.byte(std::byte{0}) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.route_id.value) || !writer.byte(static_cast<std::byte>(value.phase)) ||
        !writer.u64(static_cast<std::uint64_t>(value.remaining_lifetime.count()))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_query_queued_interactive_readiness_reply(const ByteView frame,
                                                     const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveReadinessReply> {
    if (!valid_frame(frame, piry, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(piry.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused
                   ? Result<QueryQueuedInteractiveReadinessReply>{*refused}
                   : Result<QueryQueuedInteractiveReadinessReply>{std::unexpected{refused.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = reader.fixed<16U>();
    const auto route = reader.fixed<16U>();
    const auto phase = reader.fixed<1U>();
    const auto remaining = reader.u64();
    const auto decoded_phase = phase ? static_cast<QueuedInteractiveReadinessPhase>(
                                           std::to_integer<std::uint8_t>((*phase)[0]))
                                     : QueuedInteractiveReadinessPhase::waiting;
    if (!request || !route || !phase || !remaining || !reader.end() || !nonzero(*request) ||
        !nonzero(*route) || *remaining == 0U ||
        decoded_phase > QueuedInteractiveReadinessPhase::turn_confirmed ||
        *remaining > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    return QueuedInteractiveCommandReadiness{
        .request_id = {.value = *request},
        .route_id = {.value = *route},
        .phase = decoded_phase,
        .remaining_lifetime = std::chrono::nanoseconds{static_cast<std::int64_t>(*remaining)},
    };
}

auto encode_confirm_queued_interactive_turn_request(
    const QueryQueuedInteractiveCommandRequest &value) -> Result<Bytes> {
    if (!nonzero(value.request_id.value) || !nonzero(value.ticket.value) ||
        !nonzero(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pita};
    if (!writer.bytes(value.request_id.value) || !writer.bytes(value.ticket.value) ||
        !writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_confirm_queued_interactive_turn_request(const ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<QueryQueuedInteractiveCommandRequest> {
    if (!valid_frame(frame, pita, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pita.size())};
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto route = reader.fixed<16U>();
    if (!request || !ticket || !route || !reader.end() || !nonzero(*request) || !nonzero(*ticket) ||
        !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return QueryQueuedInteractiveCommandRequest{
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .route_id = {.value = *route},
    };
}

auto encode_confirm_queued_interactive_turn_reply(
    const std::variant<CancelQueuedInteractiveCommandReply, InteractiveCommandWireRefusal> &reply)
    -> Result<Bytes> {
    Writer writer{pity};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<CancelQueuedInteractiveCommandReply>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.route_id.value) ||
        !writer.byte(std::byte{0}) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_confirm_queued_interactive_turn_reply(const ByteView frame,
                                                  const BrokerPacketMetadata &metadata)
    -> Result<std::variant<CancelQueuedInteractiveCommandReply, InteractiveCommandWireRefusal>> {
    if (!valid_frame(frame, pity, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pity.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused ? Result<std::variant<CancelQueuedInteractiveCommandReply,
                                             InteractiveCommandWireRefusal>>{*refused}
                       : Result<std::variant<CancelQueuedInteractiveCommandReply,
                                             InteractiveCommandWireRefusal>>{
                             std::unexpected{refused.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = reader.fixed<16U>();
    const auto route = reader.fixed<16U>();
    if (!request || !route || !reader.end() || !nonzero(*request) || !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return CancelQueuedInteractiveCommandReply{
        .request_id = {.value = *request},
        .route_id = {.value = *route},
    };
}

auto encode_queued_origin_proof_request(const QueuedOriginProofRequest &value) -> Result<Bytes> {
    if (!nonzero(value.route_id.value) || !nonzero(value.request_id.value) ||
        !nonzero(value.ticket.value) || !valid_origin_notice(value.notice) ||
        value.notice.route_id.value != value.route_id.value ||
        value.notice.request_id.value != value.request_id.value) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{piro};
    if (!writer.bytes(value.route_id.value) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.ticket.value) || !writer.bytes(value.notice.target_nonce.value) ||
        !writer.field(value.notice.target_boot_identity.value) ||
        !writer.u64(value.notice.target_policy_generation) ||
        !writer.bytes(value.notice.invocation_digest.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_queued_origin_proof_request(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<QueuedOriginProofRequest> {
    if (!valid_frame(frame, piro, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(piro.size())};
    const auto route = reader.fixed<16U>();
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    const auto nonce = reader.fixed<32U>();
    const auto boot = reader.field(32U);
    const auto generation = reader.u64();
    const auto digest = reader.fixed<32U>();
    if (!route || !request || !ticket || !nonce || !boot || !generation || !digest ||
        !reader.end() || !nonzero(*route) || !nonzero(*request) || !nonzero(*ticket) ||
        !nonzero(*nonce) || boot->size() != 32U || *generation == 0U || !nonzero(*digest)) {
        return std::unexpected{Error::invalid_input};
    }
    return QueuedOriginProofRequest{
        .route_id = {.value = *route},
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .notice =
            {
                .request_id = {.value = *request},
                .route_id = {.value = *route},
                .target_nonce = {.value = *nonce},
                .target_boot_identity = {.value = *boot},
                .target_policy_generation = *generation,
                .invocation_digest = {.value = Bytes{digest->begin(), digest->end()}},
            },
    };
}

auto encode_queued_origin_proof_reply(const QueuedOriginProofReply &reply) -> Result<Bytes> {
    Writer writer{pios};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<QueuedOriginProofSuccess>(reply);
    if (!canonical_queued_origin_success(value) || value.record.size() > maximum_origin_record ||
        !writer.byte(std::byte{0}) || !writer.field(value.record) ||
        !writer.field(value.signature) || !writer.field(value.requester_broker.pinned_key)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_queued_origin_proof_reply(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<QueuedOriginProofReply> {
    if (!valid_frame(frame, pios, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pios.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused ? Result<QueuedOriginProofReply>{*refused}
                       : Result<QueuedOriginProofReply>{std::unexpected{refused.error()}};
    }
    if ((*tag)[0] != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record = reader.field(maximum_origin_record);
    const auto signature = reader.field();
    const auto requester = reader.field(maximum_key_or_pin);
    if (!record || !signature || !requester || !reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto attestation = decode_origin_attestation_record(*record, *signature);
    if (!attestation) {
        return std::unexpected{attestation.error()};
    }
    QueuedOriginProofSuccess success{
        .attestation = *attestation,
        .record = *record,
        .signature = *signature,
        .requester_broker = {.pinned_key = *requester},
    };
    return canonical_queued_origin_success(success)
               ? Result<QueuedOriginProofReply>{std::move(success)}
               : Result<QueuedOriginProofReply>{std::unexpected{Error::invalid_input}};
}

auto is_direct_queued_prepare_bind_request(const ByteView frame) -> bool {
    return starts(frame, pipb);
}

auto encode_direct_queued_prepare_bind_request(const DirectQueuedPrepareBindRequest &value)
    -> Result<Bytes> {
    const auto tuple = encode_target_prepare_success_tuple(value.challenge);
    if (!nonzero(value.route_id.value) || !nonzero(value.request_id.value) ||
        !nonzero(value.ticket.value) || !tuple.has_value() ||
        value.challenge.challenge.route_id.value != value.route_id.value ||
        value.challenge.challenge.request_id.value != value.request_id.value) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{pipb};
    if (!writer.bytes(value.route_id.value) || !writer.bytes(value.request_id.value) ||
        !writer.bytes(value.ticket.value) || !writer.bytes(*tuple)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_direct_queued_prepare_bind_request(const ByteView frame,
                                               const BrokerPacketMetadata &metadata)
    -> Result<DirectQueuedPrepareBindRequest> {
    if (!valid_frame(frame, pipb, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pipb.size())};
    const auto route = reader.fixed<16U>();
    const auto request = reader.fixed<16U>();
    const auto ticket = reader.fixed<32U>();
    auto challenge = route.has_value() && request.has_value() && ticket.has_value()
                         ? decode_target_prepare_success_tuple(reader.remaining())
                         : Result<SignedChallengeV2>{std::unexpected{Error::invalid_input}};
    if (!route.has_value() || !request.has_value() || !ticket.has_value() ||
        !challenge.has_value() || !nonzero(*route) || !nonzero(*request) || !nonzero(*ticket) ||
        challenge->challenge.route_id.value != *route ||
        challenge->challenge.request_id.value != *request) {
        return std::unexpected{Error::invalid_input};
    }
    return DirectQueuedPrepareBindRequest{
        .route_id = {.value = *route},
        .request_id = {.value = *request},
        .ticket = {.value = *ticket},
        .challenge = std::move(*challenge),
    };
}

auto encode_direct_queued_prepare_bind_reply(const DirectQueuedPrepareBindReply &reply)
    -> Result<Bytes> {
    Writer writer{pipv};
    if (const auto *const refused = std::get_if<InteractiveCommandWireRefusal>(&reply);
        refused != nullptr) {
        return refusal(writer, *refused) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    const auto &value = std::get<DirectQueuedPrepareBindSuccess>(reply);
    if (!nonzero(value.request_id.value) || !nonzero(value.route_id.value) ||
        !nonzero(value.target_nonce.value) || !nonzero(value.challenge_digest.value) ||
        value.challenge_digest.value.size() != 32U || !writer.byte(std::byte{0}) ||
        !writer.bytes(value.request_id.value) || !writer.bytes(value.route_id.value) ||
        !writer.bytes(value.target_nonce.value) || !writer.bytes(value.challenge_digest.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_direct_queued_prepare_bind_reply(const ByteView frame,
                                             const BrokerPacketMetadata &metadata)
    -> Result<DirectQueuedPrepareBindReply> {
    if (!valid_frame(frame, pipv, metadata)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(pipv.size())};
    const auto tag = reader.fixed<1U>();
    if (!tag) {
        return std::unexpected{Error::invalid_input};
    }
    if ((*tag)[0] == std::byte{1}) {
        const auto refused = decode_refusal(reader);
        return refused ? Result<DirectQueuedPrepareBindReply>{*refused}
                       : Result<DirectQueuedPrepareBindReply>{std::unexpected{refused.error()}};
    }
    const auto request =
        (*tag)[0] == std::byte{0}
            ? reader.fixed<16U>()
            : Result<std::array<std::byte, 16>>{std::unexpected{Error::invalid_input}};
    const auto route = request.has_value()
                           ? reader.fixed<16U>()
                           : Result<std::array<std::byte, 16>>{std::unexpected{request.error()}};
    const auto nonce = route.has_value()
                           ? reader.fixed<32U>()
                           : Result<std::array<std::byte, 32>>{std::unexpected{route.error()}};
    const auto digest = nonce.has_value()
                            ? reader.fixed<32U>()
                            : Result<std::array<std::byte, 32>>{std::unexpected{nonce.error()}};
    if (!request.has_value() || !route.has_value() || !nonce.has_value() || !digest.has_value() ||
        !reader.end() || !nonzero(*request) || !nonzero(*route) || !nonzero(*nonce) ||
        !nonzero(*digest)) {
        return std::unexpected{Error::invalid_input};
    }
    return DirectQueuedPrepareBindSuccess{
        .request_id = {.value = *request},
        .route_id = {.value = *route},
        .target_nonce = {.value = *nonce},
        .challenge_digest = {.value = Bytes{digest->begin(), digest->end()}},
    };
}

} // namespace omarchy::privilege

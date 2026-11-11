#include "seat_inbox_signing_wire.hpp"
#include "interactive_command_wire.hpp"
#include "seat_inbox_issuer.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {
constexpr std::array<std::byte, 5U> query_magic{
    std::byte{'S'}, std::byte{'I'}, std::byte{'S'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> answer_magic{
    std::byte{'S'}, std::byte{'I'}, std::byte{'S'}, std::byte{'A'}, std::byte{1},
};
constexpr std::size_t maximum_field{512U};
[[nodiscard]] auto nonzero(const auto &value) noexcept -> bool {
    return std::ranges::any_of(value, [](std::byte byte) { return byte != std::byte{}; });
}
[[nodiscard]] auto valid(const InboxRelayDiscovery &value) noexcept -> bool {
    return nonzero(value.route_id.value) && nonzero(value.scope_id.value) &&
           nonzero(value.inbox_nonce.value) && nonzero(value.relay_nonce.value) &&
           !value.selected_key.value.empty() && value.selected_key.value.size() <= maximum_field &&
           value.common_generation != 0U && !value.requester_broker.pinned_key.empty() &&
           value.requester_broker.pinned_key.size() <= maximum_field &&
           !value.seat_broker.pinned_key.empty() &&
           value.seat_broker.pinned_key.size() <= maximum_field;
}
class Writer final {
  public:
    explicit Writer(ByteView magic) { out_.insert(out_.end(), magic.begin(), magic.end()); }
    [[nodiscard]] auto byte(std::byte value) -> bool {
        out_.push_back(value);
        return out_.size() <= Limits::maximum_frame_bytes;
    }
    [[nodiscard]] auto fixed(ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - out_.size()) {
            return false;
        }
        out_.insert(out_.end(), value.begin(), value.end());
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
    [[nodiscard]] auto field(ByteView value) -> bool {
        return !value.empty() && value.size() <= maximum_field &&
               u32(static_cast<std::uint32_t>(value.size())) && fixed(value);
    }
    [[nodiscard]] auto take() -> Bytes { return std::move(out_); }

  private:
    Bytes out_;
};
class Reader final {
  public:
    explicit Reader(ByteView in) : in_{in} {}
    [[nodiscard]] auto fixed(std::size_t size) -> Result<ByteView> {
        if (size > in_.size() - at_) {
            return std::unexpected{Error::invalid_input};
        }
        const auto result = in_.subspan(at_, size);
        at_ += size;
        return result;
    }
    [[nodiscard]] auto byte() -> Result<std::byte> {
        const auto value = fixed(1U);
        return value ? Result<std::byte>{value->front()}
                     : Result<std::byte>{std::unexpected{value.error()}};
    }
    [[nodiscard]] auto u16() -> Result<std::uint16_t> {
        const auto value = fixed(2U);
        if (!value) {
            return std::unexpected{value.error()};
        }
        return static_cast<std::uint16_t>((std::to_integer<unsigned int>((*value)[0]) << 8U) |
                                          std::to_integer<unsigned int>((*value)[1]));
    }
    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        const auto value = fixed(4U);
        if (!value) {
            return std::unexpected{value.error()};
        }
        std::uint32_t r{};
        for (auto const b : *value) {
            r = (r << 8U) | std::to_integer<std::uint32_t>(b);
        }
        return r;
    }
    [[nodiscard]] auto u64() -> Result<std::uint64_t> {
        const auto value = fixed(8U);
        if (!value) {
            return std::unexpected{value.error()};
        }
        std::uint64_t r{};
        for (auto const b : *value) {
            r = (r << 8U) | std::to_integer<std::uint64_t>(b);
        }
        return r;
    }
    [[nodiscard]] auto field() -> Result<Bytes> {
        const auto length = u32();
        if (!length || *length == 0U || *length > maximum_field) {
            return std::unexpected{Error::invalid_input};
        }
        const auto value = fixed(*length);
        return value ? Result<Bytes>{Bytes(value->begin(), value->end())}
                     : Result<Bytes>{std::unexpected{value.error()}};
    }
    [[nodiscard]] auto done() const noexcept -> bool { return at_ == in_.size(); }

  private:
    ByteView in_;
    std::size_t at_{};
};
[[nodiscard]] auto response_error(std::byte value) -> Result<Error> {
    const auto error = static_cast<Error>(std::to_integer<std::uint8_t>(value));
    return error == Error::invalid_input || error == Error::unsupported_operation ||
                   error == Error::denied || error == Error::expired || error == Error::cancelled ||
                   error == Error::unavailable || error == Error::unknown_execution_outcome
               ? Result<Error>{error}
               : Result<Error>{std::unexpected{Error::invalid_input}};
}
} // namespace
auto encode_seat_inbox_sign_request(const SeatInboxSignRequest &request) -> Result<Bytes> {
    const auto &v = request.discovery;
    if (!valid(v) || v.selected_key.value.size() > std::numeric_limits<std::uint16_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer w{query_magic};
    if (!w.fixed(v.route_id.value) || !w.fixed(v.scope_id.value) || !w.fixed(v.inbox_nonce.value) ||
        !w.fixed(v.relay_nonce.value) ||
        !w.u16(static_cast<std::uint16_t>(v.selected_key.value.size())) ||
        !w.fixed(v.selected_key.value) || !w.u64(v.common_generation) ||
        !w.field(v.requester_broker.pinned_key) || !w.field(v.seat_broker.pinned_key)) {
        return std::unexpected{Error::invalid_input};
    }
    return w.take();
}
auto decode_seat_inbox_sign_request(ByteView frame, const SeatInboxSigningPacketMetadata &meta)
    -> Result<SeatInboxSignRequest> {
    if (meta.received_file_descriptors != 0U || meta.packet_truncated || meta.control_truncated ||
        frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader r{frame};
    const auto magic = r.fixed(query_magic.size());
    const auto route = r.fixed(16U);
    const auto scope = r.fixed(16U);
    const auto inbox = r.fixed(32U);
    const auto relay = r.fixed(32U);
    const auto size = r.u16();
    if (!magic || !std::ranges::equal(*magic, query_magic) || !route || !scope || !inbox ||
        !relay || !size || *size == 0U || *size > maximum_field) {
        return std::unexpected{Error::invalid_input};
    }
    const auto key = r.fixed(*size);
    const auto generation = r.u64();
    const auto requester = r.field();
    const auto seat = r.field();
    if (!key || !generation || !requester || !seat || !r.done()) {
        return std::unexpected{Error::invalid_input};
    }
    InboxRelayDiscovery v{};
    v.selected_key.value.assign(key->begin(), key->end());
    v.common_generation = *generation;
    v.requester_broker.pinned_key = *requester;
    v.seat_broker.pinned_key = *seat;
    std::ranges::copy(*route, v.route_id.value.begin());
    std::ranges::copy(*scope, v.scope_id.value.begin());
    std::ranges::copy(*inbox, v.inbox_nonce.value.begin());
    std::ranges::copy(*relay, v.relay_nonce.value.begin());
    return valid(v) ? Result<SeatInboxSignRequest>{SeatInboxSignRequest{.discovery = std::move(v)}}
                    : Result<SeatInboxSignRequest>{std::unexpected{Error::invalid_input}};
}
auto encode_seat_inbox_sign_response(
    const std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal> &response) -> Result<Bytes> {
    Writer w{answer_magic};
    if (const auto *ok = std::get_if<SeatInboxSignSuccess>(&response)) {
        if (ok->claim_record.empty() || ok->claim_record.size() > 4096U || ok->signature.empty() ||
            !w.byte(std::byte{}) || !w.u32(static_cast<std::uint32_t>(ok->claim_record.size())) ||
            !w.fixed(ok->claim_record) ||
            !w.u32(static_cast<std::uint32_t>(ok->signature.size())) || !w.fixed(ok->signature)) {
            return std::unexpected{Error::invalid_input};
        }
        return w.take();
    }
    const auto &no = std::get<SeatInboxSignRefusal>(response);
    if (!w.byte(std::byte{1}) || !w.byte(static_cast<std::byte>(no.error))) {
        return std::unexpected{Error::invalid_input};
    }
    return w.take();
}
auto decode_seat_inbox_sign_response(ByteView frame, const SeatInboxSigningPacketMetadata &meta)
    -> Result<std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal>> {
    if (meta.received_file_descriptors != 0U || meta.packet_truncated || meta.control_truncated ||
        frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader r{frame};
    const auto magic = r.fixed(answer_magic.size());
    const auto tag = r.byte();
    if (!magic || !std::ranges::equal(*magic, answer_magic) || !tag) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == std::byte{1}) {
        const auto error = r.byte();
        const auto decoded =
            error ? response_error(*error) : Result<Error>{std::unexpected{Error::invalid_input}};
        return decoded && r.done()
                   ? Result<std::variant<SeatInboxSignSuccess,
                                         SeatInboxSignRefusal>>{SeatInboxSignRefusal{
                         .error = *decoded,
                     }}
                   : Result<std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal>>{
                         std::unexpected{Error::invalid_input}};
    }
    if (*tag != std::byte{}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record_size = r.u32();
    if (!record_size || *record_size == 0U || *record_size > 4096U) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record = r.fixed(*record_size);
    const auto signature_size = r.u32();
    if (!record || !signature_size || *signature_size == 0U ||
        *signature_size > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    const auto signature = r.fixed(*signature_size);
    if (!signature || !r.done()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatInboxSignSuccess{
        .claim_record = Bytes(record->begin(), record->end()),
        .signature = Bytes(signature->begin(), signature->end()),
    };
}
} // namespace omarchy::privilege

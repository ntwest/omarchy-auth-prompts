#include "seat_inbox_controller.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> magic{
    std::byte{'S'}, std::byte{'I'}, std::byte{'C'}, std::byte{1}, std::byte{0xBB},
};
constexpr std::size_t maximum_field_bytes{512U};
constexpr UserId controller_uid{1'000U};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte value) { return value != std::byte{}; });
}

class Writer final {
  public:
    [[nodiscard]] auto byte(const std::byte value) -> bool {
        if (bytes_.size() == 4'096U) {
            return false;
        }
        bytes_.push_back(value);
        return true;
    }
    [[nodiscard]] auto u16(const std::uint16_t value) -> bool {
        return byte(static_cast<std::byte>(value >> 8U)) && byte(static_cast<std::byte>(value));
    }
    [[nodiscard]] auto u32(const std::uint32_t value) -> bool {
        for (int shift{24}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned>(shift)))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto u64(const std::uint64_t value) -> bool {
        for (int shift{56}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned>(shift)))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto bytes(const ByteView value) -> bool {
        if (value.size() > 4'096U - bytes_.size()) {
            return false;
        }
        bytes_.insert(bytes_.end(), value.begin(), value.end());
        return true;
    }
    [[nodiscard]] auto field(const ByteView value, const std::size_t maximum) -> bool {
        return !value.empty() && value.size() <= maximum &&
               value.size() <= std::numeric_limits<std::uint32_t>::max() &&
               u32(static_cast<std::uint32_t>(value.size())) && bytes(value);
    }
    [[nodiscard]] auto release() && -> Bytes { return std::move(bytes_); }

  private:
    Bytes bytes_;
};

class Reader final {
  public:
    explicit Reader(const ByteView input) : input_{input} {}
    [[nodiscard]] auto end() const noexcept -> bool { return position_ == input_.size(); }
    template <std::size_t Size> [[nodiscard]] auto fixed() -> Result<std::array<std::byte, Size>> {
        if (Size > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, Size> value{};
        std::ranges::copy(input_.subspan(position_, Size), value.begin());
        position_ += Size;
        return value;
    }
    [[nodiscard]] auto u16() -> Result<std::uint16_t> {
        const auto value = fixed<2U>();
        if (!value) {
            return std::unexpected{value.error()};
        }
        const auto upper = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(std::to_integer<std::uint16_t>((*value)[0])) << 8U);
        return static_cast<std::uint16_t>(upper | std::to_integer<std::uint16_t>((*value)[1]));
    }
    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        const auto value = fixed<4U>();
        if (!value) {
            return std::unexpected{value.error()};
        }
        std::uint32_t result{};
        for (const auto byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint32_t>(byte);
        }
        return result;
    }
    [[nodiscard]] auto u64() -> Result<std::uint64_t> {
        const auto value = fixed<8U>();
        if (!value) {
            return std::unexpected{value.error()};
        }
        std::uint64_t result{};
        for (const auto byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint64_t>(byte);
        }
        return result;
    }
    [[nodiscard]] auto bytes(const std::size_t length) -> Result<Bytes> {
        if (length > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        Bytes result(input_.begin() + static_cast<std::ptrdiff_t>(position_),
                     input_.begin() + static_cast<std::ptrdiff_t>(position_ + length));
        position_ += length;
        return result;
    }
    [[nodiscard]] auto field(const std::size_t maximum) -> Result<Bytes> {
        const auto length = u32();
        if (!length || *length == 0U || *length > maximum || *length > input_.size() - position_) {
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

[[nodiscard]] auto valid(const SeatInboxControllerClaim &claim) noexcept -> bool {
    return nonzero(claim.route_id.value) && nonzero(claim.scope_id.value) &&
           nonzero(claim.inbox_nonce.value) && nonzero(claim.relay_nonce.value) &&
           !claim.selected_key.value.empty() &&
           claim.selected_key.value.size() <= maximum_field_bytes &&
           claim.common_generation != 0U && !claim.requester_broker.pinned_key.empty() &&
           claim.requester_broker.pinned_key.size() <= maximum_field_bytes &&
           !claim.seat_broker.pinned_key.empty() &&
           claim.seat_broker.pinned_key.size() <= maximum_field_bytes &&
           claim.controller.uid == controller_uid && claim.controller.pid > 0 &&
           claim.controller.start_identity != 0U && nonzero(claim.controller_executable_sha256);
}

} // namespace

auto encode_seat_inbox_controller_claim(const SeatInboxControllerClaim &claim) -> Result<Bytes> {
    if (!valid(claim)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(magic) || !writer.bytes(claim.route_id.value) ||
        !writer.bytes(claim.scope_id.value) || !writer.bytes(claim.inbox_nonce.value) ||
        !writer.bytes(claim.relay_nonce.value) ||
        claim.selected_key.value.size() > std::numeric_limits<std::uint16_t>::max() ||
        !writer.u16(static_cast<std::uint16_t>(claim.selected_key.value.size())) ||
        !writer.bytes(claim.selected_key.value) || !writer.u64(claim.common_generation) ||
        !writer.field(claim.requester_broker.pinned_key, maximum_field_bytes) ||
        !writer.field(claim.seat_broker.pinned_key, maximum_field_bytes) ||
        !writer.u32(claim.controller.uid) ||
        !writer.u32(static_cast<std::uint32_t>(claim.controller.pid)) ||
        !writer.u64(claim.controller.start_identity) ||
        !writer.bytes(claim.controller_executable_sha256)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_inbox_controller_claim(const ByteView record) -> Result<SeatInboxControllerClaim> {
    if (record.size() > 4'096U) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record};
    const auto prefix = reader.fixed<5U>();
    if (!prefix || *prefix != magic) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.fixed<16U>();
    const auto scope = reader.fixed<16U>();
    const auto inbox = reader.fixed<32U>();
    const auto relay = reader.fixed<32U>();
    const auto key_size = reader.u16();
    if (!route || !scope || !inbox || !relay || !key_size || *key_size == 0U ||
        *key_size > maximum_field_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    const auto selected = reader.bytes(*key_size);
    if (!selected) {
        return std::unexpected{Error::invalid_input};
    }
    const auto generation = reader.u64();
    const auto requester = reader.field(maximum_field_bytes);
    const auto seat = reader.field(maximum_field_bytes);
    const auto uid = reader.u32();
    const auto pid = reader.u32();
    const auto start = reader.u64();
    const auto executable = reader.fixed<32U>();
    if (!generation || !requester || !seat || !uid || !pid || !start || !executable ||
        !reader.end() || *pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    SeatInboxControllerClaim claim{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .inbox_nonce = {.value = *inbox},
        .relay_nonce = {.value = *relay},
        .selected_key = {.value = *selected},
        .common_generation = *generation,
        .requester_broker = {.pinned_key = *requester},
        .seat_broker = {.pinned_key = *seat},
        .controller = {.uid = *uid, .pid = static_cast<ProcessId>(*pid), .start_identity = *start},
        .controller_executable_sha256 = *executable,
    };
    return valid(claim) ? Result<SeatInboxControllerClaim>{std::move(claim)}
                        : Result<SeatInboxControllerClaim>{std::unexpected{Error::invalid_input}};
}

auto SeatInboxControllerRole::create(SeatInboxControllerClaim claim,
                                     const SeatInboxControllerAdmissionGate &gate)
    -> Result<std::unique_ptr<SeatInboxControllerRole>> {
    if (!valid(claim)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto authorized = gate.authorize(claim);
    if (!authorized.has_value()) {
        return std::unexpected{authorized.error()};
    }
    return std::make_unique<SeatInboxControllerRole>(std::move(claim), ConstructionToken{});
}

} // namespace omarchy::privilege

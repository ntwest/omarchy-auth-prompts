#include "seat_controller_role.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> magic{
    std::byte{'S'}, std::byte{'R'}, std::byte{'C'}, std::byte{1}, std::byte{0xBC},
};
constexpr std::size_t maximum_record_bytes{4'096U};
constexpr std::size_t maximum_field_bytes{512U};
constexpr UserId controller_uid{1'000U};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto nonzero(const ByteView value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

class Writer final {
  public:
    [[nodiscard]] auto byte(const std::byte value) -> bool {
        if (bytes_.size() == maximum_record_bytes) {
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
        if (value.size() > maximum_record_bytes - bytes_.size()) {
            return false;
        }
        bytes_.insert(bytes_.end(), value.begin(), value.end());
        return true;
    }
    [[nodiscard]] auto field(const ByteView value) -> bool {
        return !value.empty() && value.size() <= maximum_field_bytes &&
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
        const auto high = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(std::to_integer<std::uint16_t>((*value)[0])) << 8U);
        return static_cast<std::uint16_t>(high | std::to_integer<std::uint16_t>((*value)[1]));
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
        Bytes value(input_.begin() + static_cast<std::ptrdiff_t>(position_),
                    input_.begin() + static_cast<std::ptrdiff_t>(position_ + length));
        position_ += length;
        return value;
    }
    [[nodiscard]] auto field() -> Result<Bytes> {
        const auto length = u32();
        if (!length || *length == 0U || *length > maximum_field_bytes ||
            *length > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        return bytes(*length);
    }

  private:
    ByteView input_;
    std::size_t position_{};
};

[[nodiscard]] auto ticket_required(const SeatControllerRoleSubpurpose subpurpose) noexcept -> bool {
    return subpurpose != SeatControllerRoleSubpurpose::target_output_attach;
}

[[nodiscard]] auto valid_subpurpose(const SeatControllerRoleSubpurpose subpurpose) noexcept
    -> bool {
    return subpurpose == SeatControllerRoleSubpurpose::requester_proof ||
           subpurpose == SeatControllerRoleSubpurpose::target_output_attach ||
           subpurpose == SeatControllerRoleSubpurpose::requester_output_attach;
}

[[nodiscard]] auto valid(const SeatControllerRoleGrant &grant) noexcept -> bool {
    return valid_subpurpose(grant.subpurpose) && nonzero(grant.route_id.value) &&
           !grant.selected_key.value.empty() &&
           grant.selected_key.value.size() <= maximum_field_bytes &&
           grant.common_generation != 0U && !grant.seat_broker.pinned_key.empty() &&
           grant.seat_broker.pinned_key.size() <= maximum_field_bytes &&
           !grant.requester_broker.pinned_key.empty() &&
           grant.requester_broker.pinned_key.size() <= maximum_field_bytes &&
           !grant.target_broker.pinned_key.empty() &&
           grant.target_broker.pinned_key.size() <= maximum_field_bytes &&
           grant.controller.uid == controller_uid && grant.controller.pid > 0 &&
           grant.controller.start_identity != 0U && nonzero(grant.controller_executable_sha256) &&
           nonzero(grant.grant_nonce.value) && nonzero(grant.request_id.value) &&
           grant.invocation_digest.value.size() == 32U && nonzero(grant.invocation_digest.value) &&
           (ticket_required(grant.subpurpose) == grant.ticket.has_value()) &&
           (!grant.ticket.has_value() || nonzero(grant.ticket->value));
}

} // namespace

auto encode_seat_controller_role_grant(const SeatControllerRoleGrant &grant) -> Result<Bytes> {
    if (!valid(grant) ||
        grant.selected_key.value.size() > std::numeric_limits<std::uint16_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.bytes(magic) || !writer.byte(static_cast<std::byte>(grant.subpurpose)) ||
        !writer.bytes(grant.route_id.value) ||
        !writer.u16(static_cast<std::uint16_t>(grant.selected_key.value.size())) ||
        !writer.bytes(grant.selected_key.value) || !writer.u64(grant.common_generation) ||
        !writer.field(grant.seat_broker.pinned_key) ||
        !writer.field(grant.requester_broker.pinned_key) ||
        !writer.field(grant.target_broker.pinned_key) || !writer.u32(grant.controller.uid) ||
        !writer.u32(static_cast<std::uint32_t>(grant.controller.pid)) ||
        !writer.u64(grant.controller.start_identity) ||
        !writer.bytes(grant.controller_executable_sha256) ||
        !writer.bytes(grant.grant_nonce.value) || !writer.bytes(grant.request_id.value) ||
        !writer.bytes(grant.invocation_digest.value) ||
        !writer.byte(grant.ticket.has_value() ? std::byte{1} : std::byte{}) ||
        (grant.ticket.has_value() && !writer.bytes(grant.ticket->value))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_controller_role_grant(const ByteView record) -> Result<SeatControllerRoleGrant> {
    if (record.size() > maximum_record_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record};
    const auto prefix = reader.fixed<5U>();
    const auto subpurpose_value = reader.fixed<1U>();
    const auto route = reader.fixed<16U>();
    const auto key_size = reader.u16();
    if (!prefix || !subpurpose_value || !route || !key_size || *prefix != magic ||
        *key_size == 0U || *key_size > maximum_field_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    const auto subpurpose = static_cast<SeatControllerRoleSubpurpose>(
        std::to_integer<std::uint8_t>((*subpurpose_value)[0]));
    const auto selected_key = reader.bytes(*key_size);
    const auto generation = reader.u64();
    const auto seat_broker = reader.field();
    const auto requester_broker = reader.field();
    const auto target_broker = reader.field();
    const auto uid = reader.u32();
    const auto pid = reader.u32();
    const auto start = reader.u64();
    const auto executable = reader.fixed<32U>();
    const auto nonce = reader.fixed<32U>();
    const auto request = reader.fixed<16U>();
    const auto digest = reader.fixed<32U>();
    const auto ticket_tag = reader.fixed<1U>();
    if (!selected_key || !generation || !seat_broker || !requester_broker || !target_broker ||
        !uid || !pid || !start || !executable || !nonce || !request || !digest || !ticket_tag ||
        *pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max()) ||
        !valid_subpurpose(subpurpose)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto tag = std::to_integer<std::uint8_t>((*ticket_tag)[0]);
    if (tag > 1U || ticket_required(subpurpose) != (tag == 1U)) {
        return std::unexpected{Error::invalid_input};
    }
    std::optional<Nonce> ticket;
    if (tag == 1U) {
        const auto decoded_ticket = reader.fixed<32U>();
        if (!decoded_ticket) {
            return std::unexpected{Error::invalid_input};
        }
        ticket = Nonce{.value = *decoded_ticket};
    }
    if (!reader.end()) {
        return std::unexpected{Error::invalid_input};
    }
    SeatControllerRoleGrant grant{
        .subpurpose = subpurpose,
        .route_id = {.value = *route},
        .selected_key = {.value = *selected_key},
        .common_generation = *generation,
        .seat_broker = {.pinned_key = *seat_broker},
        .requester_broker = {.pinned_key = *requester_broker},
        .target_broker = {.pinned_key = *target_broker},
        .controller = {.uid = *uid, .pid = static_cast<ProcessId>(*pid), .start_identity = *start},
        .controller_executable_sha256 = *executable,
        .grant_nonce = {.value = *nonce},
        .request_id = {.value = *request},
        .invocation_digest = {.value = Bytes(digest->begin(), digest->end())},
        .ticket = ticket,
    };
    return valid(grant) ? Result<SeatControllerRoleGrant>{std::move(grant)}
                        : Result<SeatControllerRoleGrant>{std::unexpected{Error::invalid_input}};
}

auto SeatControllerRole::create(SeatControllerRoleGrant grant,
                                const SeatControllerRoleAdmissionGate &gate)
    -> Result<std::unique_ptr<SeatControllerRole>> {
    if (!valid(grant)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto authorized = gate.authorize(grant);
    if (!authorized) {
        return std::unexpected{authorized.error()};
    }
    return std::make_unique<SeatControllerRole>(std::move(grant), ConstructionToken{});
}

} // namespace omarchy::privilege

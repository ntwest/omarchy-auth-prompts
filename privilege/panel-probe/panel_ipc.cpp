#include "panel_ipc.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace omarchy::panel_ipc {
namespace {
constexpr std::array<std::byte, 4> magic{
    std::byte{'P'},
    std::byte{'I'},
    std::byte{'P'},
    std::byte{'C'},
};
constexpr std::byte version{1};
constexpr std::byte request_tag{1};
constexpr std::byte pin_tag{2};
constexpr std::byte cancel_tag{3};
constexpr std::size_t header_size{6U};
constexpr std::size_t maximum_context{16'384U};
constexpr std::size_t maximum_pin{1'024U};

[[nodiscard]] auto nonzero_id(const RequestId &id) -> bool {
    return std::ranges::any_of(id, [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_phase(const Phase phase) -> bool {
    return phase == Phase::approval || phase == Phase::pin || phase == Phase::retry;
}

[[nodiscard]] auto valid_frame(const std::span<const std::byte> frame, const std::byte tag)
    -> bool {
    return frame.size() >= header_size && std::ranges::equal(frame.first(magic.size()), magic) &&
           frame[4] == version && frame[5] == tag;
}

auto put_u16(Bytes &output, const std::size_t value) -> void {
    output.push_back(static_cast<std::byte>((value >> 8U) & 0xffU));
    output.push_back(static_cast<std::byte>(value & 0xffU));
}

auto put_u64(Bytes &output, const std::uint64_t value) -> void {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::byte>((value >> static_cast<unsigned int>(shift)) &
                                                std::uint64_t{0xffU}));
    }
}

[[nodiscard]] auto get_u16(const std::span<const std::byte> frame, const std::size_t offset)
    -> std::size_t {
    return (static_cast<std::size_t>(std::to_integer<unsigned int>(frame[offset])) << 8U) |
           static_cast<std::size_t>(std::to_integer<unsigned int>(frame[offset + 1U]));
}

[[nodiscard]] auto get_u64(const std::span<const std::byte> frame, const std::size_t offset)
    -> std::uint64_t {
    std::uint64_t value{};
    for (std::size_t index{}; index < 8U; ++index) {
        value = (value << 8U) |
                static_cast<std::uint64_t>(std::to_integer<unsigned int>(frame[offset + index]));
    }
    return value;
}

auto append_header(Bytes &output, const std::byte tag, const RequestId &id) -> void {
    output.insert(output.end(), magic.begin(), magic.end());
    output.push_back(version);
    output.push_back(tag);
    output.insert(output.end(), id.begin(), id.end());
}

[[nodiscard]] auto parse_id(const std::span<const std::byte> frame) -> RequestId {
    RequestId id{};
    std::ranges::copy(frame.subspan(header_size, id.size()), id.begin());
    return id;
}
} // namespace

auto encode_request(const Request &request) -> Result<Bytes> {
    if (!nonzero_id(request.request_id) || !valid_phase(request.phase) ||
        request.deadline_ns == 0U || request.context.empty() ||
        request.context.size() > maximum_context) {
        return std::unexpected{Error::invalid};
    }
    Bytes output;
    output.reserve(header_size + request.request_id.size() + 11U + request.context.size());
    append_header(output, request_tag, request.request_id);
    put_u64(output, request.deadline_ns);
    output.push_back(static_cast<std::byte>(request.phase));
    put_u16(output, request.context.size());
    output.insert(output.end(), request.context.begin(), request.context.end());
    return output;
}

auto decode_request(const std::span<const std::byte> frame) -> Result<Request> {
    constexpr std::size_t fixed{header_size + 16U + 8U + 1U + 2U};
    if (frame.size() < fixed || !valid_frame(frame, request_tag)) {
        return std::unexpected{Error::invalid};
    }
    const RequestId id = parse_id(frame);
    const auto deadline = get_u64(frame, header_size + id.size());
    const auto phase = static_cast<Phase>(frame[header_size + id.size() + 8U]);
    const auto length = get_u16(frame, fixed - 2U);
    if (!nonzero_id(id) || deadline == 0U || !valid_phase(phase) || length == 0U ||
        length > maximum_context || frame.size() != fixed + length) {
        return std::unexpected{Error::invalid};
    }
    return Request{
        .request_id = id,
        .deadline_ns = deadline,
        .phase = phase,
        .context = Bytes{frame.begin() + static_cast<std::ptrdiff_t>(fixed), frame.end()},
    };
}

auto encode_reply(const Reply &reply) -> Result<Bytes> {
    if (!nonzero_id(reply.request_id) ||
        (reply.kind != ReplyKind::pin && reply.kind != ReplyKind::cancel) ||
        (reply.kind == ReplyKind::cancel && !reply.pin.empty()) ||
        (reply.kind == ReplyKind::pin &&
         (reply.pin.empty() || reply.pin.size() > maximum_pin ||
          std::ranges::find(reply.pin, std::byte{}) != reply.pin.end()))) {
        return std::unexpected{Error::invalid};
    }
    Bytes output;
    output.reserve(header_size + reply.request_id.size() + 2U + reply.pin.size());
    append_header(output, static_cast<std::byte>(reply.kind), reply.request_id);
    put_u16(output, reply.pin.size());
    output.insert(output.end(), reply.pin.begin(), reply.pin.end());
    return output;
}

auto decode_reply(const std::span<const std::byte> frame) -> Result<Reply> {
    constexpr std::size_t fixed{header_size + 16U + 2U};
    if (frame.size() < fixed || (!valid_frame(frame, pin_tag) && !valid_frame(frame, cancel_tag))) {
        return std::unexpected{Error::invalid};
    }
    const RequestId id = parse_id(frame);
    const ReplyKind kind = frame[5] == pin_tag ? ReplyKind::pin : ReplyKind::cancel;
    const auto length = get_u16(frame, fixed - 2U);
    if (!nonzero_id(id) || frame.size() != fixed + length ||
        (kind == ReplyKind::cancel && length != 0U) ||
        (kind == ReplyKind::pin &&
         (length == 0U || length > maximum_pin ||
          std::ranges::find(frame.subspan(fixed), std::byte{}) != frame.end()))) {
        return std::unexpected{Error::invalid};
    }
    return Reply{
        .request_id = id,
        .kind = kind,
        .pin = Bytes{frame.begin() + static_cast<std::ptrdiff_t>(fixed), frame.end()},
    };
}

} // namespace omarchy::panel_ipc

#include "closed_status_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> request_magic{
    std::byte{'P'}, std::byte{'C'}, std::byte{'S'}, std::byte{'T'}, std::byte{1},
};
constexpr std::array<std::byte, 5> success_magic{
    std::byte{'P'}, std::byte{'C'}, std::byte{'S'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> refusal_magic{
    std::byte{'P'}, std::byte{'C'}, std::byte{'S'}, std::byte{'R'}, std::byte{1},
};

template <std::size_t Size>
[[nodiscard]] auto starts_with(const ByteView frame, const std::array<std::byte, Size> &magic)
    -> bool {
    return frame.size() >= magic.size() && std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error <= Error::unknown_execution_outcome;
}

} // namespace

auto is_closed_status_wire_candidate(const ByteView frame) -> bool {
    return starts_with(frame, request_magic);
}

auto encode_closed_status_wire_request() -> Result<Bytes> {
    return Bytes{request_magic.begin(), request_magic.end()};
}

auto decode_closed_status_wire_request(const ByteView frame,
                                       const ClosedStatusPacketMetadata &metadata) -> Result<void> {
    if (metadata.received_file_descriptors != 0U || metadata.packet_truncated ||
        metadata.control_truncated || frame.size() != request_magic.size() ||
        !starts_with(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    return {};
}

auto encode_closed_status_wire_response(const ClosedStatusWireProof) -> Result<Bytes> {
    return Bytes{success_magic.begin(), success_magic.end()};
}

auto encode_closed_status_wire_response(const ClosedStatusWireRefusal &refusal) -> Result<Bytes> {
    if (!valid_error(refusal.error)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes response{refusal_magic.begin(), refusal_magic.end()};
    response.push_back(static_cast<std::byte>(refusal.error));
    return response;
}

auto decode_closed_status_wire_response(const ByteView frame,
                                        const ClosedStatusPacketMetadata &metadata)
    -> Result<ClosedStatusWireReply> {
    if (metadata.received_file_descriptors != 0U || metadata.packet_truncated ||
        metadata.control_truncated) {
        return std::unexpected{Error::invalid_input};
    }
    if (frame.size() == success_magic.size() && starts_with(frame, success_magic)) {
        return ClosedStatusWireProof{};
    }
    if (frame.size() == refusal_magic.size() + 1U && starts_with(frame, refusal_magic)) {
        const auto error = static_cast<Error>(std::to_integer<std::uint8_t>(frame.back()));
        return valid_error(error)
                   ? Result<ClosedStatusWireReply>{ClosedStatusWireRefusal{.error = error}}
                   : Result<ClosedStatusWireReply>{std::unexpected{Error::invalid_input}};
    }
    return std::unexpected{Error::invalid_input};
}

} // namespace omarchy::privilege

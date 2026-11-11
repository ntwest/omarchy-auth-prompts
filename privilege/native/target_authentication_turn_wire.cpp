#include "target_authentication_turn_wire.hpp"

#include "broker_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> request_magic{
    std::byte{'T'}, std::byte{'A'}, std::byte{'T'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5> response_magic{
    std::byte{'T'}, std::byte{'A'}, std::byte{'T'}, std::byte{'A'}, std::byte{1},
};
constexpr std::size_t request_size{37U};
constexpr std::size_t accepted_response_size{6U};
constexpr std::size_t refused_response_size{7U};

template <std::size_t Size>
[[nodiscard]] auto starts_with(const ByteView frame, const std::array<std::byte, Size> &magic)
    -> bool {
    return frame.size() >= magic.size() && std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error <= Error::unknown_execution_outcome;
}

} // namespace

auto is_target_authentication_turn_wire_candidate(const ByteView frame) -> bool {
    return starts_with(frame, request_magic);
}

auto decode_target_authentication_turn_wire_request(const ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<TargetAuthenticationTurnWireRequest> {
    if (metadata.received_file_descriptors != 1U || metadata.packet_truncated ||
        metadata.control_truncated || frame.size() != request_size ||
        !starts_with(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    TargetAuthenticationTurnWireRequest result{};
    std::ranges::copy(frame.subspan(request_magic.size(), result.request_id.value.size()),
                      result.request_id.value.begin());
    std::ranges::copy(frame.subspan(request_magic.size() + result.request_id.value.size(),
                                    result.route_id.value.size()),
                      result.route_id.value.begin());
    return result;
}

auto encode_target_authentication_turn_wire_response(const Result<void> result) -> Result<Bytes> {
    Bytes response{response_magic.begin(), response_magic.end()};
    if (result.has_value()) {
        response.reserve(accepted_response_size);
        response.push_back(std::byte{0});
        return response;
    }
    if (!valid_error(result.error())) {
        return std::unexpected{Error::invalid_input};
    }
    response.reserve(refused_response_size);
    response.push_back(std::byte{0xff});
    response.push_back(static_cast<std::byte>(result.error()));
    return response;
}

} // namespace omarchy::privilege

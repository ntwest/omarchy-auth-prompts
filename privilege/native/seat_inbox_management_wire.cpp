#include "seat_inbox_management_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5U> request_magic{
    std::byte{'S'}, std::byte{'I'}, std::byte{'M'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> response_magic{
    std::byte{'S'}, std::byte{'I'}, std::byte{'M'}, std::byte{'A'}, std::byte{1},
};
constexpr std::size_t maximum_key_bytes{512U};
constexpr std::byte success_tag{};
constexpr std::byte refusal_tag{1};

[[nodiscard]] auto nonzero(const std::array<std::byte, 16U> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_operation(const SeatInboxManagementOperation operation) noexcept -> bool {
    return operation == SeatInboxManagementOperation::open ||
           operation == SeatInboxManagementOperation::status ||
           operation == SeatInboxManagementOperation::close;
}

[[nodiscard]] auto valid_state(const SeatInboxManagementState state) noexcept -> bool {
    return state == SeatInboxManagementState::closed ||
           state == SeatInboxManagementState::opening || state == SeatInboxManagementState::ready ||
           state == SeatInboxManagementState::unavailable;
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error == Error::invalid_input || error == Error::unsupported_operation ||
           error == Error::denied || error == Error::expired || error == Error::cancelled ||
           error == Error::unavailable || error == Error::unknown_execution_outcome;
}

[[nodiscard]] auto valid_request(const SeatInboxManagementRequest &request) noexcept -> bool {
    return valid_operation(request.operation) && nonzero(request.route_id.value) &&
           !request.selected_key.value.empty() &&
           request.selected_key.value.size() <= maximum_key_bytes;
}

[[nodiscard]] auto valid_metadata(const SeatInboxManagementPacketMetadata &metadata) noexcept
    -> bool {
    return metadata.received_file_descriptors == 0U && !metadata.packet_truncated &&
           !metadata.control_truncated;
}

class Writer final {
  public:
    explicit Writer(const ByteView magic) {
        contents_.insert(contents_.end(), magic.begin(), magic.end());
    }

    [[nodiscard]] auto byte(const std::byte value) -> bool { return append(ByteView{&value, 1U}); }
    [[nodiscard]] auto u16(const std::uint16_t value) -> bool {
        const std::array<std::byte, 2U> bytes{
            static_cast<std::byte>(value >> 8U),
            static_cast<std::byte>(value),
        };
        return append(bytes);
    }
    [[nodiscard]] auto bytes(const ByteView value) -> bool { return append(value); }
    [[nodiscard]] auto take() noexcept -> Bytes { return std::move(contents_); }

  private:
    [[nodiscard]] auto append(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }

    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView frame) : frame_{frame} {}

    [[nodiscard]] auto magic(const ByteView expected) -> bool {
        const auto actual = take(expected.size());
        return actual.has_value() && std::ranges::equal(*actual, expected);
    }
    [[nodiscard]] auto byte() -> std::optional<std::byte> {
        const auto value = take(1U);
        return value.has_value() ? std::optional{value->front()} : std::nullopt;
    }
    [[nodiscard]] auto u16() -> std::optional<std::uint16_t> {
        const auto value = take(2U);
        if (!value.has_value()) {
            return std::nullopt;
        }
        return static_cast<std::uint16_t>((std::to_integer<unsigned int>((*value)[0]) << 8U) |
                                          std::to_integer<unsigned int>((*value)[1]));
    }
    [[nodiscard]] auto take(const std::size_t size) -> std::optional<ByteView> {
        if (size > frame_.size() - offset_) {
            return std::nullopt;
        }
        const ByteView value = frame_.subspan(offset_, size);
        offset_ += size;
        return value;
    }
    [[nodiscard]] auto done() const noexcept -> bool { return offset_ == frame_.size(); }

  private:
    ByteView frame_;
    std::size_t offset_{};
};

[[nodiscard]] auto operation_from(const std::byte value)
    -> std::optional<SeatInboxManagementOperation> {
    const auto operation =
        static_cast<SeatInboxManagementOperation>(std::to_integer<std::uint8_t>(value));
    return valid_operation(operation) ? std::optional{operation} : std::nullopt;
}

[[nodiscard]] auto state_from(const std::byte value) -> std::optional<SeatInboxManagementState> {
    const auto state = static_cast<SeatInboxManagementState>(std::to_integer<std::uint8_t>(value));
    return valid_state(state) ? std::optional{state} : std::nullopt;
}

[[nodiscard]] auto error_from(const std::byte value) -> std::optional<Error> {
    const auto error = static_cast<Error>(std::to_integer<std::uint8_t>(value));
    return valid_error(error) ? std::optional{error} : std::nullopt;
}

} // namespace

auto encode_seat_inbox_management_request(const SeatInboxManagementRequest &request)
    -> Result<Bytes> {
    if (!valid_request(request) ||
        request.selected_key.value.size() > std::numeric_limits<std::uint16_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{request_magic};
    if (!writer.byte(static_cast<std::byte>(request.operation)) ||
        !writer.bytes(request.route_id.value) ||
        !writer.u16(static_cast<std::uint16_t>(request.selected_key.value.size())) ||
        !writer.bytes(request.selected_key.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return writer.take();
}

auto decode_seat_inbox_management_request(const ByteView frame,
                                          const SeatInboxManagementPacketMetadata &metadata)
    -> Result<SeatInboxManagementRequest> {
    if (!valid_metadata(metadata) || frame.empty() || frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const bool magic = reader.magic(request_magic);
    const auto operation = reader.byte();
    const auto route = reader.take(16U);
    const auto key_size = reader.u16();
    if (!magic || !operation.has_value() || !route.has_value() || !key_size.has_value() ||
        *key_size == 0U || *key_size > maximum_key_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    const auto key = reader.take(*key_size);
    const auto decoded_operation = operation_from(*operation);
    if (!key.has_value() || !decoded_operation.has_value() || !reader.done()) {
        return std::unexpected{Error::invalid_input};
    }
    SeatInboxManagementRequest request{};
    request.operation = *decoded_operation;
    request.selected_key.value.assign(key->begin(), key->end());
    std::ranges::copy(*route, request.route_id.value.begin());
    return valid_request(request)
               ? Result<SeatInboxManagementRequest>{std::move(request)}
               : Result<SeatInboxManagementRequest>{std::unexpected{Error::invalid_input}};
}

auto encode_seat_inbox_management_response(const SeatInboxManagementWireResponse &response)
    -> Result<Bytes> {
    Writer writer{response_magic};
    if (const auto *const success = std::get_if<SeatInboxManagementSuccess>(&response);
        success != nullptr) {
        if (!valid_operation(success->operation) || !valid_state(success->state) ||
            !writer.byte(success_tag) || !writer.byte(static_cast<std::byte>(success->operation)) ||
            !writer.byte(static_cast<std::byte>(success->state))) {
            return std::unexpected{Error::invalid_input};
        }
        return writer.take();
    }
    const auto &refusal = std::get<SeatInboxManagementRefusal>(response);
    if (!valid_operation(refusal.operation) || !valid_error(refusal.error) ||
        !writer.byte(refusal_tag) || !writer.byte(static_cast<std::byte>(refusal.operation)) ||
        !writer.byte(static_cast<std::byte>(refusal.error))) {
        return std::unexpected{Error::invalid_input};
    }
    return writer.take();
}

auto decode_seat_inbox_management_response(const ByteView frame,
                                           const SeatInboxManagementPacketMetadata &metadata,
                                           const SeatInboxManagementOperation expected_operation)
    -> Result<SeatInboxManagementWireResponse> {
    if (!valid_metadata(metadata) || !valid_operation(expected_operation) || frame.empty() ||
        frame.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame};
    const bool magic = reader.magic(response_magic);
    const auto tag = reader.byte();
    const auto operation = reader.byte();
    const auto payload = reader.byte();
    const auto decoded_operation =
        operation.has_value() ? operation_from(*operation) : std::nullopt;
    if (!magic || !tag.has_value() || !decoded_operation.has_value() || !payload.has_value() ||
        !reader.done() || *decoded_operation != expected_operation) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == success_tag) {
        const auto state = state_from(*payload);
        return state.has_value()
                   ? Result<SeatInboxManagementWireResponse>{SeatInboxManagementSuccess{
                         .operation = *decoded_operation,
                         .state = *state,
                     }}
                   : Result<SeatInboxManagementWireResponse>{std::unexpected{Error::invalid_input}};
    }
    if (*tag == refusal_tag) {
        const auto error = error_from(*payload);
        return error.has_value()
                   ? Result<SeatInboxManagementWireResponse>{SeatInboxManagementRefusal{
                         .operation = *decoded_operation,
                         .error = *error,
                     }}
                   : Result<SeatInboxManagementWireResponse>{std::unexpected{Error::invalid_input}};
    }
    return std::unexpected{Error::invalid_input};
}

} // namespace omarchy::privilege

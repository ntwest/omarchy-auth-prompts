#include "lifecycle_settlement_wire.hpp"

#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5U> response_magic{
    std::byte{'P'}, std::byte{'L'}, std::byte{'S'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5U> request_magic{
    std::byte{'P'}, std::byte{'L'}, std::byte{'S'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::size_t boot_identity_size{32U};
constexpr std::size_t request_size{request_magic.size() + 1U};
constexpr std::size_t success_size{
    response_magic.size() + 1U + 1U + boot_identity_size + 8U + 8U + 4U,
};
constexpr std::size_t refusal_size{response_magic.size() + 1U + 1U + 1U};
constexpr std::byte success_tag{0};
constexpr std::byte refusal_tag{1};

template <std::size_t Size>
[[nodiscard]] auto starts_with(const ByteView frame, const std::array<std::byte, Size> &magic)
    -> bool {
    return frame.size() >= magic.size() && std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_operation(const LifecycleSettlementOperation operation) noexcept -> bool {
    return operation == LifecycleSettlementOperation::settle ||
           operation == LifecycleSettlementOperation::quiesce ||
           operation == LifecycleSettlementOperation::prepare_restart;
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error <= Error::unknown_execution_outcome;
}

[[nodiscard]] auto valid_boot_identity(const BootIdentity &boot) -> bool {
    return boot.value.size() == boot_identity_size &&
           std::ranges::any_of(boot.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_status(const LifecycleSettlementWireStatus &status) -> bool {
    return valid_boot_identity(status.boot) && status.profile_epoch != 0U &&
           status.policy_generation != 0U &&
           status.active_committed_jobs <= std::numeric_limits<std::uint32_t>::max();
}

auto append_u64(Bytes &output, const std::uint64_t value) -> void {
    for (int shift{56}; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)));
    }
}

auto append_u32(Bytes &output, const std::uint32_t value) -> void {
    for (int shift{24}; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)));
    }
}

[[nodiscard]] auto read_u64(const ByteView frame, const std::size_t offset) -> std::uint64_t {
    std::uint64_t value{};
    for (std::size_t index{}; index < 8U; ++index) {
        value = (value << 8U) | std::to_integer<std::uint8_t>(frame[offset + index]);
    }
    return value;
}

[[nodiscard]] auto read_u32(const ByteView frame, const std::size_t offset) -> std::uint32_t {
    std::uint32_t value{};
    for (std::size_t index{}; index < 4U; ++index) {
        value = (value << 8U) | std::to_integer<std::uint8_t>(frame[offset + index]);
    }
    return value;
}

[[nodiscard]] auto decode_operation(const std::byte value)
    -> std::optional<LifecycleSettlementOperation> {
    const auto operation =
        static_cast<LifecycleSettlementOperation>(std::to_integer<std::uint8_t>(value));
    return valid_operation(operation) ? std::optional{operation} : std::nullopt;
}

[[nodiscard]] auto unsafe_metadata(const LifecycleSettlementPacketMetadata &metadata) noexcept
    -> bool {
    return metadata.received_file_descriptors != 0U || metadata.packet_truncated ||
           metadata.control_truncated;
}

} // namespace

auto is_lifecycle_settlement_wire_candidate(const ByteView frame) -> bool {
    return starts_with(frame, request_magic);
}

auto encode_lifecycle_settlement_wire_request(const LifecycleSettlementOperation operation)
    -> Result<Bytes> {
    if (!valid_operation(operation)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result{request_magic.begin(), request_magic.end()};
    result.push_back(static_cast<std::byte>(operation));
    return result;
}

auto decode_lifecycle_settlement_wire_request(const ByteView frame,
                                              const LifecycleSettlementPacketMetadata &metadata)
    -> Result<LifecycleSettlementOperation> {
    if (unsafe_metadata(metadata) || frame.size() != request_size ||
        !starts_with(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = decode_operation(frame.back());
    return operation.has_value()
               ? Result<LifecycleSettlementOperation>{*operation}
               : Result<LifecycleSettlementOperation>{std::unexpected{Error::invalid_input}};
}

auto encode_lifecycle_settlement_wire_response(const LifecycleSettlementOperation operation,
                                               const LifecycleSettlementWireStatus &status)
    -> Result<Bytes> {
    if (!valid_operation(operation) || !valid_status(status)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result{response_magic.begin(), response_magic.end()};
    result.reserve(success_size);
    result.push_back(success_tag);
    result.push_back(static_cast<std::byte>(operation));
    result.insert(result.end(), status.boot.value.begin(), status.boot.value.end());
    append_u64(result, status.profile_epoch);
    append_u64(result, status.policy_generation);
    append_u32(result, static_cast<std::uint32_t>(status.active_committed_jobs));
    return result;
}

auto encode_lifecycle_settlement_wire_response(const LifecycleSettlementWireRefusal &refusal)
    -> Result<Bytes> {
    if (!valid_operation(refusal.operation) || !valid_error(refusal.error)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result{response_magic.begin(), response_magic.end()};
    result.reserve(refusal_size);
    result.push_back(refusal_tag);
    result.push_back(static_cast<std::byte>(refusal.operation));
    result.push_back(static_cast<std::byte>(refusal.error));
    return result;
}

auto decode_lifecycle_settlement_wire_response(const ByteView frame,
                                               const LifecycleSettlementPacketMetadata &metadata)
    -> Result<LifecycleSettlementWireReply> {
    if (unsafe_metadata(metadata) || frame.size() < response_magic.size() + 2U ||
        !starts_with(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = decode_operation(frame[6U]);
    if (!operation.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (frame[5U] == success_tag && frame.size() == success_size) {
        LifecycleSettlementWireStatus status{
            .boot = {.value = Bytes(frame.begin() + 7, frame.begin() + 39)},
            .profile_epoch = read_u64(frame, 39U),
            .policy_generation = read_u64(frame, 47U),
            .active_committed_jobs = read_u32(frame, 55U),
        };
        return valid_status(status)
                   ? Result<LifecycleSettlementWireReply>{LifecycleSettlementWireSuccess{
                         .operation = *operation,
                         .status = std::move(status),
                     }}
                   : Result<LifecycleSettlementWireReply>{std::unexpected{Error::invalid_input}};
    }
    if (frame[5U] == refusal_tag && frame.size() == refusal_size) {
        const auto error = static_cast<Error>(std::to_integer<std::uint8_t>(frame[7U]));
        return valid_error(error)
                   ? Result<LifecycleSettlementWireReply>{LifecycleSettlementWireRefusal{
                         .operation = *operation,
                         .error = error,
                     }}
                   : Result<LifecycleSettlementWireReply>{std::unexpected{Error::invalid_input}};
    }
    return std::unexpected{Error::invalid_input};
}

} // namespace omarchy::privilege

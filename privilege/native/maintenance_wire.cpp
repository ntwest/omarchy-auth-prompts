#include "maintenance_wire.hpp"
#include "broker.hpp"
#include "broker_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> request_magic{
    std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'T'}, std::byte{1},
};
constexpr std::array<std::byte, 5> status_magic{
    std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'S'}, std::byte{1},
};
constexpr std::array<std::byte, 5> success_magic{
    std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> refusal_magic{
    std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'R'}, std::byte{1},
};
constexpr std::size_t success_size{11U};
constexpr std::size_t refusal_size{6U};
constexpr std::size_t maximum_active_committed_jobs{16U};

template <std::size_t Size>
[[nodiscard]] auto starts_with(const ByteView frame, const std::array<std::byte, Size> &magic)
    -> bool {
    return frame.size() >= magic.size() && std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error <= Error::unknown_execution_outcome;
}

auto append_u32(Bytes &output, const std::uint32_t value) -> void {
    for (int shift{24}; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)));
    }
}

[[nodiscard]] auto read_u32(const ByteView frame, const std::size_t offset) -> std::uint32_t {
    std::uint32_t value{};
    for (std::size_t index{}; index < 4U; ++index) {
        value = (value << 8U) | std::to_integer<std::uint8_t>(frame[offset + index]);
    }
    return value;
}

} // namespace

auto is_maintenance_wire_candidate(const ByteView frame) -> bool {
    return starts_with(frame, request_magic) || starts_with(frame, status_magic);
}

auto is_maintenance_wire_request(const ByteView frame) -> bool {
    return frame.size() == request_magic.size() && is_maintenance_wire_candidate(frame);
}

auto encode_maintenance_wire_request(const MaintenanceWireOperation operation) -> Result<Bytes> {
    const auto &magic =
        operation == MaintenanceWireOperation::status ? status_magic : request_magic;
    return Bytes{magic.begin(), magic.end()};
}

auto decode_maintenance_wire_request(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<MaintenanceWireOperation> {
    if (metadata.received_file_descriptors != 0U || metadata.packet_truncated ||
        metadata.control_truncated || !is_maintenance_wire_request(frame)) {
        return std::unexpected{Error::invalid_input};
    }
    return starts_with(frame, status_magic) ? MaintenanceWireOperation::status
                                            : MaintenanceWireOperation::quiesce;
}

auto encode_maintenance_wire_response(const BrokerMaintenanceStatus &status) -> Result<Bytes> {
    if ((status.scopes_closed && !status.admission_closed) ||
        status.active_committed_jobs > maximum_active_committed_jobs ||
        status.active_committed_jobs > std::numeric_limits<std::uint32_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes output{success_magic.begin(), success_magic.end()};
    output.reserve(success_size);
    output.push_back(status.admission_closed ? std::byte{1} : std::byte{0});
    output.push_back(status.scopes_closed ? std::byte{1} : std::byte{0});
    append_u32(output, static_cast<std::uint32_t>(status.active_committed_jobs));
    return output;
}

auto encode_maintenance_wire_response(const MaintenanceWireRefusal &refusal) -> Result<Bytes> {
    if (!valid_error(refusal.error)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes output{refusal_magic.begin(), refusal_magic.end()};
    output.push_back(static_cast<std::byte>(refusal.error));
    return output;
}

auto decode_maintenance_wire_response(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<MaintenanceWireReply> {
    if (metadata.received_file_descriptors != 0U || metadata.packet_truncated ||
        metadata.control_truncated) {
        return std::unexpected{Error::invalid_input};
    }
    if (frame.size() == success_size && starts_with(frame, success_magic)) {
        const auto admission = frame[5U];
        const auto scopes = frame[6U];
        const auto active = read_u32(frame, 7U);
        if ((admission != std::byte{0} && admission != std::byte{1}) ||
            (scopes != std::byte{0} && scopes != std::byte{1}) ||
            (scopes == std::byte{1} && admission != std::byte{1}) ||
            active > static_cast<std::uint32_t>(maximum_active_committed_jobs)) {
            return std::unexpected{Error::invalid_input};
        }
        return BrokerMaintenanceStatus{
            .admission_closed = admission == std::byte{1},
            .scopes_closed = scopes == std::byte{1},
            .active_committed_jobs = active,
        };
    }
    if (frame.size() == refusal_size && starts_with(frame, refusal_magic)) {
        const auto error = static_cast<Error>(std::to_integer<std::uint8_t>(frame[5U]));
        return valid_error(error)
                   ? Result<MaintenanceWireReply>{MaintenanceWireRefusal{.error = error}}
                   : Result<MaintenanceWireReply>{std::unexpected{Error::invalid_input}};
    }
    return std::unexpected{Error::invalid_input};
}

} // namespace omarchy::privilege

#include "broker.hpp"
#include "broker_wire.hpp"
#include "maintenance_wire.hpp"
#include "types.hpp"

#include <cstddef>
#include <expected>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto request_bytes() -> privilege::Bytes {
    const auto encoded = privilege::encode_maintenance_wire_request();
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto exact_request_has_no_payload_or_descriptors() -> bool {
    const privilege::BrokerPacketMetadata no_descriptors{};
    const auto request = request_bytes();
    if (request.size() != 5U || !privilege::is_maintenance_wire_request(request) ||
        !privilege::decode_maintenance_wire_request(request, no_descriptors).has_value()) {
        return false;
    }
    privilege::Bytes trailing = request;
    trailing.push_back(std::byte{0});
    return !privilege::decode_maintenance_wire_request(trailing, no_descriptors).has_value() &&
           !privilege::decode_maintenance_wire_request(request, {.received_file_descriptors = 1U})
                .has_value();
}

[[nodiscard]] auto encodes_bounded_success_status() -> bool {
    const privilege::BrokerMaintenanceStatus status{
        .admission_closed = true,
        .scopes_closed = false,
        .active_committed_jobs = 16U,
    };
    const auto encoded = privilege::encode_maintenance_wire_response(status);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_maintenance_wire_response(*encoded, {})
                             : privilege::Result<privilege::MaintenanceWireReply>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const success =
        decoded.has_value() ? std::get_if<privilege::BrokerMaintenanceStatus>(&*decoded) : nullptr;
    const privilege::BrokerMaintenanceStatus too_many{
        .admission_closed = true,
        .scopes_closed = true,
        .active_committed_jobs = 17U,
    };
    const privilege::BrokerMaintenanceStatus impossible{
        .admission_closed = false,
        .scopes_closed = true,
        .active_committed_jobs = 0U,
    };
    return encoded.has_value() && encoded->size() == 11U && success != nullptr &&
           success->admission_closed && !success->scopes_closed &&
           success->active_committed_jobs == 16U &&
           !privilege::encode_maintenance_wire_response(too_many).has_value() &&
           !privilege::encode_maintenance_wire_response(impossible).has_value();
}

[[nodiscard]] auto refuses_impossible_decoded_status() -> bool {
    const auto encoded = privilege::encode_maintenance_wire_response(
        {.admission_closed = false, .scopes_closed = false, .active_committed_jobs = 0U});
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes impossible = *encoded;
    impossible[6U] = std::byte{1};
    return !privilege::decode_maintenance_wire_response(impossible, {}).has_value();
}

[[nodiscard]] auto encodes_typed_refusal() -> bool {
    const auto encoded = privilege::encode_maintenance_wire_response(
        privilege::MaintenanceWireRefusal{.error = privilege::Error::denied});
    const auto decoded = encoded.has_value()
                             ? privilege::decode_maintenance_wire_response(*encoded, {})
                             : privilege::Result<privilege::MaintenanceWireReply>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::MaintenanceWireRefusal>(&*decoded) : nullptr;
    return encoded.has_value() && encoded->size() == 6U && refusal != nullptr &&
           refusal->error == privilege::Error::denied;
}

} // namespace

auto main() -> int {
    return exact_request_has_no_payload_or_descriptors() && encodes_bounded_success_status() &&
                   refuses_impossible_decoded_status() && encodes_typed_refusal()
               ? 0
               : 1;
}

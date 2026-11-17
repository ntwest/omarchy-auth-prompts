#include "seat_inbox_master_verifier.hpp"
#include "broker.hpp"
#include "seat_inbox_supervisor.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr UserId managed_uid{1'000U};

// Failure lines name the check that failed. They carry no path, key, frame or socket address.
auto log_inbox(const char *const event) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=" << event << '\n';
}

[[nodiscard]] auto valid_mapping(const SeatInboxMappedRoute &mapping) noexcept -> bool {
    return std::ranges::any_of(mapping.route_id.value,
                               [](const std::byte value) { return value != std::byte{}; }) &&
           !mapping.selected_key.value.empty() && mapping.generation != 0U &&
           !mapping.requester_broker.pinned_key.empty() &&
           !mapping.target_broker.pinned_key.empty() && !mapping.seat_broker.pinned_key.empty() &&
           !mapping.host.id.empty() && !mapping.host.address.empty() && mapping.host.port != 0U &&
           mapping.host.identity_file.is_absolute() &&
           std::ranges::any_of(mapping.record_key,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto matches(const SeatInboxMappedRoute &mapping, const RouteEnrollment &route,
                           const HardwareKeyFingerprint &key) noexcept -> bool {
    return mapping.route_id.value == route.route.id.value &&
           mapping.selected_key.value == key.value &&
           mapping.generation == route.route.policy_generation &&
           mapping.requester_broker.pinned_key == route.requester_broker.pinned_key &&
           mapping.target_broker.pinned_key == route.target_broker.pinned_key &&
           mapping.seat_broker.pinned_key == route.seat_broker.pinned_key &&
           route_enrollment_allows(route, managed_uid, key);
}

[[nodiscard]] auto valid_record(const SeatInboxRuntimeRecord &record) noexcept -> bool {
    return record.master.uid == managed_uid && record.master.pid > 0 &&
           record.master.start_identity != 0U && record.root.is_absolute() &&
           record.control.is_absolute() && record.control_device != 0U &&
           record.control_inode != 0U;
}

[[nodiscard]] auto matches_lease(const SeatInboxRuntimeRecord &record,
                                 const SeatInboxMasterLease &lease) noexcept -> bool {
    return record.master.uid == lease.master.uid && record.master.pid == lease.master.pid &&
           record.master.start_identity == lease.master.start_identity;
}

} // namespace

RootSeatInboxMasterVerifier::RootSeatInboxMasterVerifier(
    std::vector<SeatInboxMappedRoute> mappings, SeatInboxMasterVerifierDependencies dependencies,
    ConstructionToken) noexcept
    : mappings_{std::move(mappings)}, dependencies_{std::move(dependencies)} {}

auto RootSeatInboxMasterVerifier::create_for_testing(
    std::vector<SeatInboxMappedRoute> mappings, SeatInboxMasterVerifierDependencies dependencies)
    -> Result<std::unique_ptr<RootSeatInboxMasterVerifier>> {
    const bool duplicate = std::ranges::any_of(mappings, [&mappings](const auto &mapping) {
        return std::ranges::count_if(mappings, [&mapping](const auto &other) {
                   return other.route_id.value == mapping.route_id.value &&
                          other.selected_key.value == mapping.selected_key.value;
               }) != 1;
    });
    if (mappings.empty() || !dependencies.records || !dependencies.processes ||
        !dependencies.control || duplicate || !std::ranges::all_of(mappings, valid_mapping)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatInboxMasterVerifier>(
        std::move(mappings), std::move(dependencies), ConstructionToken{});
}

auto RootSeatInboxMasterVerifier::mapping_for(const RouteEnrollment &route,
                                              const HardwareKeyFingerprint &selected_key) const
    -> const SeatInboxMappedRoute * {
    const auto found =
        std::ranges::find_if(mappings_, [&route, &selected_key](const auto &mapping) {
            return matches(mapping, route, selected_key);
        });
    return found == mappings_.end() ? nullptr : &*found;
}

auto RootSeatInboxMasterVerifier::open_existing(const RouteEnrollment &route,
                                                const HardwareKeyFingerprint &selected_key)
    -> Result<SeatInboxMasterLease> {
    const SeatInboxMappedRoute *const mapping = mapping_for(route, selected_key);
    if (mapping == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto record = dependencies_.records->load(*mapping);
    if (!record.has_value() || !valid_record(*record)) {
        return std::unexpected{record.has_value() ? Error::denied : record.error()};
    }
    const auto retained = dependencies_.processes->retain_and_validate(*mapping, *record);
    if (!retained.has_value()) {
        return std::unexpected{retained.error()};
    }
    const auto checked = dependencies_.control->check(*mapping, *record);
    if (!checked.has_value()) {
        return std::unexpected{checked.error()};
    }
    opened_.insert_or_assign(mapping->route_id.value, *record);
    return SeatInboxMasterLease{
        .route_id = mapping->route_id,
        .selected_key = mapping->selected_key,
        .common_generation = mapping->generation,
        .requester_broker = mapping->requester_broker,
        .seat_broker = mapping->seat_broker,
        .master = record->master,
    };
}

auto RootSeatInboxMasterVerifier::current(const SeatInboxMasterLease &lease) -> Result<void> {
    const auto mapping = std::ranges::find_if(mappings_, [&lease](const auto &entry) {
        return entry.route_id.value == lease.route_id.value &&
               entry.selected_key.value == lease.selected_key.value &&
               entry.generation == lease.common_generation &&
               entry.requester_broker.pinned_key == lease.requester_broker.pinned_key &&
               entry.seat_broker.pinned_key == lease.seat_broker.pinned_key;
    });
    if (mapping == mappings_.end()) {
        log_inbox("master_mapping");
        return std::unexpected{Error::denied};
    }
    const auto record = dependencies_.records->load(*mapping);
    const auto saved = opened_.find(lease.route_id.value);
    if (!record.has_value() || !valid_record(*record) || !matches_lease(*record, lease)) {
        log_inbox("master_record");
        return std::unexpected{record.has_value() ? Error::denied : record.error()};
    }
    if (saved == opened_.end() || saved->second.root != record->root ||
        saved->second.control != record->control ||
        saved->second.control_device != record->control_device ||
        saved->second.control_inode != record->control_inode ||
        saved->second.deadline_monotonic != record->deadline_monotonic) {
        log_inbox("master_drift");
        return std::unexpected{Error::denied};
    }
    const auto process = dependencies_.processes->current(lease.master);
    if (!process.has_value()) {
        return std::unexpected{process.error()};
    }
    return dependencies_.control->check(*mapping, *record);
}

} // namespace omarchy::privilege

#include "seat_inbox_supervisor.hpp"
#include "broker.hpp"
#include "interactive_command_wire.hpp"
#include "seat_inbox_management_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr UserId managed_uid{1'000U};

[[nodiscard]] auto nonzero(const std::array<std::byte, 16U> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto nonzero(const std::array<std::byte, 32U> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

// The lease must be for the key that was admitted, which may be any allowed key of the route.
[[nodiscard]] auto same_selector(const SeatInboxMasterLease &lease, const RouteEnrollment &route,
                                 const HardwareKeyFingerprint &admitted_key) noexcept -> bool {
    return lease.route_id.value == route.route.id.value &&
           lease.selected_key.value == admitted_key.value &&
           lease.common_generation == route.route.policy_generation &&
           lease.requester_broker.pinned_key == route.requester_broker.pinned_key &&
           lease.seat_broker.pinned_key == route.seat_broker.pinned_key &&
           lease.master.uid == managed_uid && lease.master.pid > 0 &&
           lease.master.start_identity != 0U;
}

[[nodiscard]] auto valid_controller(const SeatInboxControllerLease &lease) noexcept -> bool {
    return lease.controller.uid == managed_uid && lease.controller.pid > 0 &&
           lease.controller.start_identity != 0U && nonzero(lease.controller_executable_sha256);
}

[[nodiscard]] auto refusal(const SeatInboxManagementOperation operation, const Error error)
    -> SeatInboxManagementWireResponse {
    return SeatInboxManagementRefusal{.operation = operation, .error = error};
}

[[nodiscard]] auto success(const SeatInboxManagementOperation operation,
                           const SeatInboxManagementState state)
    -> SeatInboxManagementWireResponse {
    return SeatInboxManagementSuccess{.operation = operation, .state = state};
}

} // namespace

SeatInboxSupervisor::SeatInboxSupervisor(std::vector<RouteEnrollment> routes,
                                         std::unique_ptr<SeatInboxMasterVerifier> masters,
                                         std::unique_ptr<SeatInboxProcessSupervisor> processes,
                                         ConstructionToken) noexcept
    : routes_{std::move(routes)}, masters_{std::move(masters)}, processes_{std::move(processes)} {}

// Names the seat path about to kill the passenger. A line before the controller's relay-closed
// event means the seat closed it. A controller line first means the remote side closed it.
static auto log_seat_close(const char *const reason) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=seat_close reason=" << reason << '\n';
}

SeatInboxSupervisor::~SeatInboxSupervisor() {
    for (const auto &active : active_) {
        log_seat_close("destructor");
        processes_->close(active.second.controller);
    }
}

auto SeatInboxSupervisor::create_for_testing(std::vector<RouteEnrollment> routes,
                                             std::unique_ptr<SeatInboxMasterVerifier> masters,
                                             std::unique_ptr<SeatInboxProcessSupervisor> processes)
    -> Result<std::unique_ptr<SeatInboxSupervisor>> {
    if (routes.empty() || !masters || !processes) {
        return std::unexpected{Error::invalid_input};
    }
    const bool valid_routes = std::ranges::all_of(routes, [](const RouteEnrollment &route) {
        return nonzero(route.route.id.value) && route.route.policy_generation != 0U &&
               route_enrollment_allows(route, managed_uid, route.route.selected_key);
    });
    if (!valid_routes) {
        return std::unexpected{Error::invalid_input};
    }
    for (auto route = routes.begin(); route != routes.end(); ++route) {
        if (std::ranges::find_if(std::next(route), routes.end(),
                                 [&route](const RouteEnrollment &other) {
                                     return other.route.id.value == route->route.id.value;
                                 }) != routes.end()) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return std::make_unique<SeatInboxSupervisor>(std::move(routes), std::move(masters),
                                                 std::move(processes), ConstructionToken{});
}

auto SeatInboxSupervisor::enrolled(const SeatInboxManagementRequest &request) const
    -> const RouteEnrollment * {
    const auto route = std::ranges::find_if(routes_, [&request](const RouteEnrollment &candidate) {
        return candidate.route.id.value == request.route_id.value &&
               route_enrollment_allows(candidate, managed_uid, request.selected_key);
    });
    return route == routes_.end() ? nullptr : &*route;
}

// Emitted before the caller closes the passenger. A seat-side kill therefore precedes the
// controller's relay-closed line. A remote close logs the controller line first.
static auto log_supervisor_close(const char *const reason, const Error error) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=supervisor_close reason=" << reason
              << " error=" << static_cast<int>(error) << '\n';
}

auto SeatInboxSupervisor::healthy(const ActiveController &active) -> Result<void> {
    const auto master = masters_->current(active.master);
    if (!master.has_value()) {
        log_supervisor_close("master", master.error());
        return std::unexpected{master.error()};
    }
    const auto process = processes_->current(active.controller);
    if (!process.has_value()) {
        log_supervisor_close("process", process.error());
        return std::unexpected{process.error()};
    }
    return {};
}

auto SeatInboxSupervisor::close(
    const std::map<std::array<std::byte, 16U>, ActiveController>::iterator active,
    const char *const reason) -> void {
    log_seat_close(reason);
    processes_->close(active->second.controller);
    active_.erase(active);
}

auto SeatInboxSupervisor::open(const SeatInboxManagementRequest &request)
    -> SeatInboxManagementWireResponse {
    const RouteEnrollment *const route = enrolled(request);
    if (route == nullptr) {
        return refusal(request.operation, Error::denied);
    }
    const auto active = active_.find(request.route_id.value);
    const bool other_key_active =
        active != active_.end() &&
        active->second.master.selected_key.value != request.selected_key.value;
    if (active != active_.end() && !other_key_active) {
        const auto current = healthy(active->second);
        if (!current.has_value()) {
            close(active, "open_unhealthy");
            return refusal(request.operation, Error::unavailable);
        }
        return success(request.operation, SeatInboxManagementState::ready);
    }
    // A controller opened for another key of this route belongs to an earlier lease. It stays
    // up until the new controller has been verified and launched, so a failed open loses nothing.
    auto master = masters_->open_existing(*route, request.selected_key);
    if (!master.has_value() || !same_selector(*master, *route, request.selected_key)) {
        return refusal(request.operation, master.has_value() ? Error::denied : master.error());
    }
    auto controller = processes_->launch(*master);
    if (!controller.has_value() || !valid_controller(*controller)) {
        if (controller.has_value()) {
            log_seat_close("launch_rejected");
            processes_->close(*controller);
        }
        return refusal(request.operation,
                       controller.has_value() ? Error::denied : controller.error());
    }
    if (other_key_active) {
        const auto stale = active_.find(request.route_id.value);
        if (stale != active_.end()) {
            close(stale, "key_replaced");
        }
    }
    if (active_.contains(request.route_id.value)) {
        log_seat_close("launch_conflict");
        processes_->close(*controller);
        return refusal(request.operation, Error::unavailable);
    }
    const auto inserted = active_.emplace(request.route_id.value, ActiveController{
                                                                      .master = std::move(*master),
                                                                      .controller = *controller,
                                                                  });
    const auto current = healthy(inserted.first->second);
    if (!current.has_value()) {
        close(inserted.first, "open_unhealthy");
        return refusal(request.operation, Error::unavailable);
    }
    return success(request.operation, SeatInboxManagementState::ready);
}

auto SeatInboxSupervisor::status(const SeatInboxManagementRequest &request)
    -> SeatInboxManagementWireResponse {
    if (enrolled(request) == nullptr) {
        return refusal(request.operation, Error::denied);
    }
    const auto active = active_.find(request.route_id.value);
    if (active == active_.end() ||
        active->second.master.selected_key.value != request.selected_key.value) {
        return success(request.operation, SeatInboxManagementState::closed);
    }
    const auto current = healthy(active->second);
    if (!current.has_value()) {
        close(active, "status");
        return refusal(request.operation, Error::unavailable);
    }
    return success(request.operation, SeatInboxManagementState::ready);
}

auto SeatInboxSupervisor::close_request(const SeatInboxManagementRequest &request)
    -> SeatInboxManagementWireResponse {
    if (enrolled(request) == nullptr) {
        return refusal(request.operation, Error::denied);
    }
    const auto active = active_.find(request.route_id.value);
    if (active != active_.end()) {
        close(active, "request");
    }
    return success(request.operation, SeatInboxManagementState::closed);
}

auto SeatInboxSupervisor::handle(const SeatInboxManagementRequest &request)
    -> SeatInboxManagementWireResponse {
    if (!nonzero(request.route_id.value) || request.selected_key.value.empty()) {
        return refusal(request.operation, Error::invalid_input);
    }
    switch (request.operation) {
    case SeatInboxManagementOperation::open:
        return open(request);
    case SeatInboxManagementOperation::status:
        return status(request);
    case SeatInboxManagementOperation::close:
        return close_request(request);
    }
    return refusal(request.operation, Error::unsupported_operation);
}

auto SeatInboxSupervisor::active_for_signing(const InboxRelayDiscovery &discovery)
    -> Result<std::pair<SeatInboxMasterLease, SeatInboxControllerLease>> {
    SeatInboxManagementRequest const selector{
        .operation = SeatInboxManagementOperation::status,
        .route_id = discovery.route_id,
        .selected_key = discovery.selected_key,
    };
    const RouteEnrollment *const route = enrolled(selector);
    if (route == nullptr || discovery.common_generation != route->route.policy_generation ||
        discovery.requester_broker.pinned_key != route->requester_broker.pinned_key ||
        discovery.seat_broker.pinned_key != route->seat_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    const auto active = active_.find(discovery.route_id.value);
    if (active != active_.end() &&
        active->second.master.selected_key.value != discovery.selected_key.value) {
        return std::unexpected{Error::denied};
    }
    if (active == active_.end() || !healthy(active->second).has_value()) {
        if (active != active_.end()) {
            close(active, "signing");
        }
        return std::unexpected{Error::unavailable};
    }
    return std::pair{active->second.master, active->second.controller};
}

auto SeatInboxSupervisor::tick() -> void {
    for (auto active = active_.begin(); active != active_.end();) {
        if (healthy(active->second).has_value()) {
            ++active;
            continue;
        }
        const auto expired = active++;
        close(expired, "tick");
    }
}

} // namespace omarchy::privilege

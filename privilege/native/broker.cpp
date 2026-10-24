#include "broker.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <expected>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {
[[nodiscard]] auto nonempty(const Bytes &value) noexcept -> bool { return !value.empty(); }

[[nodiscard]] auto valid_identity(const MachineIdentity &identity) noexcept -> bool {
    return nonempty(identity.pinned_key);
}

[[nodiscard]] auto valid_key(const HardwareKeyFingerprint &key) noexcept -> bool {
    return nonempty(key.value);
}

[[nodiscard]] auto id_less(const RouteId &left, const RouteId &right) noexcept -> bool {
    return std::ranges::lexicographical_compare(left.value, right.value);
}

[[nodiscard]] auto has_duplicate_route(const std::vector<RouteEnrollment> &routes) -> bool {
    std::vector<RouteId> identifiers;
    identifiers.reserve(routes.size());
    for (const RouteEnrollment &route : routes) {
        identifiers.push_back(route.route.id);
    }
    std::ranges::sort(identifiers, id_less);
    return std::ranges::adjacent_find(identifiers, [](const RouteId &left, const RouteId &right) {
               return left.value == right.value;
           }) != identifiers.end();
}

[[nodiscard]] auto route_is_valid(const RouteEnrollment &enrollment,
                                  const RootPolicyConfiguration &configuration) noexcept -> bool {
    const Route &route = enrollment.route;
    return route.profile.value == configuration.profile.value &&
           route.policy_generation == configuration.policy_generation &&
           valid_identity(route.requester) && valid_identity(route.target) &&
           valid_identity(route.seat) && valid_identity(enrollment.requester_broker) &&
           valid_identity(enrollment.target_broker) && valid_identity(enrollment.seat_broker) &&
           valid_key(route.selected_key) && !enrollment.allowed_keys.empty() &&
           !enrollment.caller_uids.empty() && !enrollment.administrator_uids.empty() &&
           route.remaining_lifetime > std::chrono::nanoseconds{0} &&
           route.remaining_lifetime <= configuration.limits.maximum_route_lifetime &&
           std::ranges::any_of(enrollment.allowed_keys,
                               [&route](const HardwareKeyFingerprint &key) {
                                   return key.value == route.selected_key.value;
                               }) &&
           std::ranges::all_of(enrollment.allowed_keys, valid_key);
}
} // namespace

RootPolicy::RootPolicy(BootIdentity boot_identity, ProfileId profile,
                       const PolicyGeneration policy_generation, BrokerLimits limits,
                       std::vector<RouteEnrollment> routes) noexcept
    : boot_identity_{std::move(boot_identity)}, profile_{std::move(profile)},
      policy_generation_{policy_generation}, limits_{limits}, routes_{std::move(routes)} {}

auto RootPolicy::create(RootPolicyConfiguration configuration) -> Result<RootPolicy> {
    if (!nonempty(configuration.boot_identity.value) || !nonempty(configuration.profile.value) ||
        configuration.policy_generation == 0U || configuration.routes.empty() ||
        configuration.limits.maximum_route_lifetime <= std::chrono::nanoseconds{0} ||
        configuration.limits.maximum_route_lifetime > Limits::maximum_route_duration ||
        configuration.limits.maximum_approval_lifetime <= std::chrono::nanoseconds{0} ||
        configuration.limits.maximum_approval_lifetime > Limits::maximum_approval_duration ||
        configuration.limits.maximum_pending_jobs_per_uid == 0U ||
        configuration.limits.maximum_pending_jobs_per_uid > Limits::maximum_pending_jobs_per_uid ||
        configuration.limits.maximum_active_routes_per_uid == 0U ||
        configuration.limits.maximum_active_routes_per_uid >
            Limits::maximum_active_routes_per_uid ||
        has_duplicate_route(configuration.routes) ||
        !std::ranges::all_of(configuration.routes, [&configuration](const RouteEnrollment &route) {
            return route_is_valid(route, configuration);
        })) {
        return std::unexpected{Error::denied};
    }
    return RootPolicy{std::move(configuration.boot_identity), std::move(configuration.profile),
                      configuration.policy_generation, configuration.limits,
                      std::move(configuration.routes)};
}

auto RootPolicy::find_route(const RouteId &id) const noexcept -> const RouteEnrollment * {
    const auto found = std::ranges::find_if(
        routes_, [&id](const RouteEnrollment &route) { return route.route.id.value == id.value; });
    return found == routes_.end() ? nullptr : &*found;
}

auto request_payload_matches_operation(const Request &request) noexcept -> bool {
    switch (request.operation) {
    case BrokerOperation::open:
        return std::holds_alternative<OpenRequest>(request.payload);
    case BrokerOperation::launch:
        return std::holds_alternative<LaunchRequest>(request.payload);
    case BrokerOperation::classify:
        return std::holds_alternative<ClassifyRequest>(request.payload);
    case BrokerOperation::prepare:
        return std::holds_alternative<PrepareRequest>(request.payload);
    case BrokerOperation::approve:
        return std::holds_alternative<ApproveRequest>(request.payload);
    case BrokerOperation::cancel:
        return std::holds_alternative<CancelRequest>(request.payload);
    case BrokerOperation::list:
        return std::holds_alternative<ListRequest>(request.payload);
    case BrokerOperation::status:
        return std::holds_alternative<StatusRequest>(request.payload);
    case BrokerOperation::close:
        return std::holds_alternative<CloseRequest>(request.payload);
    }
    return false;
}

auto route_enrollment_allows(const RouteEnrollment &route, const UserId caller_uid,
                             const HardwareKeyFingerprint &key) noexcept -> bool {
    return std::ranges::find(route.caller_uids, caller_uid) != route.caller_uids.end() &&
           std::ranges::any_of(route.allowed_keys, [&key](const HardwareKeyFingerprint &candidate) {
               return candidate.value == key.value;
           });
}

} // namespace omarchy::privilege

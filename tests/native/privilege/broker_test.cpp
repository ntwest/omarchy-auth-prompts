#include "broker.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <iostream>
#include <string_view>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {
[[nodiscard]] auto bytes(const char *text) -> privilege::Bytes {
  privilege::Bytes result;
  while (*text != '\0') {
    result.push_back(static_cast<std::byte>(*text));
    ++text;
  }
  return result;
}

[[nodiscard]] auto route_id(const std::byte value) -> privilege::RouteId {
  privilege::RouteId result;
  result.value.front() = value;
  return result;
}

[[nodiscard]] auto key(const char *value) -> privilege::HardwareKeyFingerprint {
  return {.value = bytes(value)};
}

[[nodiscard]] auto identity(const char *value) -> privilege::MachineIdentity {
  return {.pinned_key = bytes(value)};
}

[[nodiscard]] auto enrollment(const std::byte identifier)
    -> privilege::RouteEnrollment {
  const auto selected_key = key("SHA256:fixture-0406");
  return {
      .route =
          {
              .id = route_id(identifier),
              .profile = {.value = bytes("profile-v1")},
              .requester = identity("requester-host"),
              .target = identity("target-host"),
              .seat = identity("seat-host"),
              .selected_key = selected_key,
              .policy_generation = 1U,
              .remaining_lifetime = std::chrono::seconds{600},
          },
      .requester_broker = identity("requester-broker"),
      .target_broker = identity("target-broker"),
      .seat_broker = identity("seat-broker"),
      .allowed_keys = {selected_key, key("SHA256:fixture-0407")},
      .caller_uids = {1'000U},
      .administrator_uids = {1'000U},
  };
}

[[nodiscard]] auto configuration() -> privilege::RootPolicyConfiguration {
  privilege::RootPolicyConfiguration result;
  result.boot_identity = {.value = bytes("boot-identity")};
  result.profile = {.value = bytes("profile-v1")};
  result.policy_generation = 1U;
  result.routes = {enrollment(std::byte{0x01}), enrollment(std::byte{0x02})};
  return result;
}

[[nodiscard]] auto check(const bool condition, const std::string_view name)
    -> bool {
  if (!condition) {
    std::cerr << "failed: " << name << '\n';
  }
  return condition;
}

[[nodiscard]] auto policy_accepts_enrolled_routes() -> bool {
  auto policy = privilege::RootPolicy::create(configuration());
  if (!policy.has_value()) {
    return check(false, "valid root policy accepted");
  }
  const auto *first = policy->find_route(route_id(std::byte{0x01}));
  const auto *missing = policy->find_route(route_id(std::byte{0x0F}));
  return check(first != nullptr, "route lookup") &&
         check(missing == nullptr, "unknown route refused") &&
         check(privilege::route_enrollment_allows(*first, 1'000U,
                                                  key("SHA256:fixture-0406")),
               "enrolled 0406 admitted") &&
         check(privilege::route_enrollment_allows(*first, 1'000U,
                                                  key("SHA256:fixture-0407")),
               "enrolled 0407 admitted") &&
         check(!privilege::route_enrollment_allows(*first, 1'001U,
                                                   key("SHA256:fixture-0406")),
               "caller UID cannot be supplied") &&
         check(!privilege::route_enrollment_allows(*first, 1'000U,
                                                   key("SHA256:untrusted")),
               "key cannot be substituted");
}

[[nodiscard]] auto policy_refuses_invalid_enrollment() -> bool {
  auto duplicate = configuration();
  duplicate.routes[1].route.id = duplicate.routes[0].route.id;
  auto excess_route_lifetime = configuration();
  excess_route_lifetime.routes[0].route.remaining_lifetime =
      std::chrono::hours{25};
  auto missing_key = configuration();
  missing_key.routes[0].allowed_keys.clear();
  auto mismatched_profile = configuration();
  mismatched_profile.routes[0].route.profile.value = bytes("another-profile");
  auto excessive_pending = configuration();
  excessive_pending.limits.maximum_pending_jobs_per_uid =
      privilege::Limits::maximum_pending_jobs_per_uid + 1U;
  return check(!privilege::RootPolicy::create(std::move(duplicate)).has_value(),
               "duplicate route IDs refused") &&
         check(!privilege::RootPolicy::create(std::move(excess_route_lifetime))
                    .has_value(),
               "route lifetime cap enforced") &&
         check(
             !privilege::RootPolicy::create(std::move(missing_key)).has_value(),
             "route without enrolled keys refused") &&
         check(!privilege::RootPolicy::create(std::move(mismatched_profile))
                    .has_value(),
               "route profile replacement refused") &&
         check(!privilege::RootPolicy::create(std::move(excessive_pending))
                    .has_value(),
               "pending cap enforced");
}

[[nodiscard]] auto request_operation_is_closed() -> bool {
  const privilege::Request matching{
      .operation = privilege::BrokerOperation::open,
      .payload =
          privilege::OpenRequest{
              .route_id = route_id(std::byte{0x01}),
              .requested_lifetime = std::chrono::seconds{600},
              .selected_key = key("SHA256:fixture-0406"),
          },
  };
  const privilege::Request mismatched{
      .operation = privilege::BrokerOperation::approve,
      .payload =
          privilege::OpenRequest{
              .route_id = route_id(std::byte{0x01}),
              .requested_lifetime = std::chrono::seconds{600},
              .selected_key = key("SHA256:fixture-0406"),
          },
  };
  return check(privilege::request_payload_matches_operation(matching),
               "matching typed operation accepted") &&
         check(!privilege::request_payload_matches_operation(mismatched),
               "arbitrary operation/payload pairing refused");
}
} // namespace

auto main() -> int {
  return policy_accepts_enrolled_routes() &&
                 policy_refuses_invalid_enrollment() &&
                 request_operation_is_closed()
             ? 0
             : 1;
}

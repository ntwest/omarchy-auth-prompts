#include "status_runtime.hpp"

#include "broker.hpp"
#include "status_protocol.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <string_view>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool value, const std::string_view label) -> bool {
    if (!value) {
        std::cerr << "failed: " << label << '\n';
    }
    return value;
}

[[nodiscard]] auto nonzero(const privilege::Nonce &nonce) -> bool {
    return std::ranges::any_of(nonce.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto system_nonce_is_full_length_and_nonzero() -> bool {
    privilege::SystemStatusNonceSource source;
    const auto first = source.next();
    const auto second = source.next();
    return check(first.has_value() && second.has_value(), "getrandom supplies two nonces") &&
           check(first->value.size() == 32U && second->value.size() == 32U,
                 "status nonces are 256-bit") &&
           check(nonzero(*first) && nonzero(*second), "status nonces reject the all-zero value") &&
           check(first->value != second->value, "status nonce samples are distinct");
}

[[nodiscard]] auto steady_clock_is_monotonic_and_nonnegative() -> bool {
    const privilege::SteadyStatusClock clock;
    const auto before = clock.now();
    const auto after = clock.now();
    return check(before >= std::chrono::nanoseconds{0}, "status clock is nonnegative") &&
           check(after >= before, "status clock does not move backward");
}

[[nodiscard]] auto bytes(const char *text) -> privilege::Bytes {
    privilege::Bytes value;
    while (*text != '\0') {
        // INVARIANT: This fixture passes ASCII string literals, whose code units fit in a byte.
        value.push_back(static_cast<std::byte>(*text));
        ++text;
    }
    return value;
}

[[nodiscard]] auto identity(const std::byte first) -> privilege::MachineIdentity {
    privilege::MachineIdentity value;
    value.pinned_key.resize(32U, std::byte{});
    value.pinned_key.front() = first;
    return value;
}

[[nodiscard]] auto broker_identity(const std::byte first) -> privilege::MachineIdentity {
    constexpr std::array<unsigned char, 19U> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    privilege::MachineIdentity value;
    value.pinned_key.reserve(header.size() + 32U);
    for (const unsigned char byte : header) {
        // INVARIANT: An unsigned char is in the representable range of std::byte.
        value.pinned_key.push_back(static_cast<std::byte>(byte));
    }
    const auto start = std::to_integer<unsigned int>(first);
    for (unsigned int offset{}; offset < 32U; ++offset) {
        // INVARIANT: Fixture callers pass first at most 11, so start + offset is at most 42.
        value.pinned_key.push_back(static_cast<std::byte>(start + offset));
    }
    return value;
}

[[nodiscard]] auto route_id(const std::byte first) -> privilege::RouteId {
    privilege::RouteId value{};
    value.value.front() = first;
    return value;
}

[[nodiscard]] auto policy_with_two_target_pins() -> privilege::Result<privilege::RootPolicy> {
    const privilege::BrokerLimits limits{};
    const auto route = [](const std::byte id, const std::byte target_pin) {
        const privilege::Route value{
            .id = route_id(id),
            .profile = {.value = bytes("profile")},
            .requester = identity(std::byte{1}),
            .target = identity(std::byte{2}),
            .seat = identity(std::byte{3}),
            .selected_key = {.value = bytes("key")},
            .policy_generation = 1U,
            .remaining_lifetime = std::chrono::seconds{60},
        };
        return privilege::RouteEnrollment{
            .route = value,
            .requester_broker = broker_identity(std::byte{4}),
            .target_broker = broker_identity(target_pin),
            .seat_broker = broker_identity(std::byte{5}),
            .allowed_keys = {value.selected_key},
            .caller_uids = {1000U},
            .administrator_uids = {1000U},
        };
    };
    return privilege::RootPolicy::create({
        .boot_identity = {.value = privilege::Bytes(32U, std::byte{6})},
        .profile = {.value = bytes("profile")},
        .policy_generation = 1U,
        .limits = limits,
        .routes = {route(std::byte{7}, std::byte{8}), route(std::byte{9}, std::byte{10})},
        .displayed_keys = {},
    });
}

class FixturePolicyReader final : public privilege::StatusRuntimePolicyReader {
  public:
    explicit FixturePolicyReader(privilege::RootPolicy source) noexcept
        : value{std::move(source)} {}

    [[nodiscard]] auto load() const -> privilege::Result<privilege::RootPolicy> override {
        return value;
    }

    privilege::RootPolicy value;
};

[[nodiscard]] auto route_pins_and_policy_drift_are_not_interchangeable() -> bool {
    const auto policy = policy_with_two_target_pins();
    if (!policy.has_value()) {
        return false;
    }
    const privilege::StatusRuntimeConfiguration configuration{
        .policy_path = "/etc/omarchy-privilege/policy.json",
        .signing_key = "/var/lib/omarchy-privilege/status-key",
    };
    const auto first =
        privilege::status_runtime_session_policy(*policy, route_id(std::byte{7}), configuration);
    const auto second =
        privilege::status_runtime_session_policy(*policy, route_id(std::byte{9}), configuration);
    const privilege::StatusProof proof{
        .request_id = {.value = {std::byte{1}}},
        .route_id = route_id(std::byte{9}),
        .target_nonce = {.value = {std::byte{2}}},
        .challenge_digest = {.value = privilege::Bytes(32U, std::byte{3})},
        .requester_broker = policy->routes().back().requester_broker,
        .requester_uid = 1000U,
    };
    const auto proof_bytes = privilege::encode_status_proof(proof);
    const auto decoded_proof = proof_bytes.has_value()
                                   ? privilege::decode_status_proof(*proof_bytes)
                                   : privilege::Result<privilege::StatusProof>{
                                         std::unexpected{privilege::Error::invalid_input}};
    const auto proof_session = decoded_proof.has_value()
                                   ? privilege::status_runtime_session_policy(
                                         *policy, decoded_proof->route_id, configuration)
                                   : privilege::Result<privilege::StatusSessionPolicy>{
                                         std::unexpected{privilege::Error::invalid_input}};
    auto changed_routes = policy->routes();
    changed_routes.front().target_broker = broker_identity(std::byte{11});
    const auto changed = privilege::RootPolicy::create({
        .boot_identity = policy->boot_identity(),
        .profile = policy->profile(),
        .policy_generation = policy->policy_generation(),
        .limits = policy->limits(),
        .routes = std::move(changed_routes),
        .displayed_keys = {},
    });
    if (!changed.has_value()) {
        return false;
    }
    FixturePolicyReader reader{*policy};
    const privilege::StatusRuntimePolicyGate gate{*policy, reader};
    const auto before_drift = gate.ready();
    reader.value = *changed;
    const auto after_drift = gate.ready();
    return check(first.has_value() && second.has_value(),
                 "both enrolled routes produce sessions") &&
           check(first->target_broker.pinned_key ==
                     policy->routes().front().target_broker.pinned_key,
                 "first route keeps its own target broker pin") &&
           check(second->target_broker.pinned_key ==
                     policy->routes().back().target_broker.pinned_key,
                 "second route keeps its own target broker pin") &&
           check(proof_session.has_value() && proof_session->target_broker.pinned_key ==
                                                  policy->routes().back().target_broker.pinned_key,
                 "decoded proof selects its enrolled route session") &&
           check(first->target_broker.pinned_key != second->target_broker.pinned_key,
                 "route target pins cannot be borrowed") &&
           check(!privilege::status_runtime_policy_matches(*policy, *changed),
                 "changed root policy differs exactly") &&
           check(before_drift.has_value() && !after_drift.has_value() &&
                     after_drift.error() == privilege::Error::denied,
                 "injected root policy drift blocks recovery") &&
           check(!privilege::status_runtime_session_policy(*policy, route_id(std::byte{12}),
                                                           configuration)
                      .has_value(),
                 "unknown proof route has no session");
}

[[nodiscard]] auto status_runtime_policy_match_sees_seat_key_choice() -> bool {
    const auto policy = policy_with_two_target_pins();
    if (!policy.has_value()) {
        return false;
    }
    auto flipped_routes = policy->routes();
    flipped_routes.front().seat_key_choice = !flipped_routes.front().seat_key_choice;
    const auto flipped = privilege::RootPolicy::create({
        .boot_identity = policy->boot_identity(),
        .profile = policy->profile(),
        .policy_generation = policy->policy_generation(),
        .limits = policy->limits(),
        .routes = std::move(flipped_routes),
        .displayed_keys = {},
    });
    return check(flipped.has_value(), "flag-flipped policy builds") &&
           check(privilege::status_runtime_policy_matches(*policy, *policy),
                 "identical policies match") &&
           check(!privilege::status_runtime_policy_matches(*policy, *flipped),
                 "a policy differing only in seat_key_choice does not match");
}

} // namespace

auto main() -> int {
    return system_nonce_is_full_length_and_nonzero() &&
                   steady_clock_is_monotonic_and_nonnegative() &&
                   route_pins_and_policy_drift_are_not_interchangeable() &&
                   status_runtime_policy_match_sees_seat_key_choice()
               ? 0
               : 1;
}

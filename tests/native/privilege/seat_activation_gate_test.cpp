#include "seat_activation_gate.hpp"

#include "activation_transaction.hpp"
#include "current_policy_witness.hpp"

#include <cstddef>
#include <iostream>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto witness() -> privilege::CurrentPolicyWitness {
    return {
        .profile = {.value = privilege::Bytes(64U, std::byte{'a'})},
        .profile_epoch = 7U,
        .authority_instance_generation = 7U,
        .root_policy_generation = 7U,
        .boot = {.value = privilege::Bytes(32U, std::byte{'b'})},
        .root_policy_digest = privilege::Bytes(32U, std::byte{'c'}),
        .public_enrollment_digest = privilege::Bytes(32U, std::byte{'d'}),
        .authority_record_digest = privilege::Bytes(32U, std::byte{'e'}),
    };
}

[[nodiscard]] auto fixture_gate_accepts_only_matching_acknowledgement() -> bool {
    const auto current = witness();
    const privilege::ActivationTransaction acknowledged{
        .state = privilege::ActivationTransactionState::acknowledged,
        .witness = current,
    };
    const privilege::ActivationTransaction pending{
        .state = privilege::ActivationTransactionState::pending,
        .witness = current,
    };
    auto changed_policy = current;
    changed_policy.root_policy_digest.front() = std::byte{'x'};
    auto changed_authority = current;
    changed_authority.authority_record_digest.front() = std::byte{'x'};

    return check(privilege::SeatActivationGateTestAccess::matches(current, acknowledged),
                 "matching acknowledged transaction opens seat gate") &&
           check(!privilege::SeatActivationGateTestAccess::matches(current, pending),
                 "pending transaction keeps seat gate closed") &&
           check(!privilege::SeatActivationGateTestAccess::matches(changed_policy, acknowledged),
                 "policy drift keeps seat gate closed") &&
           check(!privilege::SeatActivationGateTestAccess::matches(changed_authority, acknowledged),
                 "authority drift keeps seat gate closed");
}

} // namespace

auto main() -> int { return fixture_gate_accepts_only_matching_acknowledgement() ? 0 : 1; }

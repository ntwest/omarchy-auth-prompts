#include "seat_activation_gate.hpp"

#include "activation_transaction.hpp"
#include "current_policy_witness.hpp"
#include "lifecycle_lock.hpp"
#include "types.hpp"

#include <expected>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto matches(const CurrentPolicyWitness &current,
                           const ActivationTransaction &transaction) noexcept -> bool {
    return transaction.state == ActivationTransactionState::acknowledged &&
           current_policy_witnesses_match(current, transaction.witness);
}

} // namespace

auto SeatActivationGate::verify() -> Result<void> {
    const auto lock = acquire_lifecycle_write_lock();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto current = verify_published_witness_for_active_handoff_with_lock(*lock);
    const auto transaction = read_activation_transaction();
    if (!current.has_value() || !transaction.has_value() || !matches(*current, *transaction)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

#ifdef OMARCHY_PRIVILEGE_SEAT_ACTIVATION_GATE_TEST_HARNESS
auto SeatActivationGateTestAccess::matches(const CurrentPolicyWitness &current,
                                           const ActivationTransaction &transaction) noexcept
    -> bool {
    return ::omarchy::privilege::matches(current, transaction);
}
#endif

} // namespace omarchy::privilege

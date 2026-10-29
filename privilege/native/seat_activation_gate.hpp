#pragma once

#include "types.hpp"

namespace omarchy::privilege {

class SeatActivationGate final {
  public:
    // Freshly reads the root-owned enabled authority witness and its durable transaction. This
    // is a per-request proof; successful startup never grants a later approval or signature.
    [[nodiscard]] static auto verify() -> Result<void>;
};

#ifdef OMARCHY_PRIVILEGE_SEAT_ACTIVATION_GATE_TEST_HARNESS
struct ActivationTransaction;
struct CurrentPolicyWitness;

class SeatActivationGateTestAccess final {
  public:
    [[nodiscard]] static auto matches(const CurrentPolicyWitness &current,
                                      const ActivationTransaction &transaction) noexcept -> bool;
};
#endif

} // namespace omarchy::privilege

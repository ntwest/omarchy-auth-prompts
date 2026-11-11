#pragma once

#include "current_policy_witness.hpp"

#include <string>
#include <string_view>

namespace omarchy::privilege {

enum class ActivationTransactionState {
    pending,
    acknowledged,
};

struct ActivationTransaction final {
    ActivationTransactionState state{ActivationTransactionState::pending};
    CurrentPolicyWitness witness;
};

[[nodiscard]] auto encode_activation_transaction(const ActivationTransaction &transaction)
    -> Result<std::string>;
[[nodiscard]] auto parse_activation_transaction(std::string_view contents)
    -> Result<ActivationTransaction>;

// This only persists a root-owned record. It performs no admission decision.
[[nodiscard]] auto write_activation_transaction(const ActivationTransaction &transaction)
    -> Result<void>;
[[nodiscard]] auto read_activation_transaction() -> Result<ActivationTransaction>;
// Writes only a fresh, fully matched pending record while retaining the root lifecycle lock. It
// does not publish enabled mode, construct active runtime capabilities, or open admission.
[[nodiscard]] auto begin_pending_activation_transaction() -> Result<ActivationTransaction>;

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS
class LifecycleRecordTestAccess final {
  public:
    [[nodiscard]] static auto write_witness(const LifecycleRecordTestPaths &paths,
                                            const CurrentPolicyWitness &witness) -> Result<void>;
    [[nodiscard]] static auto read_witness(const LifecycleRecordTestPaths &paths)
        -> Result<CurrentPolicyWitness>;
    // Fixture-only publication check that models a complete evidence refresh before rename.
    [[nodiscard]] static auto publish_witness_if_current(const LifecycleRecordTestPaths &paths,
                                                         const CurrentPolicyWitness &captured,
                                                         const CurrentPolicyWitness &refreshed)
        -> Result<void>;
    [[nodiscard]] static auto write_transaction(const LifecycleRecordTestPaths &paths,
                                                const ActivationTransaction &transaction)
        -> Result<void>;
    [[nodiscard]] static auto read_transaction(const LifecycleRecordTestPaths &paths)
        -> Result<ActivationTransaction>;
    // Uninstalled fixture seam for the production pending-write ordering: secure published
    // witness read, two matching fresh captures, a closed-broker proof, atomic write, then
    // secure transaction reread.
    [[nodiscard]] static auto begin_pending_transaction(const LifecycleRecordTestPaths &paths,
                                                        const CurrentPolicyWitness &captured,
                                                        const CurrentPolicyWitness &refreshed,
                                                        const Result<void> &closed_broker)
        -> Result<ActivationTransaction>;
};
#endif

} // namespace omarchy::privilege

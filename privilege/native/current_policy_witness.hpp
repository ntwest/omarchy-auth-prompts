#pragma once

#include "lifecycle_lock.hpp"

#include <filesystem>
#include <string>
#include <string_view>

namespace omarchy::privilege {

class PreparedAuthorityInstance;
class RootPolicy;

struct CurrentPolicyWitness final {
    ProfileId profile;
    PolicyGeneration profile_epoch{};
    PolicyGeneration authority_instance_generation{};
    PolicyGeneration root_policy_generation{};
    BootIdentity boot;
    Bytes root_policy_digest;
    Bytes public_enrollment_digest;
    Bytes authority_record_digest;
};

[[nodiscard]] auto encode_current_policy_witness(const CurrentPolicyWitness &witness)
    -> Result<std::string>;
[[nodiscard]] auto parse_current_policy_witness(std::string_view contents)
    -> Result<CurrentPolicyWitness>;

// Captures only root-owned, freshly verified maintenance evidence. It does not admit requests.
[[nodiscard]] auto capture_current_policy_witness() -> Result<CurrentPolicyWitness>;
// The caller retains the existing root lifecycle lock for the entire transaction. This avoids
// reopening the lock while an exclusive operation is already in progress.
[[nodiscard]] auto capture_current_policy_witness_with_lock(const LifecycleWriteLock &lock)
    -> Result<CurrentPolicyWitness>;
[[nodiscard]] auto read_published_current_policy_witness_with_lock(const LifecycleWriteLock &lock)
    -> Result<CurrentPolicyWitness>;
// Revalidates the published closed-runtime witness against fresh enabled-only authority, root
// policy, enrollment, boot, and epoch evidence while the caller retains the lifecycle write lock.
// It returns no active capability and never opens admission.
[[nodiscard]] auto
verify_published_witness_for_active_handoff_with_lock(const LifecycleWriteLock &lock)
    -> Result<CurrentPolicyWitness>;
// Active broker requests validate the same evidence while sharing the launcher's lease.
[[nodiscard]] auto verify_published_active_witness_with_lock(const LifecycleReadLock &lock)
    -> Result<CurrentPolicyWitness>;
[[nodiscard]] auto current_policy_witnesses_match(const CurrentPolicyWitness &left,
                                                  const CurrentPolicyWitness &right) -> bool;
// Publishes the captured witness at its fixed root-owned path. It does not admit requests.
[[nodiscard]] auto publish_current_policy_witness() -> Result<void>;
// Publishes only evidence that freshly matches the retained closed-runtime bindings. It does not
// admit requests or convert a prepared authority into an active authority.
[[nodiscard]] auto publish_current_policy_witness(const RootPolicy &policy,
                                                  const PreparedAuthorityInstance &prepared)
    -> Result<void>;

namespace detail {
[[nodiscard]] auto same_root_policy_for_testing(const RootPolicy &left, const RootPolicy &right)
    -> bool;
} // namespace detail

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS
struct LifecycleRecordTestPaths final {
    std::filesystem::path witness;
    std::filesystem::path transaction;
};
#endif

} // namespace omarchy::privilege

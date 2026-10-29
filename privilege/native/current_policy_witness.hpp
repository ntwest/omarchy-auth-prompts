#pragma once

#include "types.hpp"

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
// Publishes the captured witness at its fixed root-owned path. It does not admit requests.
[[nodiscard]] auto publish_current_policy_witness() -> Result<void>;
// Publishes only evidence that freshly matches the retained closed-runtime bindings. It does not
// admit requests or convert a prepared authority into an active authority.
[[nodiscard]] auto publish_current_policy_witness(const RootPolicy &policy,
                                                  const PreparedAuthorityInstance &prepared)
    -> Result<void>;

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS
struct LifecycleRecordTestPaths final {
    std::filesystem::path witness;
    std::filesystem::path transaction;
};
#endif

} // namespace omarchy::privilege

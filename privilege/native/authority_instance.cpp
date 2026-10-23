#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <expected>

namespace omarchy::privilege {

auto activate_profile(const ProfileManifest &manifest) -> Result<AuthorityInstance> {
    if (manifest.image_digest.size() != 32U || manifest.verity_digest.size() != 32U ||
        manifest.reviewed_non_retention_evidence.empty() || manifest.mappings.empty()) {
        return std::unexpected{Error::invalid_input};
    }

    // Authority activation requires the guest-only stock service transition and D-Bus proof.
    return std::unexpected{Error::unavailable};
}

auto verify_instance(const AuthorityInstance &instance) -> Result<void> {
    if (instance.profile.value.empty() || instance.authority_process.pid <= 0 ||
        instance.authority_process.start_identity == 0U || instance.mount_namespace == 0U ||
        instance.system_bus_owner.empty() || instance.policy_snapshot_digest.size() != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    return std::unexpected{Error::unavailable};
}

auto enter_maintenance() -> Result<void> {
    // Never mutate a host service from the library; the root-only guest transition owns it.
    return std::unexpected{Error::unavailable};
}

} // namespace omarchy::privilege

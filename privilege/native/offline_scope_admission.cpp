#include "offline_scope_admission.hpp"

#include "scope.hpp"
#include "types.hpp"

namespace omarchy::privilege {

auto classify_offline_scope_peer(const KernelPeer &peer) -> Result<OfflineScopeAdmission> {
    const auto persisted = classify_persisted_scope_peer(peer);
    if (!persisted.has_value() || *persisted != PersistedScopePeerDisposition::unscoped) {
        return OfflineScopeAdmission::refuse;
    }
    return OfflineScopeAdmission::unscoped;
}

} // namespace omarchy::privilege

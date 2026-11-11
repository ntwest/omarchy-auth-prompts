#pragma once

#include "scope.hpp"
#include "types.hpp"

#include <cstdint>

namespace omarchy::privilege {

// This result is deliberately two-valued.  A recovery caller is admitted only after a complete,
// root-owned scan proves it is outside every persisted scope.
enum class OfflineScopeAdmission : std::uint8_t {
    unscoped,
    refuse,
};

[[nodiscard]] auto classify_offline_scope_peer(const KernelPeer &peer)
    -> Result<OfflineScopeAdmission>;

} // namespace omarchy::privilege

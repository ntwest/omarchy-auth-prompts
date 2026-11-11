#pragma once

#include "broker_server.hpp"

#include <utility>

namespace omarchy::privilege {

// Opens only the fixed production Broker endpoint. The returned process identity is captured
// from the Unix socket peer and is not represented in the lifecycle wire response.
[[nodiscard]] auto request_lifecycle_settlement(LifecycleSettlementOperation operation)
    -> Result<LifecycleSettlementStatus>;

// Closure-only status from the same fixed root Broker. It grants no active authority.
[[nodiscard]] auto request_root_maintenance_status()
    -> Result<std::pair<ProcessIdentity, BrokerMaintenanceStatus>>;

} // namespace omarchy::privilege

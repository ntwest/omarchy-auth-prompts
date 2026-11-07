#pragma once

#include "broker_server.hpp"

namespace omarchy::privilege {

// Opens only the fixed production Broker endpoint. The returned process identity is captured
// from the Unix socket peer and is not represented in the lifecycle wire response.
[[nodiscard]] auto request_lifecycle_settlement(LifecycleSettlementOperation operation)
    -> Result<LifecycleSettlementStatus>;

} // namespace omarchy::privilege

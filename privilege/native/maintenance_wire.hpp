#pragma once

#include "broker.hpp"
#include "broker_wire.hpp"

#include <variant>

namespace omarchy::privilege {

// PMNT\x01 is a root-only fixed request with no payload. PMNA\x01 returns lifecycle progress;
// it is not proof that authentication settled. PMNR\x01 plus Error is a typed refusal.
struct MaintenanceWireRefusal final {
    Error error{Error::denied};
};

using MaintenanceWireReply = std::variant<BrokerMaintenanceStatus, MaintenanceWireRefusal>;

[[nodiscard]] auto is_maintenance_wire_candidate(ByteView frame) -> bool;
[[nodiscard]] auto is_maintenance_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto encode_maintenance_wire_request() -> Result<Bytes>;
[[nodiscard]] auto decode_maintenance_wire_request(ByteView frame,
                                                   const BrokerPacketMetadata &metadata)
    -> Result<void>;
[[nodiscard]] auto encode_maintenance_wire_response(const BrokerMaintenanceStatus &status)
    -> Result<Bytes>;
[[nodiscard]] auto encode_maintenance_wire_response(const MaintenanceWireRefusal &refusal)
    -> Result<Bytes>;
[[nodiscard]] auto decode_maintenance_wire_response(ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<MaintenanceWireReply>;

} // namespace omarchy::privilege

#pragma once

#include "broker_wire.hpp"
#include "types.hpp"

namespace omarchy::privilege {

// TATQ\x01 transfers exactly one held local authentication-turn descriptor for one prepared
// target job. It is deliberately separate from PTX, whose frames never carry descriptors.
struct TargetAuthenticationTurnWireRequest final {
    RequestId request_id;
    RouteId route_id;
};

[[nodiscard]] auto is_target_authentication_turn_wire_candidate(ByteView frame) -> bool;
[[nodiscard]] auto
decode_target_authentication_turn_wire_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<TargetAuthenticationTurnWireRequest>;
[[nodiscard]] auto encode_target_authentication_turn_wire_response(Result<void> result)
    -> Result<Bytes>;

} // namespace omarchy::privilege

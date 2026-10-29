#pragma once

#include "broker_wire.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <chrono>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

struct InteractiveLaunchPrepared final {
    RouteId route_id;
    RequestId scope_id;
    Nonce acknowledgement_nonce;
    UserId uid{};
    ProcessIdentity launcher;
    std::chrono::nanoseconds remaining_lifetime{};
};

struct InteractiveWireRefusal final {
    Error error{Error::denied};
};

using InteractiveLaunchReply = std::variant<InteractiveLaunchPrepared, InteractiveWireRefusal>;

struct InteractiveLaunchAcknowledgement final {
    RequestId scope_id;
    RouteId route_id;
    Nonce acknowledgement_nonce;
    ProcessIdentity launcher;
};

struct InteractiveReleaseConfirmed final {
    RouteId route_id;
    RequestId scope_id;
    Nonce acknowledgement_nonce;
    ProcessIdentity launcher;
};

using InteractiveReleaseReply = std::variant<InteractiveReleaseConfirmed, InteractiveWireRefusal>;

struct InteractiveExitQuery final {
    RouteId route_id;
    RequestId scope_id;
};

struct InteractiveExitRunning final {};
struct InteractiveExitExited final {
    std::uint8_t exit_code{};
};
struct InteractiveExitSignaled final {
    std::uint8_t signal{};
};
struct InteractiveExitUnknown final {};
using InteractiveExitState = std::variant<InteractiveExitRunning, InteractiveExitExited,
                                          InteractiveExitSignaled, InteractiveExitUnknown>;

struct InteractiveExitRecord final {
    RouteId route_id;
    RequestId scope_id;
    ProcessIdentity launcher;
    InteractiveExitState state;
};

using InteractiveExitReply = std::variant<InteractiveExitRecord, InteractiveWireRefusal>;

[[nodiscard]] auto is_interactive_launch_request(ByteView frame) -> bool;
[[nodiscard]] auto is_interactive_launch_acknowledgement(ByteView frame) -> bool;
[[nodiscard]] auto is_interactive_exit_query(ByteView frame) -> bool;
[[nodiscard]] auto encode_interactive_launch_request(const RouteId &route_id,
                                                     const InteractiveLaunchRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_interactive_launch_request(ByteView frame,
                                                     const BrokerPacketMetadata &metadata)
    -> Result<std::pair<RouteId, InteractiveLaunchRequest>>;

[[nodiscard]] auto encode_interactive_launch_reply(const InteractiveLaunchReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_interactive_launch_reply(ByteView frame,
                                                   const BrokerPacketMetadata &metadata)
    -> Result<InteractiveLaunchReply>;

[[nodiscard]] auto
encode_interactive_launch_acknowledgement(const InteractiveLaunchAcknowledgement &acknowledgement)
    -> Result<Bytes>;
[[nodiscard]] auto decode_interactive_launch_acknowledgement(ByteView frame,
                                                             const BrokerPacketMetadata &metadata)
    -> Result<InteractiveLaunchAcknowledgement>;

[[nodiscard]] auto encode_interactive_release_reply(const InteractiveReleaseReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_interactive_release_reply(ByteView frame,
                                                    const BrokerPacketMetadata &metadata)
    -> Result<InteractiveReleaseReply>;

[[nodiscard]] auto encode_interactive_exit_query(const InteractiveExitQuery &query)
    -> Result<Bytes>;
[[nodiscard]] auto decode_interactive_exit_query(ByteView frame,
                                                 const BrokerPacketMetadata &metadata)
    -> Result<InteractiveExitQuery>;
[[nodiscard]] auto encode_interactive_exit_reply(const InteractiveExitReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_interactive_exit_reply(ByteView frame,
                                                 const BrokerPacketMetadata &metadata)
    -> Result<InteractiveExitReply>;

} // namespace omarchy::privilege

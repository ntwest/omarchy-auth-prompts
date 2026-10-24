#pragma once

#include "broker.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <variant>

namespace omarchy::privilege {

struct BrokerPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// PRLR v1 is a separate local request class for the fixed scoped SSH relay.  It intentionally
// carries only the enrolled route identity; the broker selects the executable and receives the
// two stream descriptors from ancillary data.
struct ScopedRelayLaunchRequest final {
    RouteId route_id;
};

[[nodiscard]] auto is_scoped_relay_launch_request(ByteView frame) -> bool;
[[nodiscard]] auto encode_scoped_relay_launch_request(const ScopedRelayLaunchRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_scoped_relay_launch_request(ByteView frame,
                                                      const BrokerPacketMetadata &metadata)
    -> Result<ScopedRelayLaunchRequest>;

// The caller supplies kernel-reported packet metadata. Credential and process identity data are
// deliberately absent: the broker obtains those from SO_PASSCRED and pidfds, never this frame.
[[nodiscard]] auto decode_broker_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<Request>;
[[nodiscard]] auto encode_broker_request(const Request &request) -> Result<Bytes>;
// PRPS v1 status replies retain the request ID and encode one canonical outcome tag.
[[nodiscard]] auto encode_broker_status_response(const ExecutionResult &result) -> Result<Bytes>;

struct BrokerRouteLeaseInfo final {
    RouteId route_id;
    std::chrono::nanoseconds remaining_lifetime{};
    HardwareKeyFingerprint selected_key;
};
struct BrokerScopeRef final {
    RouteId route_id;
    RequestId scope_id;
    std::chrono::nanoseconds remaining_lifetime{};
};
struct BrokerRouteList final {
    std::vector<BrokerRouteLeaseInfo> leases;
};
using BrokerRouteReply =
    std::variant<BrokerRouteLeaseInfo, BrokerScopeRef, ScopeClassification, BrokerRouteList>;

[[nodiscard]] auto encode_broker_route_response(BrokerOperation operation, const Response &response,
                                                std::chrono::steady_clock::time_point now)
    -> Result<Bytes>;
[[nodiscard]] auto decode_broker_route_response(ByteView frame, BrokerOperation expected)
    -> Result<BrokerRouteReply>;
[[nodiscard]] auto encode_broker_error_response(BrokerOperation operation, Error error)
    -> Result<Bytes>;

} // namespace omarchy::privilege

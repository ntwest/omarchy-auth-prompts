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

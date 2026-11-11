#pragma once

#include "broker.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

struct BrokerPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// PRAQ/PRAA v1 is the dedicated local wire for a scoped relay's V2 origin
// activation and preflight. The process, cgroup, lease, and target route for
// preflight stay kernel-derived inside the broker; this wire never carries them.
struct OriginRelayActivateRequest final {
    RouteId route_id;
};

struct OriginRelayPreflightRequest final {
    RequestId request_id;
    ChallengeDigest invocation_digest;
};

using OriginRelayRequest = std::variant<OriginRelayActivateRequest, OriginRelayPreflightRequest>;

struct OriginRelayActivateSuccess final {
    RouteId route_id;
};

// These are the exact target-issued fields the requester broker needs to bind
// its POR. The relay's process identity and cgroup intentionally remain local.
struct OriginRelayPreflightSuccess final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
    ChallengeDigest invocation_digest;
};

struct OriginRelayRefusal final {
    std::uint8_t operation{};
    Error error{Error::denied};
};

using OriginRelayReply =
    std::variant<OriginRelayActivateSuccess, OriginRelayPreflightSuccess, OriginRelayRefusal>;

[[nodiscard]] auto is_origin_relay_request(ByteView frame) -> bool;
[[nodiscard]] auto is_origin_relay_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_origin_relay_request(const OriginRelayRequest &request) -> Result<Bytes>;
[[nodiscard]] auto decode_origin_relay_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<OriginRelayRequest>;
[[nodiscard]] auto encode_origin_relay_response(const OriginRelayReply &reply) -> Result<Bytes>;
[[nodiscard]] auto decode_origin_relay_response(ByteView frame,
                                                const BrokerPacketMetadata &metadata)
    -> Result<OriginRelayReply>;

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

// PRLA v1 is the dedicated local acknowledgement for PRLR v1. A successful launch carries the
// immutable route and newly-created scope identities, plus one pidfd sent separately. A refusal
// carries only the typed failure and never transfers a descriptor.
struct ScopedRelayLaunchSuccess final {
    RouteId route_id;
    RequestId scope_id;
};
struct ScopedRelayLaunchRefusal final {
    Error error{Error::denied};
};
using ScopedRelayLaunchReply = std::variant<ScopedRelayLaunchSuccess, ScopedRelayLaunchRefusal>;

[[nodiscard]] auto is_scoped_relay_launch_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_scoped_relay_launch_response(const ScopedRelayLaunchReply &reply)
    -> Result<Bytes>;
[[nodiscard]] auto decode_scoped_relay_launch_response(ByteView frame,
                                                       const BrokerPacketMetadata &metadata)
    -> Result<ScopedRelayLaunchReply>;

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

#pragma once

#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <variant>
#include <vector>

namespace omarchy::privilege {

enum class BrokerOperation : std::uint8_t {
    open,
    launch,
    classify,
    prepare,
    approve,
    cancel,
    list,
    status,
    close,
};

struct BrokerLimits final {
    std::chrono::nanoseconds maximum_route_lifetime{Limits::maximum_route_duration};
    std::chrono::nanoseconds maximum_approval_lifetime{Limits::maximum_approval_duration};
    std::size_t maximum_pending_jobs_per_uid{Limits::maximum_pending_jobs_per_uid};
    std::size_t maximum_active_routes_per_uid{Limits::maximum_active_routes_per_uid};
};

struct RouteEnrollment final {
    Route route;
    MachineIdentity requester_broker;
    MachineIdentity target_broker;
    MachineIdentity seat_broker;
    std::vector<HardwareKeyFingerprint> allowed_keys;
    std::vector<UserId> caller_uids;
    std::vector<UserId> administrator_uids;
};

struct RootPolicyConfiguration final {
    BootIdentity boot_identity;
    ProfileId profile;
    PolicyGeneration policy_generation{};
    BrokerLimits limits;
    std::vector<RouteEnrollment> routes;
};

class RootPolicy final {
  public:
    [[nodiscard]] static auto create(RootPolicyConfiguration configuration) -> Result<RootPolicy>;

    [[nodiscard]] auto boot_identity() const noexcept -> const BootIdentity & {
        return boot_identity_;
    }
    [[nodiscard]] auto profile() const noexcept -> const ProfileId & { return profile_; }
    [[nodiscard]] auto policy_generation() const noexcept -> PolicyGeneration {
        return policy_generation_;
    }
    [[nodiscard]] auto limits() const noexcept -> const BrokerLimits & { return limits_; }
    [[nodiscard]] auto routes() const noexcept -> const std::vector<RouteEnrollment> & {
        return routes_;
    }
    [[nodiscard]] auto find_route(const RouteId &id) const noexcept -> const RouteEnrollment *;

  private:
    RootPolicy(BootIdentity boot_identity, ProfileId profile, PolicyGeneration policy_generation,
               BrokerLimits limits, std::vector<RouteEnrollment> routes) noexcept;

    BootIdentity boot_identity_;
    ProfileId profile_;
    PolicyGeneration policy_generation_{};
    BrokerLimits limits_;
    std::vector<RouteEnrollment> routes_;
};

struct OpenRequest final {
    RouteId route_id;
    std::chrono::nanoseconds requested_lifetime{};
    HardwareKeyFingerprint selected_key;
};

struct LaunchRequest final {
    RouteId route_id;
    Argv argv;
};

struct ClassifyRequest final {};

struct PrepareRequest final {
    RequestId request_id;
    Invocation invocation;
};

struct ApproveRequest final {
    Approval approval;
};

struct CancelRequest final {
    RequestId request_id;
};

struct ListRequest final {};

struct StatusRequest final {
    RequestId request_id;
};

struct CloseRequest final {
    RouteId route_id;
};

using RequestPayload =
    std::variant<OpenRequest, LaunchRequest, ClassifyRequest, PrepareRequest, ApproveRequest,
                 CancelRequest, ListRequest, StatusRequest, CloseRequest>;

struct Request final {
    BrokerOperation operation{BrokerOperation::status};
    RequestPayload payload;
};

struct OriginAttestation final {
    RouteId route_id;
    RequestId request_id;
    Nonce target_nonce;
    ProcessIdentity requester_caller;
    ChallengeDigest invocation_digest;
    MachineIdentity requester_broker;
    Bytes signature;
};

[[nodiscard]] auto request_payload_matches_operation(const Request &request) noexcept -> bool;
[[nodiscard]] auto route_enrollment_allows(const RouteEnrollment &route, UserId caller_uid,
                                           const HardwareKeyFingerprint &key) noexcept -> bool;

} // namespace omarchy::privilege

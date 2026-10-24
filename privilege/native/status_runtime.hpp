#pragma once

#include "authority_instance.hpp"
#include "broker.hpp"
#include "outcomes.hpp"
#include "status_helper_crypto.hpp"
#include "status_owner_adapter.hpp"
#include "status_session.hpp"

#include <chrono>
#include <array>
#include <filesystem>
#include <map>
#include <memory>

namespace omarchy::privilege {

// Root-only status recovery composition. It remains detached from the broker socket until a
// later two-stage, signed status RPC supplies the authenticated transport boundary.
class SystemStatusNonceSource final : public StatusNonceSource {
  public:
    [[nodiscard]] auto next() -> Result<Nonce> override;
};

class SteadyStatusClock final : public StatusClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override;
};

struct StatusRuntimeConfiguration final {
    std::filesystem::path signing_key;
    std::chrono::nanoseconds proof_lifetime{Limits::default_approval_deadline};
    std::size_t maximum_pending{Limits::maximum_pending_jobs_per_uid};
};

// This owns every status-session dependency for the root service lifetime. Each enrolled route
// has its own session so a target broker pin can never be borrowed from another route.
class StatusRuntime final {
  public:
    class ConstructionToken final {
      private:
        friend class StatusRuntime;
        ConstructionToken() = default;
    };

    [[nodiscard]] static auto create(RootPolicy policy, AuthorityInstance authority,
                                     OutcomeStore &outcomes, StatusRuntimeConfiguration configuration)
        -> Result<std::unique_ptr<StatusRuntime>>;

    StatusRuntime(const StatusRuntime &) = delete;
    auto operator=(const StatusRuntime &) -> StatusRuntime & = delete;
    StatusRuntime(StatusRuntime &&) = delete;
    auto operator=(StatusRuntime &&) -> StatusRuntime & = delete;
    ~StatusRuntime() = default;

    // Public only so std::make_unique retains sole ownership. ConstructionToken confines
    // construction to create(), which admits the authority and root-only helper inputs.
    StatusRuntime(RootPolicy policy, AuthorityInstance authority, OutcomeStore &outcomes,
                  std::unique_ptr<StatusHelperCrypto> crypto,
                  StatusRuntimeConfiguration configuration, ConstructionToken) noexcept;

    // Root-internal calls only. Neither method exposes a socket, transport, invocation, or retry.
    [[nodiscard]] auto issue(const KernelPeer &peer, const RequestId &request_id)
        -> Result<SignedStatusChallenge>;
    [[nodiscard]] auto answer(const KernelPeer &peer, const StatusProofSubmission &submission)
        -> Result<SignedStatusOutcome>;

  private:
    [[nodiscard]] auto ready() const -> Result<void>;
    [[nodiscard]] auto session_for_route(const RouteId &route_id) -> Result<StatusSession *>;

    RootPolicy policy_;
    AuthorityInstance authority_;
    OutcomeStoreStatusOwnerRecordReader records_;
    NativeStatusPeerClassifier classifier_;
    StatusOwnerAuthorityAdapter owner_authority_;
    SystemStatusNonceSource nonces_;
    SteadyStatusClock clock_;
    std::unique_ptr<StatusHelperCrypto> crypto_;
    StatusRuntimeConfiguration configuration_;
    std::map<std::array<std::byte, 16>, std::unique_ptr<StatusSession>> sessions_;
};

} // namespace omarchy::privilege

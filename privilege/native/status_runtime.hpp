#pragma once

#include "authority_instance.hpp"
#include "broker.hpp"
#include "outcomes.hpp"
#include "status_helper_crypto.hpp"
#include "status_owner_adapter.hpp"
#include "status_session.hpp"

#include <array>
#include <chrono>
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
    // Retained root-owned input. It is reloaded and exactly compared before every operation.
    std::filesystem::path policy_path;
    std::filesystem::path signing_key;
    std::chrono::nanoseconds proof_lifetime{Limits::default_approval_deadline};
    std::size_t maximum_pending{Limits::maximum_pending_jobs_per_uid};
};

class StatusRuntimePolicyReader {
  public:
    virtual ~StatusRuntimePolicyReader() = default;
    [[nodiscard]] virtual auto load() const -> Result<RootPolicy> = 0;
};

class RootOwnedStatusRuntimePolicyReader final : public StatusRuntimePolicyReader {
  public:
    explicit RootOwnedStatusRuntimePolicyReader(std::filesystem::path path) noexcept
        : path_{std::move(path)} {}

    [[nodiscard]] auto load() const -> Result<RootPolicy> override;

  private:
    std::filesystem::path path_;
};

// Pure composition seams. They are shared by the root runtime and native fixtures. A missing
// route is denial, and a route session always uses that route's enrolled target broker identity.
[[nodiscard]] auto status_runtime_policy_matches(const RootPolicy &expected,
                                                 const RootPolicy &current) -> bool;
[[nodiscard]] auto status_runtime_session_policy(const RootPolicy &policy, const RouteId &route_id,
                                                 const StatusRuntimeConfiguration &configuration)
    -> Result<StatusSessionPolicy>;

// A borrowed gate for root-policy freshness. The runtime owns both dependencies; native fixtures
// may inject a deterministic reader to prove that a changed policy blocks recovery.
class StatusRuntimePolicyGate final {
  public:
    StatusRuntimePolicyGate(const RootPolicy &expected, const StatusRuntimePolicyReader &reader)
        : expected_{expected}, reader_{reader} {}

    [[nodiscard]] auto ready() const -> Result<void>;

  private:
    const RootPolicy &expected_;
    const StatusRuntimePolicyReader &reader_;
};

// The broker only passes captured kernel peer credentials to this root-internal status boundary.
// The production implementation is StatusRuntime; native integration tests may compose a real
// StatusSession behind the same narrow interface without admitting a second production path.
class StatusWireRuntime {
  public:
    virtual ~StatusWireRuntime() = default;
    [[nodiscard]] virtual auto issue(const KernelPeer &peer, const RequestId &request_id)
        -> Result<SignedStatusChallenge> = 0;
    [[nodiscard]] virtual auto answer(const KernelPeer &peer,
                                      const StatusProofSubmission &submission)
        -> Result<SignedStatusOutcome> = 0;
};

// This owns every status-session dependency for the root service lifetime. Each enrolled route
// has its own session so a target broker pin can never be borrowed from another route.
class StatusRuntime final : public StatusWireRuntime {
  public:
    class ConstructionToken final {
      private:
        friend class StatusRuntime;
        ConstructionToken() = default;
    };

    [[nodiscard]] static auto create(RootPolicy policy, AuthorityInstance authority,
                                     OutcomeStore &outcomes,
                                     StatusRuntimeConfiguration configuration)
        -> Result<std::unique_ptr<StatusRuntime>>;

    StatusRuntime(const StatusRuntime &) = delete;
    auto operator=(const StatusRuntime &) -> StatusRuntime & = delete;
    StatusRuntime(StatusRuntime &&) = delete;
    auto operator=(StatusRuntime &&) -> StatusRuntime & = delete;
    ~StatusRuntime() override = default;

    // Public only so std::make_unique retains sole ownership. ConstructionToken confines
    // construction to create(), which admits the authority and root-only helper inputs.
    StatusRuntime(RootPolicy policy, AuthorityInstance authority, OutcomeStore &outcomes,
                  std::unique_ptr<StatusHelperCrypto> crypto,
                  std::unique_ptr<StatusRuntimePolicyReader> policy_reader,
                  StatusRuntimeConfiguration configuration, ConstructionToken) noexcept;

    // Root-internal calls only. Neither method exposes a socket, transport, invocation, or retry.
    [[nodiscard]] auto issue(const KernelPeer &peer, const RequestId &request_id)
        -> Result<SignedStatusChallenge> override;
    [[nodiscard]] auto answer(const KernelPeer &peer, const StatusProofSubmission &submission)
        -> Result<SignedStatusOutcome> override;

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
    std::unique_ptr<StatusRuntimePolicyReader> policy_reader_;
    StatusRuntimePolicyGate policy_gate_;
    StatusRuntimeConfiguration configuration_;
    std::map<std::array<std::byte, 16>, std::unique_ptr<StatusSession>> sessions_;
};

} // namespace omarchy::privilege

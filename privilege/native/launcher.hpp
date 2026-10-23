#pragma once

#include "types.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <utility>

namespace omarchy::privilege {

class OutcomeStore;
class OfflineApprovalVerifier;
class GuestApprovalVerifier;

// Only an offline verifier may create a receipt. The guest verifier is linked
// solely into the disposable native integration suite.
class ApprovalReceipt final {
  public:
    ApprovalReceipt(const ApprovalReceipt &) = delete;
    auto operator=(const ApprovalReceipt &) -> ApprovalReceipt & = delete;
    ApprovalReceipt(ApprovalReceipt &&) noexcept = default;
    auto operator=(ApprovalReceipt &&) noexcept -> ApprovalReceipt & = default;
    ~ApprovalReceipt() = default;

  private:
    friend class OfflineApprovalVerifier;
    friend class GuestApprovalVerifier;
    friend class Launcher;

    ApprovalReceipt(RequestId request_id, RouteId route_id, ProfileId profile,
                    HardwareKeyFingerprint key, Invocation invocation,
                    std::chrono::steady_clock::time_point deadline)
        : request_id_{request_id}, route_id_{route_id}, profile_{std::move(profile)},
          key_{std::move(key)}, invocation_{std::move(invocation)}, deadline_{deadline} {}

    RequestId request_id_;
    RouteId route_id_;
    ProfileId profile_;
    HardwareKeyFingerprint key_;
    Invocation invocation_;
    std::chrono::steady_clock::time_point deadline_;
};

[[nodiscard]] auto validate_invocation_form(const Invocation &invocation) -> Result<void>;
[[nodiscard]] auto measure_executable_identity(const Bytes &path, UserId requester_uid)
    -> Result<ExecutableIdentity>;
[[nodiscard]] auto derive_target_deadline(std::chrono::steady_clock::time_point now,
                                          std::chrono::nanoseconds absolute_scope_deadline,
                                          std::chrono::steady_clock::time_point route_deadline,
                                          std::chrono::nanoseconds approval_duration)
    -> Result<std::chrono::steady_clock::time_point>;

struct LauncherOptions final {
    std::chrono::nanoseconds pending_approval_timeout{Limits::default_approval_deadline};
};

class Launcher final {
  public:
    [[nodiscard]] static auto
    create(const AuthorityInstance &instance, const Route &route, OutcomeStore &outcomes,
           const std::filesystem::path &administrator_enrollment, LauncherOptions options = {})
        -> Result<std::unique_ptr<Launcher>>;

    Launcher(const Launcher &) = delete;
    auto operator=(const Launcher &) -> Launcher & = delete;
    Launcher(Launcher &&) = delete;
    auto operator=(Launcher &&) -> Launcher & = delete;
    ~Launcher();

    [[nodiscard]] auto prepare_job(const Invocation &invocation, const Scope &scope)
        -> Result<OwnedJob>;
    [[nodiscard]] auto prepare_job(const Invocation &invocation, const Scope &scope,
                                   const RequestId &job_request_id) -> Result<OwnedJob>;
    [[nodiscard]] auto commit_job(OwnedJob &job, const ApprovalReceipt &receipt)
        -> Result<ExecutionResult>;
    [[nodiscard]] auto cancel_job(const RequestId &request_id) -> Result<ExecutionResult>;
    [[nodiscard]] auto query_outcome(const RequestId &request_id) -> Result<ExecutionResult>;
    [[nodiscard]] auto target_deadline(const RequestId &request_id)
        -> Result<std::chrono::steady_clock::time_point>;
    [[nodiscard]] auto authentication_observed(const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] auto identity_refusal_observed(const RequestId &request_id) -> Result<bool>;

  private:
    struct Impl;
    explicit Launcher(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege

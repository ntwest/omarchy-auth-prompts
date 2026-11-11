#pragma once

#include "launcher.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace omarchy::privilege {

class DirectQueuedOutcomePublisher;
class RootValidatedDirectQueuedControllerCapability;
class TargetControllerDirectEndpoint;

// Production adapts this narrow boundary to one root-owned Launcher. The controller has no
// broker transport and cannot create, select, or replace a Launcher from requester input.
class TargetControllerOperations {
  public:
    virtual ~TargetControllerOperations() = default;
    [[nodiscard]] virtual auto bind_precommit_sources(const OwnedJob &job,
                                                      const PrecommitSources &sources)
        -> Result<void> = 0;
    [[nodiscard]] virtual auto cancel_job(const RequestId &request_id)
        -> Result<ExecutionResult> = 0;
    [[nodiscard]] virtual auto poll_committed_job(OwnedJob &job)
        -> Result<std::optional<ExecutionResult>> = 0;
};

// The production adapter binds a controller to exactly one launcher retained by the root server.
class LauncherTargetControllerOperations final : public TargetControllerOperations {
  public:
    explicit LauncherTargetControllerOperations(Launcher &launcher) noexcept
        : launcher_{launcher} {}

    [[nodiscard]] auto bind_precommit_sources(const OwnedJob &job, const PrecommitSources &sources)
        -> Result<void> override;
    [[nodiscard]] auto attach_authentication_turn(const OwnedJob &job, KernelPeer &sender)
        -> Result<void>;
    [[nodiscard]] auto cancel_job(const RequestId &request_id) -> Result<ExecutionResult> override;
    [[nodiscard]] auto poll_committed_job(OwnedJob &job)
        -> Result<std::optional<ExecutionResult>> override;

  private:
    Launcher &launcher_;
};

// A committer exists only after the root broker has verified an approval receipt. Splitting this
// boundary lets the controller test and serialize the freshness-to-commit transition directly.
class TargetControllerCommitter {
  public:
    virtual ~TargetControllerCommitter() = default;
    [[nodiscard]] virtual auto begin_commit(OwnedJob &job) -> Result<ExecutionResult> = 0;
};

class LauncherTargetControllerCommitter final : public TargetControllerCommitter {
  public:
    LauncherTargetControllerCommitter(Launcher &launcher, ApprovalReceipt receipt) noexcept
        : launcher_{launcher}, receipt_{std::move(receipt)} {}

    [[nodiscard]] auto begin_commit(OwnedJob &job) -> Result<ExecutionResult> override;

  private:
    Launcher &launcher_;
    ApprovalReceipt receipt_;
};

// The production seat adapter delegates to SeatObservationSession::is_fresh(). That session
// accepts an unlocked observation for at most two seconds on the target monotonic clock.
class TargetControllerSeatFreshness {
  public:
    virtual ~TargetControllerSeatFreshness() = default;
    [[nodiscard]] virtual auto is_fresh(const RequestId &request_id) const -> Result<void> = 0;
};

// Production construction consumes a root-minted capability for the exact scoped relay launch.
class TargetControllerRelay final {
  public:
    [[nodiscard]] static auto create(RootValidatedRelayCapability capability)
        -> Result<TargetControllerRelay>;

    TargetControllerRelay(const TargetControllerRelay &) = delete;
    auto operator=(const TargetControllerRelay &) -> TargetControllerRelay & = delete;
    TargetControllerRelay(TargetControllerRelay &&other) noexcept;
    auto operator=(TargetControllerRelay &&other) noexcept -> TargetControllerRelay &;
    ~TargetControllerRelay();

  private:
    class Descriptor final {
      public:
        explicit Descriptor(int descriptor = -1) noexcept;
        Descriptor(const Descriptor &) = delete;
        auto operator=(const Descriptor &) -> Descriptor & = delete;
        Descriptor(Descriptor &&other) noexcept;
        auto operator=(Descriptor &&other) noexcept -> Descriptor &;
        ~Descriptor();

        [[nodiscard]] auto get() const noexcept -> int;
        [[nodiscard]] auto release() noexcept -> int;
        auto reset(int next = -1) noexcept -> void;

      private:
        int descriptor_;
    };

    TargetControllerRelay(ProcessIdentity process, Descriptor pidfd, Descriptor input_stream,
                          Descriptor output_stream,
                          std::optional<RootValidatedRelayCapability> capability) noexcept;
    [[nodiscard]] static auto duplicate(int descriptor) -> Result<Descriptor>;

    [[nodiscard]] auto process() const noexcept -> const ProcessIdentity &;
    [[nodiscard]] auto release_pidfd() noexcept -> int;
    [[nodiscard]] auto release_input_stream() noexcept -> int;
    [[nodiscard]] auto release_output_stream() noexcept -> int;

    ProcessIdentity process_;
    Descriptor pidfd_;
    Descriptor input_stream_;
    Descriptor output_stream_;
    std::optional<RootValidatedRelayCapability> capability_;

    friend class TargetController;
#ifdef OMARCHY_PRIVILEGE_TARGET_CONTROLLER_TEST_ACCESS
    friend class TargetControllerRelayTestFactory;
#endif
};

enum class TargetControllerState : std::uint8_t {
    precommit,
    cancelling,
    cancelled,
    committed,
    finished,
    unknown,
};

// Single-threaded root state for one held target job. The caller invokes tick() from the
// broker event loop; no worker thread or callback outlives this object.
class TargetController final {
  public:
    // The caller retains job until either create succeeds or cancel_held_job() returns success.
    // This preserves an exact-job retry path when precommit source construction fails.
    [[nodiscard]] static auto create(TargetControllerRelay relay, const OwnedJob &job,
                                     std::chrono::steady_clock::time_point deadline,
                                     TargetControllerOperations &operations)
        -> Result<std::unique_ptr<TargetController>>;
    [[nodiscard]] static auto
    create_direct(std::optional<RootValidatedDirectQueuedControllerCapability> &capability,
                  std::chrono::steady_clock::time_point deadline,
                  TargetControllerOperations &operations,
                  std::unique_ptr<DirectQueuedOutcomePublisher> &publisher)
        -> Result<std::unique_ptr<TargetController>>;
    // Retries durable cancellation of a job that could not enter controller ownership.
    [[nodiscard]] static auto cancel_held_job(const OwnedJob &job,
                                              TargetControllerOperations &operations)
        -> Result<void>;

    TargetController(const TargetController &) = delete;
    auto operator=(const TargetController &) -> TargetController & = delete;
    TargetController(TargetController &&) = delete;
    auto operator=(TargetController &&) -> TargetController & = delete;
    ~TargetController();

    [[nodiscard]] auto bind_precommit_sources() -> Result<void>;
    // The root launcher supplies its immutable job deadline once, after preparation. A delayed
    // approval exchange cannot widen this shorter limit by replacing it.
    [[nodiscard]] auto bind_approval_deadline(std::chrono::steady_clock::time_point deadline)
        -> Result<void>;
    // A held job may admit exactly one seat-proof preflight. A failed construction remains
    // consumed; the broker must cancel that job rather than mint a replacement preflight.
    [[nodiscard]] auto claim_seat_proof_state() -> Result<void>;
    // Checks loss and expiry without blocking. A precommit loss cancels the held job.
    [[nodiscard]] auto tick() -> Result<TargetControllerState>;
    // Cancels a held job without revoking the relay. The broker sends the signed result before
    // tick()/close() performs terminal cleanup on the next event-loop turn.
    [[nodiscard]] auto cancel_for_reply() -> Result<TargetControllerState>;
    // Stops precommit work and closes it normally. For committed work, requests authentication
    // stop and revokes the scoped relay without claiming a terminal authorization result; callers
    // retain the committed job and use normal polling before close().
    [[nodiscard]] auto quiesce_for_maintenance() -> Result<void>;
    // Terminal cleanup waits for the scoped relay to release its stream after reading a result,
    // or for the original bounded scope deadline. A queued local socket reply alone is not an
    // acknowledgement that the relay received it.
    [[nodiscard]] auto ready_for_terminal_cleanup() const noexcept -> bool;
    // The freshness check and committer run as one single-threaded controller transition. No
    // tick(), cancellation callback, or seat observation callback may interleave this call.
    [[nodiscard]] auto begin_commit(const TargetControllerSeatFreshness &freshness,
                                    TargetControllerCommitter &committer)
        -> Result<ExecutionResult>;
    // The owner must call close() until it succeeds. It cancels precommit work and refuses to
    // release a still-committed job. Destroying an unclosed controller terminates the process.
    [[nodiscard]] auto close() -> Result<void>;
    [[nodiscard]] auto verify_direct_precommit_sender(const KernelPeer &peer) const -> Result<void>;
    [[nodiscard]] auto verify_direct_original_owner_turn_sender(const KernelPeer &peer) const
        -> Result<void>;
    [[nodiscard]] auto verify_direct_result_recipient(const KernelPeer &peer) const -> Result<void>;

    [[nodiscard]] auto state() const noexcept -> TargetControllerState { return state_; }
    [[nodiscard]] auto job() const noexcept -> const OwnedJob & { return job_; }

  private:
    class ConstructionToken final {
      private:
        friend class TargetController;
        ConstructionToken() = default;
    };

  public:
    // Public only so std::make_unique can retain sole ownership. Its private descriptor and token
    // parameters prevent unvalidated construction by callers.
    TargetController(ProcessIdentity relay_process, TargetControllerRelay::Descriptor pidfd,
                     TargetControllerRelay::Descriptor input_stream,
                     TargetControllerRelay::Descriptor output_stream,
                     TargetControllerRelay::Descriptor seat_loss_event,
                     TargetControllerRelay::Descriptor precommit_peer, PrecommitSources sources,
                     std::optional<RootValidatedRelayCapability> capability, OwnedJob job,
                     std::chrono::steady_clock::time_point deadline,
                     TargetControllerOperations &operations, ConstructionToken) noexcept;
    TargetController(std::unique_ptr<TargetControllerDirectEndpoint> direct_endpoint,
                     TargetControllerRelay::Descriptor seat_loss_event,
                     TargetControllerRelay::Descriptor precommit_peer, PrecommitSources sources,
                     OwnedJob job, std::chrono::steady_clock::time_point deadline,
                     TargetControllerOperations &operations, ConstructionToken) noexcept;

  private:
    [[nodiscard]] auto relay_lost() const noexcept -> bool;
    [[nodiscard]] auto cancel_precommit() -> Result<void>;
    [[nodiscard]] auto request_committed_auth_stop() -> Result<void>;
    [[nodiscard]] auto revoke_relay() -> Result<void>;
    [[nodiscard]] auto verify_direct_precommit() const -> Result<void>;
    [[nodiscard]] auto publish_direct_result(const ExecutionResult &result) -> Result<void>;
    [[nodiscard]] auto retry_pending_direct_publication() -> Result<void>;
    auto signal_loss() noexcept -> void;
    auto update_state(const ExecutionResult &result) noexcept -> void;

    ProcessIdentity relay_process_;
    TargetControllerRelay::Descriptor pidfd_;
    TargetControllerRelay::Descriptor input_stream_;
    TargetControllerRelay::Descriptor output_stream_;
    TargetControllerRelay::Descriptor seat_loss_event_;
    TargetControllerRelay::Descriptor precommit_peer_;
    PrecommitSources sources_;
    std::optional<RootValidatedRelayCapability> capability_;
    std::unique_ptr<TargetControllerDirectEndpoint> direct_endpoint_;
    std::unique_ptr<DirectQueuedOutcomePublisher> direct_publisher_;
    std::optional<ExecutionResult> pending_direct_publication_;
    OwnedJob job_;
    std::chrono::steady_clock::time_point deadline_;
    std::optional<std::chrono::steady_clock::time_point> approval_deadline_;
    TargetControllerOperations &operations_;
    TargetControllerState state_{TargetControllerState::precommit};
    bool sources_bound_{};
    bool seat_proof_claimed_{};
    bool loss_signalled_{};
    bool committed_auth_stop_requested_{};
    bool relay_revoked_{};
    bool closed_{};

#ifdef OMARCHY_PRIVILEGE_TARGET_CONTROLLER_TEST_ACCESS
    friend class TargetControllerTestAccess;
#endif
};

} // namespace omarchy::privilege

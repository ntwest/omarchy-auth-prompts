#pragma once

#include "launcher.hpp"
#include "types.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>

namespace omarchy::privilege {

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
    [[nodiscard]] virtual auto begin_commit(OwnedJob &job, const ApprovalReceipt &receipt)
        -> Result<ExecutionResult> = 0;
};

// The production adapter binds a controller to exactly one launcher retained by the root server.
class LauncherTargetControllerOperations final : public TargetControllerOperations {
  public:
    explicit LauncherTargetControllerOperations(Launcher &launcher) noexcept
        : launcher_{launcher} {}

    [[nodiscard]] auto bind_precommit_sources(const OwnedJob &job, const PrecommitSources &sources)
        -> Result<void> override;
    [[nodiscard]] auto cancel_job(const RequestId &request_id) -> Result<ExecutionResult> override;
    [[nodiscard]] auto poll_committed_job(OwnedJob &job)
        -> Result<std::optional<ExecutionResult>> override;
    [[nodiscard]] auto begin_commit(OwnedJob &job, const ApprovalReceipt &receipt)
        -> Result<ExecutionResult> override;

  private:
    Launcher &launcher_;
};

// The production seat adapter delegates to SeatObservationSession::is_fresh(). That session
// accepts an unlocked observation for at most two seconds on the target monotonic clock.
class TargetControllerSeatFreshness {
  public:
    virtual ~TargetControllerSeatFreshness() = default;
    [[nodiscard]] virtual auto is_fresh(const RequestId &request_id) const -> Result<void> = 0;
};

struct TargetControllerRelay final {
    ProcessIdentity process;
    int pidfd{-1};
    // Validated stream ends retained from the scoped SSH relay. They are only observed for
    // loss; the controller never parses or writes relay payloads.
    int input_stream{-1};
    int output_stream{-1};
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
    [[nodiscard]] static auto create(TargetControllerRelay relay, OwnedJob job,
                                     std::chrono::steady_clock::time_point deadline,
                                     TargetControllerOperations &operations)
        -> Result<std::unique_ptr<TargetController>>;

    TargetController(const TargetController &) = delete;
    auto operator=(const TargetController &) -> TargetController & = delete;
    TargetController(TargetController &&) = delete;
    auto operator=(TargetController &&) -> TargetController & = delete;
    ~TargetController();

    [[nodiscard]] auto bind_precommit_sources() -> Result<void>;
    // Checks loss and expiry without blocking. A precommit loss cancels the held job.
    [[nodiscard]] auto tick() -> Result<TargetControllerState>;
    // The freshness check is the final operation before the launcher releases its startup gate.
    [[nodiscard]] auto begin_commit(const ApprovalReceipt &receipt,
                                    const TargetControllerSeatFreshness &freshness)
        -> Result<ExecutionResult>;

    [[nodiscard]] auto state() const noexcept -> TargetControllerState { return state_; }
    [[nodiscard]] auto job() const noexcept -> const OwnedJob & { return job_; }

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
        auto reset(int next = -1) noexcept -> void;

      private:
        int descriptor_;
    };

    TargetController(ProcessIdentity relay_process, Descriptor pidfd, Descriptor input_stream,
                     Descriptor output_stream, Descriptor seat_loss_event,
                     Descriptor precommit_peer, PrecommitSources sources, OwnedJob job,
                     std::chrono::steady_clock::time_point deadline,
                     TargetControllerOperations &operations) noexcept;

    [[nodiscard]] auto relay_lost() const noexcept -> bool;
    [[nodiscard]] auto cancel_precommit() -> Result<void>;
    auto signal_loss() noexcept -> void;
    auto update_state(const ExecutionResult &result) noexcept -> void;

    ProcessIdentity relay_process_;
    Descriptor pidfd_;
    Descriptor input_stream_;
    Descriptor output_stream_;
    Descriptor seat_loss_event_;
    Descriptor precommit_peer_;
    PrecommitSources sources_;
    OwnedJob job_;
    std::chrono::steady_clock::time_point deadline_;
    TargetControllerOperations &operations_;
    TargetControllerState state_{TargetControllerState::precommit};
    bool sources_bound_{};
    bool loss_signalled_{};
};

} // namespace omarchy::privilege

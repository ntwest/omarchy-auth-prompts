#include "target_controller.hpp"

#include "launcher.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <memory>
#include <optional>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto duplicate_descriptor(const int descriptor) -> Result<int> {
    if (descriptor < 0) {
        return std::unexpected{Error::invalid_input};
    }
    const int copy = ::fcntl(descriptor, F_DUPFD_CLOEXEC, 3);
    return copy >= 0 ? Result<int>{copy} : Result<int>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto valid_relay(const TargetControllerRelay &relay) noexcept -> bool {
    return relay.process.pid > 0 && relay.process.start_identity != 0U && relay.pidfd >= 0 &&
           relay.input_stream >= 0 && relay.output_stream >= 0 &&
           relay.pidfd != relay.input_stream && relay.pidfd != relay.output_stream &&
           relay.input_stream != relay.output_stream;
}

[[nodiscard]] auto terminal_state(const ExecutionResult &result) noexcept -> TargetControllerState {
    if (std::holds_alternative<NotStarted>(result.outcome)) {
        return TargetControllerState::cancelled;
    }
    if (std::holds_alternative<Committed>(result.outcome)) {
        return TargetControllerState::committed;
    }
    if (std::holds_alternative<Finished>(result.outcome)) {
        return TargetControllerState::finished;
    }
    return TargetControllerState::unknown;
}

[[nodiscard]] auto closed_or_failed(const short revents) noexcept -> bool {
    constexpr auto loss_events =
        static_cast<unsigned short>(POLLERR | POLLHUP | POLLNVAL | POLLRDHUP);
    return (static_cast<unsigned short>(revents) & loss_events) != 0U;
}

} // namespace

TargetController::Descriptor::Descriptor(const int descriptor) noexcept : descriptor_{descriptor} {}

TargetController::Descriptor::Descriptor(Descriptor &&other) noexcept
    : descriptor_{std::exchange(other.descriptor_, -1)} {}

auto TargetController::Descriptor::operator=(Descriptor &&other) noexcept -> Descriptor & {
    if (this != &other) {
        reset(std::exchange(other.descriptor_, -1));
    }
    return *this;
}

TargetController::Descriptor::~Descriptor() { reset(); }

auto TargetController::Descriptor::get() const noexcept -> int { return descriptor_; }

auto TargetController::Descriptor::reset(const int next) noexcept -> void {
    if (descriptor_ >= 0) {
        (void)::close(descriptor_);
    }
    descriptor_ = next;
}

auto LauncherTargetControllerOperations::bind_precommit_sources(const OwnedJob &job,
                                                                const PrecommitSources &sources)
    -> Result<void> {
    return launcher_.bind_precommit_sources(job, sources);
}

auto LauncherTargetControllerOperations::cancel_job(const RequestId &request_id)
    -> Result<ExecutionResult> {
    return launcher_.cancel_job(request_id);
}

auto LauncherTargetControllerOperations::poll_committed_job(OwnedJob &job)
    -> Result<std::optional<ExecutionResult>> {
    return launcher_.poll_committed_job(job);
}

auto LauncherTargetControllerOperations::begin_commit(OwnedJob &job, const ApprovalReceipt &receipt)
    -> Result<ExecutionResult> {
    return launcher_.begin_commit(job, receipt);
}

TargetController::TargetController(const ProcessIdentity relay_process, Descriptor pidfd,
                                   Descriptor input_stream, Descriptor output_stream,
                                   Descriptor seat_loss_event, Descriptor precommit_peer,
                                   PrecommitSources sources, OwnedJob job,
                                   const std::chrono::steady_clock::time_point deadline,
                                   TargetControllerOperations &operations) noexcept
    : relay_process_{relay_process}, pidfd_{std::move(pidfd)},
      input_stream_{std::move(input_stream)}, output_stream_{std::move(output_stream)},
      seat_loss_event_{std::move(seat_loss_event)}, precommit_peer_{std::move(precommit_peer)},
      sources_{std::move(sources)}, job_{job}, deadline_{deadline}, operations_{operations} {}

auto TargetController::create(TargetControllerRelay relay, OwnedJob job,
                              const std::chrono::steady_clock::time_point deadline,
                              TargetControllerOperations &operations)
    -> Result<std::unique_ptr<TargetController>> {
    if (!valid_relay(relay) || job.state != ExecutionState::not_started) {
        return std::unexpected{Error::invalid_input};
    }
    const auto pidfd = duplicate_descriptor(relay.pidfd);
    const auto input = duplicate_descriptor(relay.input_stream);
    const auto output = duplicate_descriptor(relay.output_stream);
    if (!pidfd.has_value() || !input.has_value() || !output.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor seat_loss{::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK)};
    std::array<int, 2> sockets{-1, -1};
    if (seat_loss.get() < 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor source_socket{sockets[0]};
    Descriptor controller_peer{sockets[1]};
    auto sources = PrecommitSources::create(seat_loss.get(), source_socket.get());
    if (!sources.has_value()) {
        return std::unexpected{sources.error()};
    }
    return std::unique_ptr<TargetController>{
        new TargetController(relay.process, Descriptor{*pidfd}, Descriptor{*input},
                             Descriptor{*output}, std::move(seat_loss), std::move(controller_peer),
                             std::move(*sources), job, deadline, operations)};
}

TargetController::~TargetController() {
    if (state_ == TargetControllerState::precommit || state_ == TargetControllerState::cancelling) {
        const auto cancellation = cancel_precommit();
        static_cast<void>(cancellation);
    }
}

auto TargetController::bind_precommit_sources() -> Result<void> {
    if (state_ != TargetControllerState::precommit || sources_bound_) {
        return std::unexpected{Error::denied};
    }
    const auto bound = operations_.bind_precommit_sources(job_, sources_);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    sources_bound_ = true;
    return {};
}

auto TargetController::relay_lost() const noexcept -> bool {
    std::array<pollfd, 3> watched{
        pollfd{.fd = pidfd_.get(), .events = POLLIN, .revents = 0},
        pollfd{.fd = input_stream_.get(), .events = 0, .revents = 0},
        pollfd{.fd = output_stream_.get(), .events = 0, .revents = 0},
    };
    const int ready = ::poll(watched.data(), watched.size(), 0);
    return ready < 0 || (ready > 0 && ((static_cast<unsigned short>(watched[0].revents) &
                                        static_cast<unsigned short>(POLLIN)) != 0U ||
                                       closed_or_failed(watched[0].revents) ||
                                       closed_or_failed(watched[1].revents) ||
                                       closed_or_failed(watched[2].revents)));
}

auto TargetController::signal_loss() noexcept -> void {
    if (loss_signalled_) {
        return;
    }
    constexpr std::uint64_t one{1U};
    (void)::write(seat_loss_event_.get(), &one, sizeof(one));
    precommit_peer_.reset();
    loss_signalled_ = true;
}

auto TargetController::update_state(const ExecutionResult &result) noexcept -> void {
    state_ = terminal_state(result);
    if (state_ != TargetControllerState::precommit) {
        signal_loss();
    }
}

auto TargetController::cancel_precommit() -> Result<void> {
    signal_loss();
    state_ = TargetControllerState::cancelling;
    const auto cancelled = operations_.cancel_job(job_.request_id);
    if (!cancelled.has_value()) {
        return std::unexpected{cancelled.error()};
    }
    update_state(*cancelled);
    return {};
}

auto TargetController::tick() -> Result<TargetControllerState> {
    if (state_ == TargetControllerState::precommit) {
        if (std::chrono::steady_clock::now() >= deadline_ || relay_lost()) {
            const auto cancelled = cancel_precommit();
            if (!cancelled.has_value()) {
                return std::unexpected{cancelled.error()};
            }
        }
        return state_;
    }
    if (state_ == TargetControllerState::cancelling) {
        const auto cancelled = cancel_precommit();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        return state_;
    }
    if (state_ != TargetControllerState::committed) {
        return state_;
    }
    if (relay_lost()) {
        signal_loss();
    }
    const auto polled = operations_.poll_committed_job(job_);
    if (!polled.has_value()) {
        return std::unexpected{polled.error()};
    }
    if (polled->has_value()) {
        if (std::holds_alternative<NotStarted>((*polled)->outcome)) {
            // Launcher must never regress a durable commitment to NotStarted.
            signal_loss();
            state_ = TargetControllerState::unknown;
            return std::unexpected{Error::unknown_execution_outcome};
        }
        update_state(**polled);
    }
    return state_;
}

auto TargetController::begin_commit(const ApprovalReceipt &receipt,
                                    const TargetControllerSeatFreshness &freshness)
    -> Result<ExecutionResult> {
    const auto current = tick();
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    if (*current != TargetControllerState::precommit || !sources_bound_) {
        return std::unexpected{Error::denied};
    }
    const auto fresh = freshness.is_fresh(job_.request_id);
    if (!fresh.has_value()) {
        const auto cancelled = cancel_precommit();
        return cancelled.has_value() ? Result<ExecutionResult>{std::unexpected{fresh.error()}}
                                     : Result<ExecutionResult>{std::unexpected{cancelled.error()}};
    }
    const auto committed = operations_.begin_commit(job_, receipt);
    if (!committed.has_value()) {
        signal_loss();
        state_ = TargetControllerState::unknown;
        return std::unexpected{committed.error()};
    }
    update_state(*committed);
    if (state_ != TargetControllerState::committed) {
        return std::unexpected{Error::denied};
    }
    return *committed;
}

} // namespace omarchy::privilege

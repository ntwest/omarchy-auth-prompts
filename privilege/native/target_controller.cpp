#include "target_controller.hpp"

#include "broker.hpp"
#include "launcher.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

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

[[nodiscard]] auto result_matches(const ExecutionResult &result,
                                  const RequestId &request_id) noexcept -> bool {
    return result.request_id.value == request_id.value;
}

auto report_target_commit_stage(const char *const stage, const Error error) -> void {
    std::cerr << "target-controller commit stage=" << stage << " error=" << static_cast<int>(error)
              << '\n';
}

[[nodiscard]] auto revoke_capability(RootValidatedRelayCapability &capability) -> Result<void> {
    capability.close_streams();
    const auto closed = close_scope(capability.scope().request_id);
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    const long signalled =
        ::syscall(SYS_pidfd_send_signal, capability.pidfd(), kill_signal, nullptr, 0U);
    const bool signal_delivered = signalled == 0 || errno == ESRCH;
    constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
    const auto deadline = std::chrono::steady_clock::now() + cleanup_timeout;
    for (;;) {
        int status{};
        constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
        const int reaped = ::waitpid(capability.scope().launcher.pid, &status, do_not_block);
        if (reaped == capability.scope().launcher.pid || (reaped < 0 && errno == ECHILD)) {
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            return signal_delivered ? Result<void>{}
                                    : Result<void>{std::unexpected{Error::unavailable}};
        }
        if (reaped < 0 && errno == EINTR) {
            continue;
        }
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if (reaped < 0 || remaining <= std::chrono::steady_clock::duration::zero()) {
            return std::unexpected{Error::unavailable};
        }
        const auto milliseconds = std::chrono::ceil<std::chrono::milliseconds>(remaining);
        pollfd pending{.fd = capability.pidfd(), .events = POLLIN, .revents = 0};
        if (::poll(&pending, 1, static_cast<int>(milliseconds.count())) <= 0 && errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
}

} // namespace

class TargetControllerDirectEndpoint final {
  public:
    TargetControllerDirectEndpoint() = default;
    TargetControllerDirectEndpoint(const TargetControllerDirectEndpoint &) = delete;
    auto operator=(const TargetControllerDirectEndpoint &)
        -> TargetControllerDirectEndpoint & = delete;
    TargetControllerDirectEndpoint(TargetControllerDirectEndpoint &&) = delete;
    auto operator=(TargetControllerDirectEndpoint &&) -> TargetControllerDirectEndpoint & = delete;
    ~TargetControllerDirectEndpoint() = default;

    auto adopt(RootValidatedDirectQueuedControllerCapability capability) noexcept -> void {
        capability_.emplace(std::move(capability));
    }

    [[nodiscard]] auto capability() const noexcept
        -> const RootValidatedDirectQueuedControllerCapability * {
        return capability_.has_value() ? &*capability_ : nullptr;
    }

  private:
    std::optional<RootValidatedDirectQueuedControllerCapability> capability_;
};

TargetControllerRelay::Descriptor::Descriptor(const int descriptor) noexcept
    : descriptor_{descriptor} {}

TargetControllerRelay::Descriptor::Descriptor(Descriptor &&other) noexcept
    : descriptor_{std::exchange(other.descriptor_, -1)} {}

auto TargetControllerRelay::Descriptor::operator=(Descriptor &&other) noexcept -> Descriptor & {
    if (this != &other) {
        reset(std::exchange(other.descriptor_, -1));
    }
    return *this;
}

TargetControllerRelay::Descriptor::~Descriptor() { reset(); }

auto TargetControllerRelay::Descriptor::get() const noexcept -> int { return descriptor_; }

auto TargetControllerRelay::Descriptor::release() noexcept -> int {
    return std::exchange(descriptor_, -1);
}

auto TargetControllerRelay::Descriptor::reset(const int next) noexcept -> void {
    if (descriptor_ >= 0) {
        (void)::close(descriptor_);
    }
    descriptor_ = next;
}

TargetControllerRelay::TargetControllerRelay(
    ProcessIdentity process, Descriptor pidfd, Descriptor input_stream, Descriptor output_stream,
    std::optional<RootValidatedRelayCapability> capability) noexcept
    : process_{process}, pidfd_{std::move(pidfd)}, input_stream_{std::move(input_stream)},
      output_stream_{std::move(output_stream)}, capability_{std::move(capability)} {}

TargetControllerRelay::TargetControllerRelay(TargetControllerRelay &&other) noexcept
    : process_{other.process_}, pidfd_{std::move(other.pidfd_)},
      input_stream_{std::move(other.input_stream_)},
      output_stream_{std::move(other.output_stream_)}, capability_{std::move(other.capability_)} {
    other.capability_.reset();
}

auto TargetControllerRelay::operator=(TargetControllerRelay &&other) noexcept
    -> TargetControllerRelay & {
    if (this != &other) {
        if (capability_.has_value() && !revoke_capability(*capability_).has_value()) {
            std::terminate();
        }
        process_ = other.process_;
        pidfd_ = std::move(other.pidfd_);
        input_stream_ = std::move(other.input_stream_);
        output_stream_ = std::move(other.output_stream_);
        capability_ = std::move(other.capability_);
        other.capability_.reset();
    }
    return *this;
}

TargetControllerRelay::~TargetControllerRelay() {
    if (capability_.has_value() && !revoke_capability(*capability_).has_value()) {
        std::terminate();
    }
}

auto TargetControllerRelay::duplicate(const int descriptor) -> Result<Descriptor> {
    if (descriptor < 0) {
        return std::unexpected{Error::invalid_input};
    }
    const int copy = ::fcntl(descriptor, F_DUPFD_CLOEXEC, 3);
    return copy >= 0 ? Result<Descriptor>{Descriptor{copy}}
                     : Result<Descriptor>{std::unexpected{Error::unavailable}};
}

auto TargetControllerRelay::create(RootValidatedRelayCapability capability)
    -> Result<TargetControllerRelay> {
    if (!capability.verify_live().has_value()) {
        if (!revoke_capability(capability).has_value()) {
            std::terminate();
        }
        return std::unexpected{Error::denied};
    }
    const ProcessIdentity process = capability.scope().launcher;
    auto pidfd = duplicate(capability.pidfd());
    auto input = duplicate(capability.input_stream());
    auto output = duplicate(capability.output_stream());
    if (!pidfd.has_value() || !input.has_value() || !output.has_value()) {
        const auto revoked = revoke_capability(capability);
        if (!revoked.has_value()) {
            std::terminate();
        }
        return std::unexpected{Error::unavailable};
    }
    return TargetControllerRelay{process, std::move(*pidfd), std::move(*input), std::move(*output),
                                 std::move(capability)};
}

auto TargetControllerRelay::process() const noexcept -> const ProcessIdentity & { return process_; }

auto TargetControllerRelay::release_pidfd() noexcept -> int { return pidfd_.release(); }

auto TargetControllerRelay::release_input_stream() noexcept -> int {
    return input_stream_.release();
}

auto TargetControllerRelay::release_output_stream() noexcept -> int {
    return output_stream_.release();
}

auto LauncherTargetControllerOperations::bind_precommit_sources(const OwnedJob &job,
                                                                const PrecommitSources &sources)
    -> Result<void> {
    return launcher_.bind_precommit_sources(job, sources);
}

auto LauncherTargetControllerOperations::attach_authentication_turn(const OwnedJob &job,
                                                                    KernelPeer &sender)
    -> Result<void> {
    return launcher_.attach_authentication_turn(job, sender);
}

auto LauncherTargetControllerOperations::cancel_job(const RequestId &request_id)
    -> Result<ExecutionResult> {
    return launcher_.cancel_job(request_id);
}

auto LauncherTargetControllerOperations::poll_committed_job(OwnedJob &job)
    -> Result<std::optional<ExecutionResult>> {
    return launcher_.poll_committed_job(job);
}

auto LauncherTargetControllerCommitter::begin_commit(OwnedJob &job) -> Result<ExecutionResult> {
    return launcher_.begin_commit(job, receipt_);
}

TargetController::TargetController(
    const ProcessIdentity relay_process, TargetControllerRelay::Descriptor pidfd,
    TargetControllerRelay::Descriptor input_stream, TargetControllerRelay::Descriptor output_stream,
    TargetControllerRelay::Descriptor seat_loss_event,
    TargetControllerRelay::Descriptor precommit_peer, PrecommitSources sources,
    std::optional<RootValidatedRelayCapability> capability, OwnedJob job,
    const std::chrono::steady_clock::time_point deadline, TargetControllerOperations &operations,
    ConstructionToken) noexcept
    : relay_process_{relay_process}, pidfd_{std::move(pidfd)},
      input_stream_{std::move(input_stream)}, output_stream_{std::move(output_stream)},
      seat_loss_event_{std::move(seat_loss_event)}, precommit_peer_{std::move(precommit_peer)},
      sources_{std::move(sources)}, capability_{std::move(capability)}, job_{job},
      deadline_{deadline}, operations_{operations} {}

TargetController::TargetController(std::unique_ptr<TargetControllerDirectEndpoint> direct_endpoint,
                                   TargetControllerRelay::Descriptor seat_loss_event,
                                   TargetControllerRelay::Descriptor precommit_peer,
                                   PrecommitSources sources, OwnedJob job,
                                   const std::chrono::steady_clock::time_point deadline,
                                   TargetControllerOperations &operations,
                                   ConstructionToken) noexcept
    : seat_loss_event_{std::move(seat_loss_event)}, precommit_peer_{std::move(precommit_peer)},
      sources_{std::move(sources)}, direct_endpoint_{std::move(direct_endpoint)}, job_{job},
      deadline_{deadline}, operations_{operations} {}

auto TargetController::create(TargetControllerRelay relay, const OwnedJob &job,
                              const std::chrono::steady_clock::time_point deadline,
                              TargetControllerOperations &operations)
    -> Result<std::unique_ptr<TargetController>> {
    if (job.state != ExecutionState::not_started) {
        return std::unexpected{Error::invalid_input};
    }
    const auto cancel_after_failure =
        [&job, &operations](const Error failure) -> Result<std::unique_ptr<TargetController>> {
        const auto cancelled = cancel_held_job(job, operations);
        return cancelled.has_value()
                   ? Result<std::unique_ptr<TargetController>>{std::unexpected{failure}}
                   : Result<std::unique_ptr<TargetController>>{std::unexpected{cancelled.error()}};
    };
    if (relay.capability_.has_value()) {
        const Scope &scope = relay.capability_->scope();
        const auto scope_deadline = std::chrono::steady_clock::time_point{scope.deadline};
        if (job.route_id.value != scope.route_id.value ||
            job.scope.route_id.value != scope.route_id.value ||
            job.scope.request_id.value != scope.request_id.value ||
            job.scope.cgroup_identity != scope.cgroup_identity ||
            job.scope.deadline != scope.deadline || job.scope.state != scope.state ||
            job.scope.launcher.uid != scope.launcher.uid ||
            job.scope.launcher.pid != scope.launcher.pid ||
            job.scope.launcher.start_identity != scope.launcher.start_identity ||
            deadline > scope_deadline || !relay.capability_->verify_live().has_value()) {
            return cancel_after_failure(Error::denied);
        }
    }
    TargetControllerRelay::Descriptor pidfd{relay.release_pidfd()};
    TargetControllerRelay::Descriptor input{relay.release_input_stream()};
    TargetControllerRelay::Descriptor output{relay.release_output_stream()};
    TargetControllerRelay::Descriptor seat_loss{::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK)};
    std::array<int, 2> sockets{-1, -1};
    if (seat_loss.get() < 0) {
        return cancel_after_failure(Error::unavailable);
    }
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        for (const int descriptor : sockets) {
            if (descriptor >= 0) {
                static_cast<void>(::close(descriptor));
            }
        }
        return cancel_after_failure(Error::unavailable);
    }
    const TargetControllerRelay::Descriptor source_socket{sockets[0]};
    TargetControllerRelay::Descriptor controller_peer{sockets[1]};
    auto sources = PrecommitSources::create(seat_loss.get(), source_socket.get());
    if (!sources.has_value()) {
        return cancel_after_failure(sources.error());
    }
    auto capability = std::move(relay.capability_);
    relay.capability_.reset();
    return std::make_unique<TargetController>(
        relay.process(), std::move(pidfd), std::move(input), std::move(output),
        std::move(seat_loss), std::move(controller_peer), std::move(*sources),
        std::move(capability), job, deadline, operations, ConstructionToken{});
}

auto TargetController::create_direct(
    std::optional<RootValidatedDirectQueuedControllerCapability> &capability,
    const std::chrono::steady_clock::time_point deadline, TargetControllerOperations &operations,
    std::unique_ptr<DirectQueuedOutcomePublisher> &publisher)
    -> Result<std::unique_ptr<TargetController>> {
    if (!capability.has_value() || publisher == nullptr ||
        deadline <= std::chrono::steady_clock::now() ||
        capability->job_.state != ExecutionState::not_started ||
        !capability->verify_precommit().has_value() ||
        !publisher->matches_capability(*capability) || capability->protection_ == nullptr ||
        !capability->protection_->bound() || !capability->protection_->matches(capability->job_)) {
        return std::unexpected{Error::invalid_input};
    }
    // INVARIANT: allocation failure leaves the capability and publisher owned by the caller.
    auto endpoint = std::unique_ptr<TargetControllerDirectEndpoint>{
        new (std::nothrow) TargetControllerDirectEndpoint{}};
    if (endpoint == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    auto sources = capability->protection_->duplicate_sources();
    auto seat_loss = capability->protection_->duplicate_seat_loss();
    auto precommit_peer = capability->protection_->duplicate_precommit_peer();
    if (!sources.has_value()) {
        return std::unexpected{sources.error()};
    }
    if (!seat_loss.has_value()) {
        return std::unexpected{seat_loss.error()};
    }
    if (!precommit_peer.has_value()) {
        return std::unexpected{precommit_peer.error()};
    }
    if (!sources->live()) {
        return std::unexpected{Error::denied};
    }
    const OwnedJob job = capability->job_;
    // INVARIANT: allocation failure leaves the prebound sources and retained capability unconsumed.
    auto controller = std::unique_ptr<TargetController>{new (std::nothrow) TargetController{
        std::move(endpoint), TargetControllerRelay::Descriptor{seat_loss->release()},
        TargetControllerRelay::Descriptor{precommit_peer->release()}, std::move(*sources), job,
        deadline, operations, ConstructionToken{}}};
    if (controller == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    controller->sources_bound_ = true;
    controller->direct_endpoint_->adopt(std::move(*capability));
    capability.reset();
    controller->direct_publisher_ = std::move(publisher);
    return controller;
}

auto TargetController::cancel_held_job(const OwnedJob &job, TargetControllerOperations &operations)
    -> Result<void> {
    if (job.state != ExecutionState::not_started) {
        return std::unexpected{Error::invalid_input};
    }
    const auto cancelled = operations.cancel_job(job.request_id);
    if (!cancelled.has_value()) {
        return std::unexpected{cancelled.error()};
    }
    if (!result_matches(*cancelled, job.request_id) ||
        !std::holds_alternative<NotStarted>(cancelled->outcome)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    return {};
}

TargetController::~TargetController() {
    if (!closed_) {
        std::terminate();
    }
}

auto TargetController::verify_direct_precommit() const -> Result<void> {
    const RootValidatedDirectQueuedControllerCapability *const capability =
        direct_endpoint_ == nullptr ? nullptr : direct_endpoint_->capability();
    return capability == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                 : capability->verify_precommit();
}

auto TargetController::verify_direct_precommit_sender(const KernelPeer &peer) const
    -> Result<void> {
    const RootValidatedDirectQueuedControllerCapability *const capability =
        direct_endpoint_ == nullptr ? nullptr : direct_endpoint_->capability();
    return capability == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                 : capability->verify_precommit_sender(peer);
}

auto TargetController::verify_direct_original_owner_turn_sender(const KernelPeer &peer) const
    -> Result<void> {
    const RootValidatedDirectQueuedControllerCapability *const capability =
        direct_endpoint_ == nullptr ? nullptr : direct_endpoint_->capability();
    return capability == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                 : capability->verify_original_owner_turn(peer);
}

auto TargetController::verify_direct_result_recipient(const KernelPeer &peer) const
    -> Result<void> {
    const RootValidatedDirectQueuedControllerCapability *const capability =
        direct_endpoint_ == nullptr ? nullptr : direct_endpoint_->capability();
    return capability == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                 : capability->verify_result_recipient(peer);
}

auto TargetController::publish_direct_result(const ExecutionResult &result) -> Result<void> {
    if (direct_endpoint_ == nullptr || direct_publisher_ == nullptr) {
        return direct_endpoint_ == nullptr ? Result<void>{}
                                           : Result<void>{std::unexpected{Error::denied}};
    }
    return direct_publisher_->publish_from_store(job_, result);
}

auto TargetController::retry_pending_direct_publication() -> Result<void> {
    if (!pending_direct_publication_.has_value()) {
        return {};
    }
    const auto published = publish_direct_result(*pending_direct_publication_);
    if (!published.has_value()) {
        return std::unexpected{published.error()};
    }
    pending_direct_publication_.reset();
    return {};
}

auto TargetController::bind_precommit_sources() -> Result<void> {
    if (state_ != TargetControllerState::precommit || sources_bound_) {
        return std::unexpected{Error::denied};
    }
    if ((direct_endpoint_ != nullptr && !verify_direct_precommit().has_value()) ||
        (capability_.has_value() && !capability_->verify_live().has_value())) {
        const auto cancelled = cancel_precommit();
        return cancelled.has_value() ? Result<void>{std::unexpected{Error::denied}}
                                     : Result<void>{std::unexpected{cancelled.error()}};
    }
    const auto bound = operations_.bind_precommit_sources(job_, sources_);
    if (!bound.has_value()) {
        const auto cancelled = cancel_precommit();
        return cancelled.has_value() ? Result<void>{std::unexpected{bound.error()}}
                                     : Result<void>{std::unexpected{cancelled.error()}};
    }
    if (direct_endpoint_ != nullptr && !verify_direct_precommit().has_value()) {
        const auto cancelled = cancel_precommit();
        return cancelled.has_value() ? Result<void>{std::unexpected{Error::denied}}
                                     : Result<void>{std::unexpected{cancelled.error()}};
    }
    sources_bound_ = true;
    return {};
}

auto TargetController::bind_approval_deadline(const std::chrono::steady_clock::time_point deadline)
    -> Result<void> {
    if (state_ != TargetControllerState::precommit || !sources_bound_ ||
        approval_deadline_.has_value() || deadline <= std::chrono::steady_clock::time_point{} ||
        deadline > deadline_) {
        return std::unexpected{Error::denied};
    }
    const auto current = tick();
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    if (*current != TargetControllerState::precommit) {
        return std::unexpected{Error::denied};
    }
    if (deadline <= std::chrono::steady_clock::now()) {
        const auto cancelled = cancel_precommit();
        return std::unexpected{cancelled.has_value() ? Error::expired : cancelled.error()};
    }
    approval_deadline_ = deadline;
    return {};
}

auto TargetController::claim_seat_proof_state() -> Result<void> {
    const auto current = tick();
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    if (*current != TargetControllerState::precommit || !sources_bound_ || seat_proof_claimed_) {
        return std::unexpected{Error::denied};
    }
    seat_proof_claimed_ = true;
    return {};
}

auto TargetController::relay_lost() const noexcept -> bool {
    if (direct_endpoint_ != nullptr) {
        const RootValidatedDirectQueuedControllerCapability *const capability =
            direct_endpoint_->capability();
        return capability == nullptr || !capability->verify_direct_role_live().has_value();
    }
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
    if (!result_matches(*cancelled, job_.request_id)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    update_state(*cancelled);
    pending_direct_publication_ = *cancelled;
    const auto published = retry_pending_direct_publication();
    if (!published.has_value()) {
        return std::unexpected{published.error()};
    }
    return {};
}

auto TargetController::request_committed_auth_stop() -> Result<void> {
    if (committed_auth_stop_requested_) {
        return {};
    }
    const auto cancelled = operations_.cancel_job(job_.request_id);
    if (!cancelled.has_value()) {
        return std::unexpected{cancelled.error()};
    }
    if (!result_matches(*cancelled, job_.request_id)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    committed_auth_stop_requested_ = true;
    return {};
}

auto TargetController::revoke_relay() -> Result<void> {
    if (relay_revoked_) {
        return {};
    }
    if (direct_endpoint_ != nullptr) {
        relay_revoked_ = true;
        return {};
    }
    if (capability_.has_value()) {
        const auto revoked = revoke_capability(*capability_);
        if (!revoked.has_value()) {
            return std::unexpected{revoked.error()};
        }
    }
    relay_revoked_ = true;
    return {};
}

auto TargetController::tick() -> Result<TargetControllerState> {
    const auto published = retry_pending_direct_publication();
    if (!published.has_value()) {
        return std::unexpected{published.error()};
    }
    if (state_ == TargetControllerState::precommit) {
        if (std::chrono::steady_clock::now() >= approval_deadline_.value_or(deadline_) ||
            relay_lost() ||
            (direct_endpoint_ != nullptr && !verify_direct_precommit().has_value()) ||
            (capability_.has_value() && !capability_->verify_live().has_value())) {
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
        pending_direct_publication_ = **polled;
        const auto terminal_published = retry_pending_direct_publication();
        if (!terminal_published.has_value()) {
            return std::unexpected{terminal_published.error()};
        }
    }
    return state_;
}

auto TargetController::cancel_for_reply() -> Result<TargetControllerState> {
    if (state_ == TargetControllerState::precommit || state_ == TargetControllerState::cancelling) {
        const auto cancelled = cancel_precommit();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
    } else if (state_ == TargetControllerState::committed) {
        const auto current = tick();
        if (!current.has_value()) {
            return std::unexpected{current.error()};
        }
    }
    return state_;
}

auto TargetController::quiesce_for_maintenance() -> Result<void> {
    if (closed_) {
        return {};
    }
    if (state_ == TargetControllerState::precommit || state_ == TargetControllerState::cancelling) {
        const auto cancelled = cancel_precommit();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
    }
    if (state_ != TargetControllerState::committed) {
        return close();
    }
    if (direct_endpoint_ != nullptr) {
        return std::unexpected{Error::unavailable};
    }
    const auto stopped = request_committed_auth_stop();
    if (!stopped.has_value()) {
        return std::unexpected{stopped.error()};
    }
    const auto revoked = revoke_relay();
    if (!revoked.has_value()) {
        return std::unexpected{revoked.error()};
    }
    return {};
}

auto TargetController::ready_for_terminal_cleanup() const noexcept -> bool {
    const bool terminal = state_ == TargetControllerState::cancelled ||
                          state_ == TargetControllerState::finished ||
                          state_ == TargetControllerState::unknown;
    return terminal && !pending_direct_publication_.has_value() &&
           (relay_lost() || std::chrono::steady_clock::now() >= deadline_);
}

auto TargetController::begin_commit(const TargetControllerSeatFreshness &freshness,
                                    TargetControllerCommitter &committer)
    -> Result<ExecutionResult> {
    const auto current = tick();
    if (!current.has_value()) {
        report_target_commit_stage("tick_before_freshness", current.error());
        return std::unexpected{current.error()};
    }
    if (*current != TargetControllerState::precommit || !sources_bound_) {
        report_target_commit_stage("precommit_sources", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto fresh = freshness.is_fresh(job_.request_id);
    if (!fresh.has_value()) {
        const auto cancelled = cancel_precommit();
        const Error error = cancelled.has_value() ? fresh.error() : cancelled.error();
        report_target_commit_stage("freshness", error);
        return std::unexpected{error};
    }
    // Single-threaded callers cannot run a cancellation callback between the freshness decision
    // and this recheck. A relay or deadline change observed here cancels before commitment.
    const auto rechecked = tick();
    if (!rechecked.has_value()) {
        report_target_commit_stage("tick_after_freshness", rechecked.error());
        return std::unexpected{rechecked.error()};
    }
    if (*rechecked != TargetControllerState::precommit) {
        report_target_commit_stage("relay_or_capability", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto committed = committer.begin_commit(job_);
    if (!committed.has_value()) {
        // The committer did not prove durable commitment. Cancellation races safely with a
        // possible late commitment: Launcher then returns Committed rather than NotStarted.
        const auto cancelled = cancel_precommit();
        const Error error = cancelled.has_value() ? committed.error() : cancelled.error();
        report_target_commit_stage("launcher", error);
        return std::unexpected{error};
    }
    // Launcher has proved a native state. Retain it before any fallible durable publication so a
    // publication retry can never send a cancellation for already committed work.
    update_state(*committed);
    pending_direct_publication_ = *committed;
    const auto published = retry_pending_direct_publication();
    if (!published.has_value()) {
        report_target_commit_stage("outcome_publication", published.error());
        return std::unexpected{published.error()};
    }
    if (state_ != TargetControllerState::committed && state_ != TargetControllerState::finished) {
        report_target_commit_stage("committed_state", Error::denied);
        return std::unexpected{Error::denied};
    }
    return *committed;
}

auto TargetController::close() -> Result<void> {
    if (closed_) {
        return {};
    }
    if (pending_direct_publication_.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    if (state_ == TargetControllerState::precommit || state_ == TargetControllerState::cancelling) {
        const auto cancelled = cancel_precommit();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
    }
    if (state_ == TargetControllerState::committed) {
        const auto current = tick();
        if (!current.has_value()) {
            return std::unexpected{current.error()};
        }
    }
    if (state_ == TargetControllerState::precommit || state_ == TargetControllerState::cancelling ||
        state_ == TargetControllerState::committed) {
        return std::unexpected{Error::unavailable};
    }
    if (direct_endpoint_ == nullptr) {
        const auto revoked = revoke_relay();
        if (!revoked.has_value()) {
            return std::unexpected{revoked.error()};
        }
    }
    closed_ = true;
    return {};
}

} // namespace omarchy::privilege

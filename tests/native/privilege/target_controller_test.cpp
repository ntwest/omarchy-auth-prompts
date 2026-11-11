#include "broker.hpp"
#include "launcher.hpp"
#include "scope.hpp"
#include "target_controller.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace omarchy::privilege {

class TargetControllerRelayTestFactory final {
  public:
    [[nodiscard]] static auto create(KernelPeer peer) -> Result<TargetControllerRelay> {
        const ProcessIdentity process = peer.process();
        if (process.uid == 0U || process.pid <= 0 || process.start_identity == 0U ||
            peer.cgroup_identity() == 0U || peer.pidfd() < 0) {
            return std::unexpected{Error::denied};
        }
        auto streams = peer.take_transferred_descriptors();
        if (!validate_relay_stdio(streams).has_value()) {
            return std::unexpected{Error::denied};
        }
        auto pidfd = TargetControllerRelay::duplicate(peer.pidfd());
        auto input = TargetControllerRelay::duplicate(streams[0].get());
        auto output = TargetControllerRelay::duplicate(streams[1].get());
        if (!pidfd.has_value() || !input.has_value() || !output.has_value()) {
            return std::unexpected{Error::unavailable};
        }
        return TargetControllerRelay{process, std::move(*pidfd), std::move(*input),
                                     std::move(*output), std::nullopt};
    }
};

class TargetControllerTestAccess final {
  public:
    static auto stage_pending_publication(TargetController &controller,
                                          const ExecutionResult &result) -> void {
        controller.pending_direct_publication_ = result;
    }

    static auto clear_pending_publication(TargetController &controller) -> void {
        controller.pending_direct_publication_.reset();
    }
};

} // namespace omarchy::privilege

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    auto reset(const int next = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = next;
    }

  private:
    int descriptor_;
};

[[nodiscard]] auto request_id(const std::byte value) -> privilege::RequestId {
    privilege::RequestId result{};
    result.value.front() = value;
    return result;
}

[[nodiscard]] auto execution_result(const privilege::RequestId &id,
                                    const privilege::ExecutionOutcome outcome)
    -> privilege::ExecutionResult {
    return {.request_id = id, .outcome = outcome};
}

[[nodiscard]] auto owned_job() -> privilege::OwnedJob {
    privilege::OwnedJob job{};
    job.request_id = request_id(std::byte{1});
    job.route_id = {.value = request_id(std::byte{2}).value};
    job.scope.route_id = {.value = request_id(std::byte{2}).value};
    job.scope.request_id = request_id(std::byte{3});
    job.state = privilege::ExecutionState::not_started;
    return job;
}

class Operations final : public privilege::TargetControllerOperations {
  public:
    [[nodiscard]] auto bind_precommit_sources(const privilege::OwnedJob &,
                                              const privilege::PrecommitSources &sources)
        -> privilege::Result<void> override {
        ++bind_calls;
        if (bind_error.has_value()) {
            return std::unexpected{*bind_error};
        }
        return sources.live() ? privilege::Result<void>{}
                              : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto cancel_job(const privilege::RequestId &id)
        -> privilege::Result<privilege::ExecutionResult> override {
        ++cancel_calls;
        trace.push_back('X');
        if (cancel_error.has_value()) {
            return std::unexpected{*cancel_error};
        }
        return cancel_result.has_value()
                   ? privilege::Result<privilege::ExecutionResult>{*cancel_result}
                   : privilege::Result<privilege::ExecutionResult>{
                         execution_result(id, privilege::NotStarted{})};
    }

    [[nodiscard]] auto poll_committed_job(privilege::OwnedJob &)
        -> privilege::Result<std::optional<privilege::ExecutionResult>> override {
        ++poll_calls;
        return poll_result;
    }

    unsigned int bind_calls{};
    unsigned int cancel_calls{};
    unsigned int poll_calls{};
    std::optional<privilege::Error> bind_error;
    std::optional<privilege::Error> cancel_error;
    std::optional<privilege::ExecutionResult> cancel_result;
    std::optional<privilege::ExecutionResult> poll_result;
    std::string trace;
};

template <typename Controller>
concept has_direct_queued_factory =
    requires(std::optional<privilege::RootValidatedDirectQueuedControllerCapability> &capability,
             const std::chrono::steady_clock::time_point deadline,
             privilege::TargetControllerOperations &operations,
             std::unique_ptr<privilege::DirectQueuedOutcomePublisher> &publisher) {
        {
            Controller::create_direct(capability, deadline, operations, publisher)
        } -> std::same_as<privilege::Result<std::unique_ptr<Controller>>>;
    };

static_assert(std::is_nothrow_move_constructible_v<
              std::optional<privilege::RootValidatedDirectQueuedControllerCapability>>);
static_assert(std::is_nothrow_move_assignable_v<
              std::optional<privilege::RootValidatedDirectQueuedControllerCapability>>);
static_assert(
    std::is_nothrow_move_constructible_v<std::unique_ptr<privilege::DirectQueuedOutcomePublisher>>);
static_assert(
    std::is_nothrow_move_assignable_v<std::unique_ptr<privilege::DirectQueuedOutcomePublisher>>);

template <typename Controller>
[[nodiscard]] auto direct_factory_rejects_missing_owners_without_adoption() -> bool {
    // This is intentionally a typed API RED checkpoint, not evidence that a
    // fabricated root capability is valid. A genuine capability and OutcomeStore
    // require the guest acceptance.
    if constexpr (!has_direct_queued_factory<Controller>) {
        return check(false, "RED: direct factory API is not present");
    } else {
        std::optional<privilege::RootValidatedDirectQueuedControllerCapability> capability;
        std::unique_ptr<privilege::DirectQueuedOutcomePublisher> publisher;
        Operations operations;
        const auto controller = Controller::create_direct(
            capability, std::chrono::steady_clock::now() + std::chrono::seconds{1}, operations,
            publisher);
        return check(!controller.has_value() &&
                         controller.error() == privilege::Error::invalid_input &&
                         !capability.has_value() && publisher == nullptr,
                     "direct factory rejects missing owners without adoption");
    }
}

class Freshness final : public privilege::TargetControllerSeatFreshness {
  public:
    [[nodiscard]] auto is_fresh(const privilege::RequestId &) const
        -> privilege::Result<void> override {
        trace->push_back('F');
        if (on_check) {
            on_check();
        }
        return result;
    }

    privilege::Result<void> result;
    std::string *trace{};
    std::function<void()> on_check;
};

class Committer final : public privilege::TargetControllerCommitter {
  public:
    [[nodiscard]] auto begin_commit(privilege::OwnedJob &)
        -> privilege::Result<privilege::ExecutionResult> override {
        ++begin_calls;
        trace->push_back('C');
        return result;
    }

    privilege::Result<privilege::ExecutionResult> result{
        execution_result(request_id(std::byte{1}), privilege::Committed{})};
    std::string *trace{};
    unsigned int begin_calls{};
};

class RelayFixture final {
  public:
    [[nodiscard]] static auto create() -> privilege::Result<std::unique_ptr<RelayFixture>> {
        std::array<int, 2> transport{-1, -1};
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, transport.data()) != 0) {
            return std::unexpected{privilege::Error::unavailable};
        }
        const Descriptor sender{transport[0]};
        const Descriptor receiver{transport[1]};
        std::array<int, 2> input{-1, -1};
        if (::pipe2(input.data(), O_CLOEXEC) != 0) {
            return std::unexpected{privilege::Error::unavailable};
        }
        const Descriptor input_sent{input[0]};
        Descriptor input_peer{input[1]};
        std::array<int, 2> output{-1, -1};
        if (::pipe2(output.data(), O_CLOEXEC) != 0) {
            return std::unexpected{privilege::Error::unavailable};
        }
        Descriptor output_peer{output[0]};
        const Descriptor output_sent{output[1]};
        if (!privilege::KernelPeer::enable_capture(receiver.get()).has_value()) {
            return std::unexpected{privilege::Error::unavailable};
        }
        std::byte marker{1};
        iovec vector{.iov_base = &marker, .iov_len = 1U};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(2U * sizeof(int))> control{};
        msghdr message{};
        message.msg_iov = &vector;
        message.msg_iovlen = 1U;
        message.msg_control = control.data();
        message.msg_controllen = control.size();
        auto *const ancillary = CMSG_FIRSTHDR(&message);
        ancillary->cmsg_level = SOL_SOCKET;
        ancillary->cmsg_type = SCM_RIGHTS;
        ancillary->cmsg_len = CMSG_LEN(2U * sizeof(int));
        const std::array<int, 2> sent{input_sent.get(), output_sent.get()};
        // INVARIANT: SCM_RIGHTS payload safely stores these two fds.
        std::memcpy(CMSG_DATA(ancillary), sent.data(), sizeof(sent));
        std::array<std::byte, 1> payload{};
        auto received = ::sendmsg(sender.get(), &message, MSG_NOSIGNAL) == 1
                            ? privilege::KernelPeer::receive(receiver.get(), payload)
                            : privilege::Result<std::pair<privilege::KernelPeer, std::size_t>>{
                                  std::unexpected{privilege::Error::unavailable}};
        if (!received.has_value() || received->second != 1U || payload.front() != marker) {
            return std::unexpected{privilege::Error::unavailable};
        }
        auto relay =
            privilege::TargetControllerRelayTestFactory::create(std::move(received->first));
        if (!relay.has_value()) {
            return std::unexpected{relay.error()};
        }
        return std::make_unique<RelayFixture>(std::move(*relay), std::move(input_peer),
                                              std::move(output_peer));
    }

    RelayFixture(const RelayFixture &) = delete;
    auto operator=(const RelayFixture &) -> RelayFixture & = delete;
    RelayFixture(RelayFixture &&) = delete;
    auto operator=(RelayFixture &&) -> RelayFixture & = delete;
    ~RelayFixture() = default;

    [[nodiscard]] auto take_relay() -> privilege::TargetControllerRelay {
        return std::move(relay_);
    }
    auto close_input_peer() noexcept -> void { input_peer_.reset(); }

    // Public only so std::make_unique can retain sole ownership after KernelPeer
    // validation.
    RelayFixture(privilege::TargetControllerRelay relay, Descriptor input_peer,
                 Descriptor output_peer) noexcept
        : relay_{std::move(relay)}, input_peer_{std::move(input_peer)},
          output_peer_{std::move(output_peer)} {}

  private:
    privilege::TargetControllerRelay relay_;
    Descriptor input_peer_;
    Descriptor output_peer_;
};

[[nodiscard]] auto create_controller(RelayFixture &relay, Operations &operations,
                                     const std::chrono::steady_clock::time_point deadline)
    -> privilege::Result<std::unique_ptr<privilege::TargetController>> {
    return privilege::TargetController::create(relay.take_relay(), owned_job(), deadline,
                                               operations);
}

[[nodiscard]] auto binds_sources_once() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value()) {
        return false;
    }
    const auto first = (*controller)->bind_precommit_sources();
    const auto second = (*controller)->bind_precommit_sources();
    const auto closed = (*controller)->close();
    return check(first.has_value() && !second.has_value() && closed.has_value() &&
                     operations.bind_calls == 1U && operations.cancel_calls == 1U,
                 "controller binds a live precommit source exactly once");
}

[[nodiscard]] auto claims_seat_proof_state_once() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto first = (*controller)->claim_seat_proof_state();
    const auto second = (*controller)->claim_seat_proof_state();
    const auto closed = (*controller)->close();
    return check(first.has_value() && !second.has_value() && closed.has_value(),
                 "controller admits one seat proof state per held job");
}

[[nodiscard]] auto approval_deadline_cancels_idle_job_once() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{30});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{250};
    const auto bound = (*controller)->bind_approval_deadline(deadline);
    const auto replacement =
        (*controller)
            ->bind_approval_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{20});
    std::this_thread::sleep_until(deadline + std::chrono::milliseconds{1});
    const auto expired = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(bound.has_value() && !replacement.has_value() && expired.has_value() &&
                     *expired == privilege::TargetControllerState::cancelled &&
                     operations.cancel_calls == 1U && closed.has_value(),
                 "idle held job cancels at its fixed approval deadline");
}

[[nodiscard]] auto expired_approval_deadline_refuses_binding() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{30});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto expired = (*controller)->bind_approval_deadline(std::chrono::steady_clock::now());
    const auto closed = (*controller)->close();
    return check(!expired.has_value() && expired.error() == privilege::Error::expired &&
                     (*controller)->state() == privilege::TargetControllerState::cancelled &&
                     operations.cancel_calls == 1U && closed.has_value(),
                 "expired launcher deadline cancels before challenge retention");
}

[[nodiscard]] auto cancellation_keeps_controller_open_for_reply() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto cancelled = (*controller)->cancel_for_reply();
    const auto retained = (*controller)->tick();
    const bool reply_window_open = !(*controller)->ready_for_terminal_cleanup();
    (*relay)->close_input_peer();
    const bool released_after_disconnect = (*controller)->ready_for_terminal_cleanup();
    const auto closed = (*controller)->close();
    return check(
        cancelled.has_value() && *cancelled == privilege::TargetControllerState::cancelled &&
            retained.has_value() && *retained == privilege::TargetControllerState::cancelled &&
            reply_window_open && released_after_disconnect && closed.has_value() &&
            operations.cancel_calls == 1U,
        "cancelled job keeps relay alive until its stream disconnects");
}

[[nodiscard]] auto cancellation_racing_commit_reports_possible_execution() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    const auto job = owned_job();
    operations.cancel_result = execution_result(job.request_id, privilege::Committed{});
    operations.poll_result =
        execution_result(job.request_id, privilege::Finished{privilege::Exited{.status = 0}});
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto cancelled = (*controller)->cancel_for_reply();
    const bool still_open = !(*controller)->ready_for_terminal_cleanup();
    const auto polled = (*controller)->tick();
    (*relay)->close_input_peer();
    const auto closed = (*controller)->close();
    return check(cancelled.has_value() &&
                     *cancelled == privilege::TargetControllerState::committed && still_open &&
                     polled.has_value() && *polled == privilege::TargetControllerState::finished &&
                     closed.has_value() && operations.cancel_calls == 1U,
                 "cancel racing commitment never reports not-started");
}

[[nodiscard]] auto bind_failure_cancels_exact_held_job() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    operations.bind_error = privilege::Error::unavailable;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value()) {
        return false;
    }
    const auto bound = (*controller)->bind_precommit_sources();
    const auto closed = (*controller)->close();
    return check(!bound.has_value() && bound.error() == privilege::Error::unavailable &&
                     (*controller)->state() == privilege::TargetControllerState::cancelled &&
                     operations.cancel_calls == 1U && closed.has_value(),
                 "precommit binding failure cancels the exact held job");
}

[[nodiscard]] auto cancellation_before_create_is_retryable() -> bool {
    Operations operations;
    const auto job = owned_job();
    operations.cancel_error = privilege::Error::unavailable;
    const auto first = privilege::TargetController::cancel_held_job(job, operations);
    operations.cancel_error.reset();
    const auto second = privilege::TargetController::cancel_held_job(job, operations);
    return check(!first.has_value() && first.error() == privilege::Error::unavailable &&
                     second.has_value() && operations.cancel_calls == 2U,
                 "setup cancellation remains retryable with the caller-held job");
}

[[nodiscard]] auto relay_loss_cancels_precommit() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    (*relay)->close_input_peer();
    const auto state = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(state.has_value() && *state == privilege::TargetControllerState::cancelled &&
                     closed.has_value() && operations.cancel_calls == 1U,
                 "validated relay stream loss cancels an uncommitted held job");
}

[[nodiscard]] auto expiry_retries_failed_cancellation() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    operations.cancel_error = privilege::Error::unavailable;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller =
        create_controller(**relay, operations, std::chrono::steady_clock::now());
    if (!controller.has_value()) {
        return false;
    }
    const auto first = (*controller)->tick();
    operations.cancel_error.reset();
    const auto second = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(!first.has_value() && first.error() == privilege::Error::unavailable &&
                     second.has_value() && *second == privilege::TargetControllerState::cancelled &&
                     closed.has_value() && operations.cancel_calls == 2U,
                 "expired controller retries fallible precommit cancellation "
                 "before close");
}

[[nodiscard]] auto committed_job_never_regresses_to_not_started() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    const auto id = request_id(std::byte{1});
    operations.cancel_result = execution_result(id, privilege::Committed{});
    operations.poll_result = execution_result(id, privilege::NotStarted{});
    if (!relay.has_value()) {
        return false;
    }
    const auto controller =
        create_controller(**relay, operations, std::chrono::steady_clock::now());
    if (!controller.has_value()) {
        return false;
    }
    const auto committed = (*controller)->tick();
    const auto polled = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(
        committed.has_value() && *committed == privilege::TargetControllerState::committed &&
            !polled.has_value() && polled.error() == privilege::Error::unknown_execution_outcome &&
            (*controller)->state() == privilege::TargetControllerState::unknown &&
            closed.has_value() && operations.cancel_calls == 1U && operations.poll_calls == 1U,
        "committed jobs never regress to NotStarted");
}

[[nodiscard]] auto fresh_commit_calls_committer_after_freshness() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    operations.poll_result = execution_result(request_id(std::byte{1}),
                                              privilege::Finished{privilege::Exited{.status = 0}});
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto committed = (*controller)->begin_commit(freshness, committer);
    const auto closed = (*controller)->close();
    return check(committed.has_value() &&
                     std::holds_alternative<privilege::Committed>(committed->outcome) &&
                     trace == "FC" && committer.begin_calls == 1U && closed.has_value(),
                 "freshness is checked before the committer starts a job");
}

[[nodiscard]] auto stale_freshness_refuses_before_commit() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.result = std::unexpected{privilege::Error::expired};
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto refused = (*controller)->begin_commit(freshness, committer);
    const auto closed = (*controller)->close();
    return check(!refused.has_value() && refused.error() == privilege::Error::expired &&
                     trace == "F" && committer.begin_calls == 0U && operations.cancel_calls == 1U &&
                     closed.has_value(),
                 "stale freshness refuses before the committer can start a job");
}

[[nodiscard]] auto fast_finished_commit_is_a_success() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    committer.result = execution_result(request_id(std::byte{1}),
                                        privilege::Finished{privilege::Exited{.status = 0}});
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto committed = (*controller)->begin_commit(freshness, committer);
    const auto closed = (*controller)->close();
    return check(committed.has_value() &&
                     std::holds_alternative<privilege::Finished>(committed->outcome) &&
                     (*controller)->state() == privilege::TargetControllerState::finished &&
                     trace == "FC" && closed.has_value(),
                 "a fast finished durable commitment is accepted");
}

[[nodiscard]] auto committer_error_keeps_cancellation_retriable() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    committer.result = std::unexpected{privilege::Error::unavailable};
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto refused = (*controller)->begin_commit(freshness, committer);
    const auto closed = (*controller)->close();
    return check(!refused.has_value() && refused.error() == privilege::Error::unavailable &&
                     (*controller)->state() == privilege::TargetControllerState::cancelled &&
                     trace == "FC" && operations.trace == "X" && operations.cancel_calls == 1U &&
                     closed.has_value(),
                 "a committer error cancels before ownership can close");
}

[[nodiscard]] auto relay_loss_after_freshness_refuses_before_commit() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    freshness.on_check = [&relay] { (*relay)->close_input_peer(); };
    Committer committer;
    committer.trace = &trace;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value()) {
        return false;
    }
    const auto refused = (*controller)->begin_commit(freshness, committer);
    const auto closed = (*controller)->close();
    return check(!refused.has_value() && refused.error() == privilege::Error::denied &&
                     trace == "F" && committer.begin_calls == 0U && operations.cancel_calls == 1U &&
                     closed.has_value(),
                 "relay liveness is rechecked after freshness and before commit");
}

[[nodiscard]] auto maintenance_quiesce_keeps_committed_job_pollable() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value() ||
        !(*controller)->begin_commit(freshness, committer).has_value()) {
        return false;
    }
    const auto first = (*controller)->quiesce_for_maintenance();
    const auto second = (*controller)->quiesce_for_maintenance();
    const auto pending = (*controller)->tick();
    operations.poll_result = execution_result(request_id(std::byte{1}),
                                              privilege::Finished{privilege::Exited{.status = 0}});
    const auto finished = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(
        first.has_value() && second.has_value() && pending.has_value() &&
            *pending == privilege::TargetControllerState::committed && finished.has_value() &&
            *finished == privilege::TargetControllerState::finished && closed.has_value() &&
            operations.cancel_calls == 1U && operations.poll_calls == 2U,
        "maintenance quiesce stops authorization once while committed "
        "work remains pollable");
}

[[nodiscard]] auto maintenance_quiesce_refuses_unbound_cancellation_result() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    operations.cancel_result = execution_result(request_id(std::byte{9}), privilege::NotStarted{});
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value() ||
        !(*controller)->begin_commit(freshness, committer).has_value()) {
        return false;
    }
    const auto refused = (*controller)->quiesce_for_maintenance();
    const bool still_committed =
        (*controller)->state() == privilege::TargetControllerState::committed;
    operations.cancel_result = execution_result(request_id(std::byte{1}), privilege::NotStarted{});
    const auto quiesced = (*controller)->quiesce_for_maintenance();
    operations.poll_result = execution_result(request_id(std::byte{1}),
                                              privilege::Finished{privilege::Exited{.status = 0}});
    const auto finished = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(!refused.has_value() &&
                     refused.error() == privilege::Error::unknown_execution_outcome &&
                     still_committed && quiesced.has_value() && finished.has_value() &&
                     closed.has_value() && operations.cancel_calls == 2U,
                 "maintenance refuses a cancellation result for another job");
}

[[nodiscard]] auto maintenance_quiesce_retries_failed_stop_without_fake_closure() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    std::string trace;
    Freshness freshness;
    freshness.trace = &trace;
    Committer committer;
    committer.trace = &trace;
    operations.cancel_error = privilege::Error::unavailable;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value() || !(*controller)->bind_precommit_sources().has_value() ||
        !(*controller)->begin_commit(freshness, committer).has_value()) {
        return false;
    }
    const auto first = (*controller)->quiesce_for_maintenance();
    const bool still_committed =
        (*controller)->state() == privilege::TargetControllerState::committed;
    operations.cancel_error.reset();
    const auto second = (*controller)->quiesce_for_maintenance();
    operations.poll_result = execution_result(request_id(std::byte{1}),
                                              privilege::Finished{privilege::Exited{.status = 0}});
    const auto finished = (*controller)->tick();
    const auto closed = (*controller)->close();
    return check(!first.has_value() && first.error() == privilege::Error::unavailable &&
                     still_committed && second.has_value() && finished.has_value() &&
                     closed.has_value() && operations.cancel_calls == 2U,
                 "maintenance stop failures leave the scope unclosed until a retry "
                 "succeeds");
}

[[nodiscard]] auto maintenance_quiesce_cancels_and_closes_precommit_work() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value()) {
        return false;
    }
    const auto first = (*controller)->quiesce_for_maintenance();
    const auto second = (*controller)->quiesce_for_maintenance();
    return check(first.has_value() && second.has_value() &&
                     (*controller)->state() == privilege::TargetControllerState::cancelled &&
                     operations.cancel_calls == 1U,
                 "maintenance cancels and closes precommit work");
}

[[nodiscard]] auto pending_publication_prevents_terminal_cleanup() -> bool {
    auto relay = RelayFixture::create();
    Operations operations;
    if (!relay.has_value()) {
        return false;
    }
    const auto controller = create_controller(
        **relay, operations, std::chrono::steady_clock::now() + std::chrono::seconds{1});
    if (!controller.has_value()) {
        return false;
    }
    privilege::TargetControllerTestAccess::stage_pending_publication(
        **controller, execution_result(request_id(std::byte{1}), privilege::NotStarted{}));
    const auto closed = (*controller)->close();
    const bool cleanup_retained = !(*controller)->ready_for_terminal_cleanup();
    privilege::TargetControllerTestAccess::clear_pending_publication(**controller);
    const auto released = (*controller)->close();
    return check(!closed.has_value() && closed.error() == privilege::Error::unavailable &&
                     cleanup_retained && released.has_value(),
                 "pending outcome publication retains terminal controller ownership");
}

} // namespace

auto main() -> int {
    return direct_factory_rejects_missing_owners_without_adoption<privilege::TargetController>() &&
                   binds_sources_once() && claims_seat_proof_state_once() &&
                   approval_deadline_cancels_idle_job_once() &&
                   expired_approval_deadline_refuses_binding() &&
                   cancellation_keeps_controller_open_for_reply() &&
                   cancellation_racing_commit_reports_possible_execution() &&
                   bind_failure_cancels_exact_held_job() &&
                   cancellation_before_create_is_retryable() && relay_loss_cancels_precommit() &&
                   expiry_retries_failed_cancellation() &&
                   committed_job_never_regresses_to_not_started() &&
                   fresh_commit_calls_committer_after_freshness() &&
                   stale_freshness_refuses_before_commit() && fast_finished_commit_is_a_success() &&
                   committer_error_keeps_cancellation_retriable() &&
                   relay_loss_after_freshness_refuses_before_commit() &&
                   maintenance_quiesce_keeps_committed_job_pollable() &&
                   maintenance_quiesce_refuses_unbound_cancellation_result() &&
                   maintenance_quiesce_retries_failed_stop_without_fake_closure() &&
                   maintenance_quiesce_cancels_and_closes_precommit_work() &&
                   pending_publication_prevents_terminal_cleanup()
               ? 0
               : 1;
}

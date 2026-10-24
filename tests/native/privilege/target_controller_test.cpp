#include "launcher.hpp"
#include "target_controller.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <optional>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name)
    -> bool {
  if (!condition) {
    std::cerr << "failed: " << name << '\n';
  }
  return condition;
}

class Descriptor final {
public:
  explicit Descriptor(const int descriptor = -1) noexcept
      : descriptor_{descriptor} {}
  Descriptor(const Descriptor &) = delete;
  auto operator=(const Descriptor &) -> Descriptor & = delete;
  Descriptor(Descriptor &&other) noexcept
      : descriptor_{std::exchange(other.descriptor_, -1)} {}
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
                                    privilege::ExecutionOutcome outcome)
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
  [[nodiscard]] auto
  bind_precommit_sources(const privilege::OwnedJob &,
                         const privilege::PrecommitSources &sources)
      -> privilege::Result<void> override {
    ++bind_calls;
    return sources.live() ? privilege::Result<void>{}
                          : privilege::Result<void>{
                                std::unexpected{privilege::Error::denied}};
  }

  [[nodiscard]] auto cancel_job(const privilege::RequestId &id)
      -> privilege::Result<privilege::ExecutionResult> override {
    ++cancel_calls;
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

  [[nodiscard]] auto begin_commit(privilege::OwnedJob &,
                                  const privilege::ApprovalReceipt &)
      -> privilege::Result<privilege::ExecutionResult> override {
    ++begin_calls;
    return std::unexpected{privilege::Error::denied};
  }

  unsigned int bind_calls{};
  unsigned int cancel_calls{};
  unsigned int poll_calls{};
  unsigned int begin_calls{};
  std::optional<privilege::Error> cancel_error;
  std::optional<privilege::ExecutionResult> cancel_result;
  std::optional<privilege::ExecutionResult> poll_result;
};

struct RelayFixture final {
  Descriptor pidfd{::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK)};
  Descriptor input;
  Descriptor input_peer;
  Descriptor output;
  Descriptor output_peer;

  RelayFixture() {
    std::array<int, 2> input_sockets{-1, -1};
    std::array<int, 2> output_sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                     input_sockets.data()) == 0 &&
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                     output_sockets.data()) == 0) {
      input = Descriptor{input_sockets[0]};
      input_peer = Descriptor{input_sockets[1]};
      output = Descriptor{output_sockets[0]};
      output_peer = Descriptor{output_sockets[1]};
    }
  }

  [[nodiscard]] auto relay() const noexcept
      -> privilege::TargetControllerRelay {
    return {
        .process = {.uid = 1000U, .pid = 17, .start_identity = 1U},
        .pidfd = pidfd.get(),
        .input_stream = input.get(),
        .output_stream = output.get(),
    };
  }

  [[nodiscard]] auto valid() const noexcept -> bool {
    return pidfd.get() >= 0 && input.get() >= 0 && input_peer.get() >= 0 &&
           output.get() >= 0 && output_peer.get() >= 0;
  }
};

[[nodiscard]] auto
create_controller(const RelayFixture &relay, Operations &operations,
                  const std::chrono::steady_clock::time_point deadline)
    -> privilege::Result<std::unique_ptr<privilege::TargetController>> {
  return privilege::TargetController::create(relay.relay(), owned_job(),
                                             deadline, operations);
}

[[nodiscard]] auto binds_sources_once() -> bool {
  const RelayFixture relay;
  Operations operations;
  const auto controller = create_controller(relay, operations,
                                            std::chrono::steady_clock::now() +
                                                std::chrono::seconds{1});
  if (!relay.valid() || !controller.has_value()) {
    return false;
  }
  const auto first = (*controller)->bind_precommit_sources();
  const auto second = (*controller)->bind_precommit_sources();
  return check(first.has_value() && !second.has_value() &&
                   operations.bind_calls == 1U,
               "controller binds a live precommit source exactly once");
}

[[nodiscard]] auto relay_loss_cancels_precommit() -> bool {
  RelayFixture relay;
  Operations operations;
  const auto controller = create_controller(relay, operations,
                                            std::chrono::steady_clock::now() +
                                                std::chrono::seconds{1});
  if (!relay.valid() || !controller.has_value() ||
      !(*controller)->bind_precommit_sources().has_value()) {
    return false;
  }
  relay.input_peer.reset();
  const auto state = (*controller)->tick();
  return check(state.has_value() &&
                   *state == privilege::TargetControllerState::cancelled &&
                   operations.cancel_calls == 1U,
               "relay loss cancels an uncommitted held job");
}

[[nodiscard]] auto relay_exit_cancels_precommit() -> bool {
  const RelayFixture relay;
  Operations operations;
  const auto controller = create_controller(relay, operations,
                                            std::chrono::steady_clock::now() +
                                                std::chrono::seconds{1});
  if (!relay.valid() || !controller.has_value()) {
    return false;
  }
  constexpr std::uint64_t exited{1U};
  if (::write(relay.pidfd.get(), &exited, sizeof(exited)) !=
      static_cast<ssize_t>(sizeof(exited))) {
    return false;
  }
  const auto state = (*controller)->tick();
  return check(state.has_value() &&
                   *state == privilege::TargetControllerState::cancelled &&
                   operations.cancel_calls == 1U,
               "relay pidfd readiness cancels an uncommitted held job");
}

[[nodiscard]] auto expiry_retries_failed_cancellation() -> bool {
  const RelayFixture relay;
  Operations operations;
  operations.cancel_error = privilege::Error::unavailable;
  const auto controller =
      create_controller(relay, operations, std::chrono::steady_clock::now());
  if (!relay.valid() || !controller.has_value()) {
    return false;
  }
  const auto first = (*controller)->tick();
  operations.cancel_error.reset();
  const auto second = (*controller)->tick();
  return check(!first.has_value() &&
                   first.error() == privilege::Error::unavailable &&
                   second.has_value() &&
                   *second == privilege::TargetControllerState::cancelled &&
                   operations.cancel_calls == 2U,
               "expired controller retries durable precommit cancellation");
}

[[nodiscard]] auto destruction_cancels_a_held_precommit_job() -> bool {
  const RelayFixture relay;
  Operations operations;
  {
    const auto controller = create_controller(relay, operations,
                                              std::chrono::steady_clock::now() +
                                                  std::chrono::seconds{1});
    if (!relay.valid() || !controller.has_value()) {
      return false;
    }
  }
  return check(operations.cancel_calls == 1U,
               "destroying a precommit controller cancels its held job");
}

[[nodiscard]] auto committed_job_never_regresses_to_not_started() -> bool {
  const RelayFixture relay;
  Operations operations;
  const auto id = request_id(std::byte{1});
  operations.cancel_result = execution_result(id, privilege::Committed{});
  operations.poll_result = execution_result(id, privilege::NotStarted{});
  const auto controller =
      create_controller(relay, operations, std::chrono::steady_clock::now());
  if (!relay.valid() || !controller.has_value()) {
    return false;
  }
  const auto committed = (*controller)->tick();
  const auto polled = (*controller)->tick();
  return check(
      committed.has_value() &&
          *committed == privilege::TargetControllerState::committed &&
          !polled.has_value() &&
          polled.error() == privilege::Error::unknown_execution_outcome &&
          (*controller)->state() == privilege::TargetControllerState::unknown &&
          operations.cancel_calls == 1U && operations.poll_calls == 1U,
      "committed jobs never regress to NotStarted");
}

[[nodiscard]] auto invalid_relay_is_refused() -> bool {
  Operations operations;
  const privilege::TargetControllerRelay relay{
      .process = {.uid = 1000U, .pid = 0, .start_identity = 0U},
  };
  const auto controller = privilege::TargetController::create(
      relay, owned_job(),
      std::chrono::steady_clock::now() + std::chrono::seconds{1}, operations);
  return check(!controller.has_value() &&
                   controller.error() == privilege::Error::invalid_input,
               "controller refuses incomplete relay handles");
}

} // namespace

auto main() -> int {
  return binds_sources_once() && relay_loss_cancels_precommit() &&
                 relay_exit_cancels_precommit() &&
                 expiry_retries_failed_cancellation() &&
                 destruction_cancels_a_held_precommit_job() &&
                 committed_job_never_regresses_to_not_started() &&
                 invalid_relay_is_refused()
             ? 0
             : 1;
}

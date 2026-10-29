#pragma once

#include "scope.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <sys/types.h>
#include <utility>

namespace omarchy::privilege {

enum class QueuedCommandMode : std::uint8_t { direct = 0U, onward = 1U };

struct QueueTicket final {
    std::array<std::byte, 32> value{};
};
struct InvocationDigest final {
    std::array<std::byte, 32> value{};
};
struct QueueInteractiveCommandReceipt final {
    RequestId request_id;
    QueueTicket ticket;
    RouteId route_id;
    InvocationDigest invocation_digest;
    QueuedCommandMode mode{QueuedCommandMode::direct};
};
struct QueuedInteractiveCommandDispatch final {
    RequestId request_id;
    QueueTicket ticket;
    RouteId route_id;
    Bytes canonical_invocation;
    InvocationDigest invocation_digest;
    MachineIdentity target_broker;
    MachineIdentity recipient_broker;
    QueuedCommandMode mode{QueuedCommandMode::direct};
    std::chrono::nanoseconds remaining_lifetime{};
};
enum class QueuedCommandStatus : std::uint8_t {
    pending = 0U,
    not_started = 1U,
    committed = 2U,
    exited = 3U,
    signaled = 4U,
    unknown = 5U,
};
struct QueuedInteractiveCommandTerminal final {
    RequestId request_id;
    RouteId route_id;
    QueuedCommandStatus status{QueuedCommandStatus::unknown};
    std::optional<std::uint8_t> code;
};

// The broker owns one descriptor for each PIRQ output role after admission. Both roles may refer
// to one sink, such as a merged SSH pipe or fresh PTY. No caller can recover either descriptor
// from the queue record; later direct-output binding may only borrow them after revalidation.
class OutputWriterPair final {
  public:
    OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer) noexcept;
    OutputWriterPair(const OutputWriterPair &) = delete;
    auto operator=(const OutputWriterPair &) -> OutputWriterPair & = delete;
    OutputWriterPair(OutputWriterPair &&) noexcept = default;
    auto operator=(OutputWriterPair &&) noexcept -> OutputWriterPair & = default;
    ~OutputWriterPair() = default;

    [[nodiscard]] static auto capture(OutputWriterPair writers) -> Result<OutputWriterPair>;
    [[nodiscard]] auto verify_live() const -> Result<void>;

  private:
    struct Identity final {
        dev_t device{};
        ino_t inode{};
    };

    OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer, Identity stdout_identity,
                     Identity stderr_identity) noexcept;
    [[nodiscard]] static auto writable_identity(int descriptor) -> Result<Identity>;
    [[nodiscard]] auto stdout_descriptor() const noexcept -> int { return stdout_.get(); }
    [[nodiscard]] auto stderr_descriptor() const noexcept -> int { return stderr_.get(); }

    ReceivedFd stdout_;
    ReceivedFd stderr_;
    Identity stdout_identity_;
    Identity stderr_identity_;

    friend class Broker;
};

} // namespace omarchy::privilege

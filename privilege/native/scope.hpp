#pragma once

#include "types.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace omarchy::privilege {

class ReceivedFd final {
  public:
    explicit ReceivedFd(int descriptor = -1) noexcept;
    ReceivedFd(const ReceivedFd &) = delete;
    auto operator=(const ReceivedFd &) -> ReceivedFd & = delete;
    ReceivedFd(ReceivedFd &&other) noexcept;
    auto operator=(ReceivedFd &&other) noexcept -> ReceivedFd &;
    ~ReceivedFd();

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto release() noexcept -> int;

  private:
    int descriptor_;
};

class KernelPeer final {
  public:
    KernelPeer(const KernelPeer &) = delete;
    auto operator=(const KernelPeer &) -> KernelPeer & = delete;
    KernelPeer(KernelPeer &&other) noexcept;
    auto operator=(KernelPeer &&other) noexcept -> KernelPeer &;
    ~KernelPeer();

    [[nodiscard]] static auto enable_capture(int socket) -> Result<void>;
    [[nodiscard]] static auto receive(int socket, std::span<std::byte> payload)
        -> Result<std::pair<KernelPeer, std::size_t>>;

    [[nodiscard]] auto process() const noexcept -> const ProcessIdentity & { return process_; }
    [[nodiscard]] auto cgroup_identity() const noexcept -> CgroupIdentity {
        return cgroup_identity_;
    }
    [[nodiscard]] auto pidfd() const noexcept -> int { return pidfd_; }
    [[nodiscard]] auto transferred_descriptor_count() const noexcept -> std::size_t {
        return transferred_.size();
    }
    [[nodiscard]] auto take_transferred_descriptors() -> std::vector<ReceivedFd>;

  private:
    KernelPeer(int pidfd, ProcessIdentity process, CgroupIdentity cgroup_identity,
               std::vector<ReceivedFd> transferred) noexcept;

    int pidfd_;
    ProcessIdentity process_;
    CgroupIdentity cgroup_identity_;
    std::vector<ReceivedFd> transferred_;
};

// A future relay-launch request supplies SSH standard input first and standard output second.
// The broker validates the descriptors before it forks the scoped child; this function neither
// takes ownership nor changes descriptor state.
[[nodiscard]] auto validate_relay_stdio(std::span<const ReceivedFd> descriptors) -> Result<void>;

// The returned pidfd is a duplicate of the root-held launcher pidfd.  It identifies the exact
// child recorded in scope and lets the local SSH helper wait for that child without accepting a
// caller-supplied PID.  The caller owns it and must close it when no longer needed.
struct ScopedRelayLaunch final {
    Scope scope;
    ReceivedFd launcher_pidfd;
};

enum class ScopeDisposition {
    local,
    remote,
    refuse,
};

struct ScopeClassification final {
    ScopeDisposition disposition{ScopeDisposition::refuse};
    std::optional<RouteId> route_id;
};

// Route.remaining_lifetime is a duration. The returned Scope.deadline is an absolute
// target-local steady_clock reading in nanoseconds, bound to the current OS boot.
// This initial launcher uses a headless unprivileged command. A later caller may supply
// root-validated user cwd, environment and stdio without changing scope authority.
// An explicit deadline lets the broker preserve a route lease's original absolute limit across
// child and cgroup setup. Other callers retain the route-relative default.
[[nodiscard]] auto scope_launch_deadline(const Route &route,
                                         std::optional<std::chrono::nanoseconds> deadline,
                                         std::chrono::nanoseconds current) noexcept
    -> std::chrono::nanoseconds;
[[nodiscard]] auto launch_scope(const Route &route, const Argv &argv,
                                std::optional<std::chrono::nanoseconds> deadline = std::nullopt)
    -> Result<Scope>;
// Launches only the fixed root-owned scoped relay.  The descriptors are consumed on entry and
// become the relay's stdin and stdout only after it drops to UID 1000.  It preserves the
// route's original absolute deadline.
[[nodiscard]] auto
launch_scoped_relay(const Route &route, std::vector<ReceivedFd> descriptors,
                    std::optional<std::chrono::nanoseconds> deadline = std::nullopt)
    -> Result<ScopedRelayLaunch>;
[[nodiscard]] auto verify_scope(const Scope &scope) -> Result<void>;
[[nodiscard]] auto classify_caller(const KernelPeer &peer) -> Result<ScopeClassification>;
[[nodiscard]] auto close_scope(const RequestId &id) -> Result<void>;

} // namespace omarchy::privilege

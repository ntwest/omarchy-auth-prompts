#pragma once

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace omarchy::privilege {

class BrokerStatusServer;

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

// The broker server creates this only after it owns and listens on the fixed root endpoint.
// While the witness remains live, scope checks inspect its duplicated listening descriptor instead
// of connecting back into the single-threaded broker's own accept queue.
class BrokerListenerWitness final {
  public:
    BrokerListenerWitness(const BrokerListenerWitness &) = delete;
    auto operator=(const BrokerListenerWitness &) -> BrokerListenerWitness & = delete;
    BrokerListenerWitness(BrokerListenerWitness &&other) noexcept;
    auto operator=(BrokerListenerWitness &&other) noexcept -> BrokerListenerWitness &;
    ~BrokerListenerWitness();

  private:
    BrokerListenerWitness(std::uint64_t registration, ProcessId owner) noexcept;
    [[nodiscard]] static auto register_owned_listener(int listener)
        -> Result<BrokerListenerWitness>;
    auto reset() noexcept -> void;

    std::uint64_t registration_{};
    ProcessId owner_{};

    friend class BrokerStatusServer;
};

// A future relay-launch request supplies SSH standard input first and standard output second.
// The broker validates the descriptors before it forks the scoped child; this function neither
// takes ownership nor changes descriptor state.
[[nodiscard]] auto validate_relay_stdio(std::span<const ReceivedFd> descriptors) -> Result<void>;

// Only a root-created PendingScopedRelayLaunch can mint this move-only proof. It retains the
// exact scope, child pidfd and stream endpoints captured before that child was released.
class RootValidatedRelayCapability final {
  public:
    RootValidatedRelayCapability(const RootValidatedRelayCapability &) = delete;
    auto operator=(const RootValidatedRelayCapability &) -> RootValidatedRelayCapability & = delete;
    RootValidatedRelayCapability(RootValidatedRelayCapability &&) noexcept = default;
    auto operator=(RootValidatedRelayCapability &&) noexcept
        -> RootValidatedRelayCapability & = default;
    ~RootValidatedRelayCapability() = default;

    [[nodiscard]] auto verify_live() const -> Result<void>;
    [[nodiscard]] auto scope() const noexcept -> const Scope & { return scope_; }
    [[nodiscard]] auto pidfd() const noexcept -> int { return pidfd_.get(); }
    [[nodiscard]] auto input_stream() const noexcept -> int { return input_.get(); }
    [[nodiscard]] auto output_stream() const noexcept -> int { return output_.get(); }
    auto close_streams() noexcept -> void;

  private:
    RootValidatedRelayCapability(Scope scope, ReceivedFd pidfd, ReceivedFd input,
                                 ReceivedFd output) noexcept;

    Scope scope_;
    ReceivedFd pidfd_;
    ReceivedFd input_;
    ReceivedFd output_;

    friend class PendingScopedRelayLaunch;
};

// A pending launch holds the relay behind a root-held gate.  Its duplicate pidfd identifies the
// exact recorded child without accepting a caller-supplied PID.  The broker sends this pidfd in
// its success response, then calls release().  Destroying or cancelling a pending launch closes
// the scope before the child can exec.
class PendingScopedRelayLaunch final {
  public:
    PendingScopedRelayLaunch(const PendingScopedRelayLaunch &) = delete;
    auto operator=(const PendingScopedRelayLaunch &) -> PendingScopedRelayLaunch & = delete;
    PendingScopedRelayLaunch(PendingScopedRelayLaunch &&other) noexcept;
    auto operator=(PendingScopedRelayLaunch &&) -> PendingScopedRelayLaunch & = delete;
    ~PendingScopedRelayLaunch();

    // Opens the gate after the broker has sent the success response and PIDFD.
    [[nodiscard]] auto release() -> Result<void>;
    // Closes the gate and durably closes the recorded scope before the relay can exec.
    [[nodiscard]] auto cancel() -> Result<void>;
    [[nodiscard]] auto scope() const noexcept -> const Scope &;
    [[nodiscard]] auto launcher_pidfd() const noexcept -> int;
    // Called once by the root broker while the child remains behind its release gate.
    [[nodiscard]] auto take_capability() -> Result<RootValidatedRelayCapability>;

  private:
    PendingScopedRelayLaunch(const Scope &scope, ReceivedFd launcher_pidfd, ReceivedFd release_gate,
                             ReceivedFd input, ReceivedFd output) noexcept;

    Scope scope_;
    ReceivedFd launcher_pidfd_;
    ReceivedFd release_gate_;
    ReceivedFd input_;
    ReceivedFd output_;
    bool pending_{true};

    friend auto launch_scoped_relay(const Route &route, std::vector<ReceivedFd> descriptors,
                                    std::optional<std::chrono::nanoseconds> deadline)
        -> Result<PendingScopedRelayLaunch>;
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
    -> Result<PendingScopedRelayLaunch>;
[[nodiscard]] auto verify_scope(const Scope &scope) -> Result<void>;
[[nodiscard]] auto classify_caller(const KernelPeer &peer) -> Result<ScopeClassification>;
[[nodiscard]] auto close_scope(const RequestId &id) -> Result<void>;

} // namespace omarchy::privilege

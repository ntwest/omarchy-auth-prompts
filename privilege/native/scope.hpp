#pragma once

#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace omarchy::privilege {

class Broker;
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
    // Retains the kernel-authenticated peer evidence for root-internal deferred checks without
    // retaining or duplicating any caller-transferred descriptors.
    [[nodiscard]] auto retain_without_descriptors() const -> Result<KernelPeer>;
    [[nodiscard]] auto take_transferred_descriptors() -> std::vector<ReceivedFd>;

  private:
    KernelPeer(int pidfd, ProcessIdentity process, CgroupIdentity cgroup_identity,
               std::vector<ReceivedFd> transferred) noexcept;

    int pidfd_;
    ProcessIdentity process_;
    CgroupIdentity cgroup_identity_;
    std::vector<ReceivedFd> transferred_;

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    friend class OfflineScopeTestAccess;
#endif
};

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
// This exists only in the separately compiled recovery test harness.  Production always obtains
// these values from fixed root paths and the captured kernel peer.
struct OfflineScopeTestEnvironment final {
    std::filesystem::path scope_root;
    std::filesystem::path cgroup_root;
    UserId secure_owner{};
    ProcessIdentity observed_peer;
    CgroupIdentity observed_cgroup{};
    std::string boot_identity;
    bool pidfd_live{};
};

class OfflineScopeTestAccess final {
  public:
    static auto install(OfflineScopeTestEnvironment environment) -> void;
    static auto clear() -> void;
    [[nodiscard]] static auto peer(ProcessIdentity process, CgroupIdentity cgroup) -> KernelPeer;
};
#endif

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

enum class InteractiveStdioTopology : std::uint8_t {
    pty,
    pipes,
};

struct InteractiveLaunchRequest final {
    InteractiveStdioTopology topology;
    Argv argv;
    std::string working_directory;
    std::vector<std::string> environment;
};

struct InteractivePolicySnapshot final {
    ProfileId profile;
    std::uint64_t profile_epoch{};
    PolicyGeneration policy_generation{};
};

class InteractivePolicySnapshotSource {
  public:
    virtual ~InteractivePolicySnapshotSource() = default;
    [[nodiscard]] virtual auto current_snapshot() const -> Result<InteractivePolicySnapshot> = 0;
};

// BrokerStatusServer alone installs this root-owned reader. Without a live reader, interactive
// launches and classifications refuse rather than trusting a captured policy snapshot.
class RootInteractivePolicyWitness final {
  public:
    RootInteractivePolicyWitness(const RootInteractivePolicyWitness &) = delete;
    auto operator=(const RootInteractivePolicyWitness &) -> RootInteractivePolicyWitness & = delete;
    RootInteractivePolicyWitness(RootInteractivePolicyWitness &&) noexcept = default;
    auto operator=(RootInteractivePolicyWitness &&) noexcept
        -> RootInteractivePolicyWitness & = default;
    ~RootInteractivePolicyWitness() = default;

    [[nodiscard]] static auto current() -> Result<InteractivePolicySnapshot>;

  private:
    explicit RootInteractivePolicyWitness(
        std::shared_ptr<const InteractivePolicySnapshotSource> source) noexcept;
    static auto install(RootInteractivePolicyWitness witness) -> Result<void>;

    std::shared_ptr<const InteractivePolicySnapshotSource> source_;

    friend class BrokerStatusServer;
};

// These validators are pure schema checks. The broker factory separately authenticates the peer,
// applies the root-owned command policy, and proves that a PTY was freshly allocated for its proxy.
[[nodiscard]] auto validate_interactive_stdio(InteractiveStdioTopology topology,
                                              std::span<const ReceivedFd> descriptors)
    -> Result<void>;
[[nodiscard]] auto validate_interactive_argv(const Argv &argv) -> Result<void>;
[[nodiscard]] auto validate_interactive_environment(const std::vector<std::string> &environment)
    -> Result<void>;

// The root broker uses this value when it mints RootValidatedInteractiveLaunch. It is the exact
// per-process instance bound by native interactive scope launch, release, and verification.
[[nodiscard]] auto current_interactive_broker_instance() -> Result<std::string>;

class RootInteractiveLaunchContext final {
  public:
    RootInteractiveLaunchContext(const RootInteractiveLaunchContext &) = delete;
    auto operator=(const RootInteractiveLaunchContext &) -> RootInteractiveLaunchContext & = delete;
    RootInteractiveLaunchContext(RootInteractiveLaunchContext &&) = delete;
    auto operator=(RootInteractiveLaunchContext &&) -> RootInteractiveLaunchContext & = delete;
    ~RootInteractiveLaunchContext() = default;

  private:
    RootInteractiveLaunchContext() = default;

    friend class Broker;
};

class RootValidatedInteractiveLaunch final {
  public:
    RootValidatedInteractiveLaunch(const RootValidatedInteractiveLaunch &) = delete;
    auto operator=(const RootValidatedInteractiveLaunch &)
        -> RootValidatedInteractiveLaunch & = delete;
    RootValidatedInteractiveLaunch(RootValidatedInteractiveLaunch &&) noexcept;
    auto operator=(RootValidatedInteractiveLaunch &&) noexcept -> RootValidatedInteractiveLaunch &;
    ~RootValidatedInteractiveLaunch();

  private:
    RootValidatedInteractiveLaunch() = default;

    InteractiveStdioTopology topology_{};
    std::vector<ReceivedFd> stdio_;
    Argv argv_;
    std::string working_directory_;
    std::vector<std::string> environment_;
    RouteId route_id_;
    std::chrono::nanoseconds original_deadline_{};
    std::string broker_instance_;
    ProfileId profile_;
    std::uint64_t profile_epoch_{};
    PolicyGeneration policy_generation_{};

    friend class Broker;
    friend auto launch_interactive_scope(RootValidatedInteractiveLaunch launch)
        -> Result<class PendingInteractiveScopeLaunch>;
};

class RootInteractiveLaunchAcknowledgement final {
  public:
    RootInteractiveLaunchAcknowledgement(const RootInteractiveLaunchAcknowledgement &) = delete;
    auto operator=(const RootInteractiveLaunchAcknowledgement &)
        -> RootInteractiveLaunchAcknowledgement & = delete;
    RootInteractiveLaunchAcknowledgement(RootInteractiveLaunchAcknowledgement &&) noexcept;
    auto operator=(RootInteractiveLaunchAcknowledgement &&) noexcept
        -> RootInteractiveLaunchAcknowledgement &;
    ~RootInteractiveLaunchAcknowledgement();

  private:
    RootInteractiveLaunchAcknowledgement() = default;

    RequestId scope_id_;
    Nonce acknowledgement_nonce_;
    ProcessIdentity launcher_;
    RouteId route_id_;
    std::string broker_instance_;
    bool unused_{true};

    friend class BrokerStatusServer;
    friend class PendingInteractiveScopeLaunch;
};

class PendingInteractiveScopeLaunch final {
  public:
    PendingInteractiveScopeLaunch(const PendingInteractiveScopeLaunch &) = delete;
    auto operator=(const PendingInteractiveScopeLaunch &)
        -> PendingInteractiveScopeLaunch & = delete;
    PendingInteractiveScopeLaunch(PendingInteractiveScopeLaunch &&) noexcept;
    auto operator=(PendingInteractiveScopeLaunch &&) -> PendingInteractiveScopeLaunch & = delete;
    ~PendingInteractiveScopeLaunch();

    [[nodiscard]] auto release(RootInteractiveLaunchAcknowledgement acknowledgement)
        -> Result<void>;
    [[nodiscard]] auto cancel() -> Result<void>;
    [[nodiscard]] auto scope() const noexcept -> const Scope &;
    [[nodiscard]] auto launcher_pidfd() const noexcept -> int;

  private:
    PendingInteractiveScopeLaunch(Scope scope, ReceivedFd launcher_pidfd, ReceivedFd release_gate,
                                  RouteId route_id, std::chrono::nanoseconds original_deadline,
                                  std::string broker_instance, ProfileId profile,
                                  std::uint64_t profile_epoch,
                                  PolicyGeneration policy_generation) noexcept;

    Scope scope_;
    ReceivedFd launcher_pidfd_;
    ReceivedFd release_gate_;
    RouteId route_id_;
    std::chrono::nanoseconds original_deadline_{};
    std::string broker_instance_;
    ProfileId profile_;
    std::uint64_t profile_epoch_{};
    PolicyGeneration policy_generation_{};
    bool pending_{true};

    auto cancel_unchecked() noexcept -> void;

    friend auto launch_interactive_scope(RootValidatedInteractiveLaunch launch)
        -> Result<PendingInteractiveScopeLaunch>;
};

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

// This is intentionally narrower than ScopeClassification.  It never considers lifecycle mode,
// broker reachability, or a post-closure local exception.  Recovery uses it to fail closed while
// the broker is unavailable.
enum class PersistedScopePeerDisposition : std::uint8_t {
    unscoped,
    scoped,
    unsafe,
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
[[nodiscard]] auto launch_interactive_scope(RootValidatedInteractiveLaunch launch)
    -> Result<PendingInteractiveScopeLaunch>;
[[nodiscard]] auto verify_scope(const Scope &scope) -> Result<void>;
[[nodiscard]] auto classify_caller(const KernelPeer &peer) -> Result<ScopeClassification>;
[[nodiscard]] auto classify_persisted_scope_peer(const KernelPeer &peer)
    -> Result<PersistedScopePeerDisposition>;
[[nodiscard]] auto close_scope(const RequestId &id) -> Result<void>;
[[nodiscard]] auto close_scope(const RequestId &id, const RouteId &route) -> Result<void>;

} // namespace omarchy::privilege

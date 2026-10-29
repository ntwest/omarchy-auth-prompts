#pragma once

#include "scope.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <sys/types.h>
#include <utility>

namespace omarchy::privilege {

class Broker;
class BrokerTestAccess;
class Launcher;
class RequesterOriginProofService;
class RootPolicy;
struct OriginPreflightNotice;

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

// This is the broker-owned liveness and binding guard for a claimed queued command. It keeps
// durable duplicated pidfds and the exact immutable queue context, so a delegate can never
// outlive a cancelled, expired, replaced, or otherwise revoked queue record.
class QueuedOriginalOwnerGuard final {
  public:
    QueuedOriginalOwnerGuard(const QueuedOriginalOwnerGuard &) = delete;
    auto operator=(const QueuedOriginalOwnerGuard &) -> QueuedOriginalOwnerGuard & = delete;
    QueuedOriginalOwnerGuard(QueuedOriginalOwnerGuard &&) = delete;
    auto operator=(QueuedOriginalOwnerGuard &&) -> QueuedOriginalOwnerGuard & = delete;
    ~QueuedOriginalOwnerGuard() = default;

  private:
    class ConstructionToken final {
      private:
        ConstructionToken() = default;
        friend class Broker;
    };

  public:
    QueuedOriginalOwnerGuard(ConstructionToken, RequestId request_id, RouteId route_id,
                             QueueTicket ticket, Scope scope, KernelPeer controller_peer,
                             KernelPeer owner_peer, InvocationDigest digest, Invocation invocation,
                             HardwareKeyFingerprint selected_key, ProfileId profile,
                             PolicyGeneration policy_generation, MachineIdentity requester_broker,
                             MachineIdentity target_broker,
                             std::shared_ptr<const RootPolicy> policy_snapshot,
                             std::chrono::steady_clock::time_point deadline) noexcept;

  private:
    [[nodiscard]] auto capture_notice(const OriginPreflightNotice &notice) -> Result<void>;
    [[nodiscard]] auto is_current(const OriginPreflightNotice &notice) const -> Result<void>;
    [[nodiscard]] auto finalize(const OriginPreflightNotice &notice) -> Result<void>;
    auto revoke() noexcept -> void;

    [[nodiscard]] auto is_current_locked(const OriginPreflightNotice &notice) const -> Result<void>;
    [[nodiscard]] static auto classifications_are_current(const ScopeClassification &owner,
                                                          const ScopeClassification &controller,
                                                          const RouteId &route_id) noexcept -> bool;

    mutable std::mutex mutex_;
    RequestId request_id_;
    RouteId route_id_;
    QueueTicket ticket_;
    Scope scope_;
    KernelPeer controller_peer_;
    KernelPeer owner_peer_;
    InvocationDigest digest_;
    Invocation invocation_;
    HardwareKeyFingerprint selected_key_;
    ProfileId profile_;
    PolicyGeneration policy_generation_{};
    MachineIdentity requester_broker_;
    MachineIdentity target_broker_;
    std::shared_ptr<const RootPolicy> policy_snapshot_;
    std::chrono::steady_clock::time_point deadline_;
    std::optional<Nonce> target_nonce_;
    std::optional<BootIdentity> target_boot_identity_;
    std::optional<PolicyGeneration> target_policy_generation_;
    std::optional<ChallengeDigest> notice_digest_;
    bool revoked_{};
    bool claimed_{};
    bool por_finalized_{};

    friend class Broker;
    friend class BrokerTestAccess;
    friend class RequesterOriginProofService;
};

// A move-only root-internal capability. Only Broker may mint it from a retained PIRQ record; the
// service consumes it once and never learns the proxy peer that delivered PIRD. The guard remains
// broker-owned and is rechecked around every durable and signing boundary.
class QueuedOriginalOwnerDelegate final {
  public:
    QueuedOriginalOwnerDelegate(const QueuedOriginalOwnerDelegate &) = delete;
    auto operator=(const QueuedOriginalOwnerDelegate &) -> QueuedOriginalOwnerDelegate & = delete;
    QueuedOriginalOwnerDelegate(QueuedOriginalOwnerDelegate &&) noexcept = default;
    auto operator=(QueuedOriginalOwnerDelegate &&) noexcept
        -> QueuedOriginalOwnerDelegate & = default;
    ~QueuedOriginalOwnerDelegate() = default;

  private:
    explicit QueuedOriginalOwnerDelegate(std::shared_ptr<QueuedOriginalOwnerGuard> guard) noexcept
        : guard_{std::move(guard)} {}

    std::shared_ptr<QueuedOriginalOwnerGuard> guard_;
    bool consumed_{};

    friend class Broker;
    friend class RequesterOriginProofService;
    friend class BrokerTestAccess;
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
    [[nodiscard]] auto duplicate_for_binding() const -> Result<OutputWriterPair>;
    [[nodiscard]] auto stdout_descriptor() const noexcept -> int { return stdout_.get(); }
    [[nodiscard]] auto stderr_descriptor() const noexcept -> int { return stderr_.get(); }

    ReceivedFd stdout_;
    ReceivedFd stderr_;
    Identity stdout_identity_;
    Identity stderr_identity_;

    friend class Broker;
    friend class Launcher;
};

} // namespace omarchy::privilege

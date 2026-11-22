#pragma once

#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sys/types.h>
#include <vector>

namespace omarchy::privilege {

class VerifiedRequestOwner;

// Captured from the kernel's boot identifier while this process is root. Its constructor is
// private so a chrooted caller cannot substitute an arbitrary same-boot marker.
class VerifiedBootIdentity final {
  public:
    [[nodiscard]] auto bytes() const noexcept -> const std::array<std::byte, 16> & {
        return value_;
    }

  private:
    explicit VerifiedBootIdentity(std::array<std::byte, 16> value) noexcept : value_{value} {}

    std::array<std::byte, 16> value_;

    friend class OutcomeStore;
};

// This value is only returned after one decode of one OAPR v3 record under OutcomeStore's
// mutex. It prevents a status authority from pairing an owner from one record version with an
// outcome from another.
struct DurableOwnedOutcome final {
    RequestOwner owner;
    ExecutionResult execution;
};

struct FinishedOutcomeAudit final {
    RequestId request_id;
    std::vector<std::uint8_t> bytes;
    std::array<std::byte, 16> boot_identity;
    RequestOwner owner;
    Finished terminal;
};

// Durable outcome storage is deliberately bounded. A record reserves one slot before a
// challenge is exposed, and terminal records keep that slot for the configured recovery window.
struct OutcomeRetentionPolicy final {
    std::size_t maximum_records{1'024U};
    std::chrono::nanoseconds retention{std::chrono::hours{24 * 30}};
    // A test or a root-owned launcher captures this before entering an isolated mount namespace
    // that intentionally lacks /proc. Production callers leave this unset.
    std::optional<VerifiedBootIdentity> verified_boot_identity;
};

struct LifecycleOutcomeSettlement final {
    std::size_t active_committed_jobs{};
};

struct OutcomeStoreLockIdentity final {
    std::uint64_t device{};
    std::uint64_t inode{};
};

class OutcomeStore final {
  private:
    struct VerifiedDirectory final {
        int descriptor;
        int lock_descriptor;
    };

  public:
    [[nodiscard]] static auto open(const std::filesystem::path &root,
                                   OutcomeRetentionPolicy policy = {})
        -> Result<std::unique_ptr<OutcomeStore>>;
    // Opens and holds the existing OFD lock solely to audit durable lifecycle evidence. Unlike
    // open(), this does not prune expired terminal records before the audit completes.
    [[nodiscard]] static auto audit_terminal_for_lifecycle(const std::filesystem::path &root,
                                                           OutcomeRetentionPolicy policy = {})
        -> Result<LifecycleOutcomeSettlement>;
    // Acquires the original root-owned OFD lock without pruning. The caller retains the returned
    // store through any evidence publication that relies on this audit.
    [[nodiscard]] static auto open_audit_for_lifecycle(const std::filesystem::path &root,
                                                       OutcomeRetentionPolicy policy = {})
        -> Result<std::unique_ptr<OutcomeStore>>;
    [[nodiscard]] static auto capture_boot_identity() -> Result<VerifiedBootIdentity>;

    // Only open() can construct the private proof token after validating the directory.
    explicit OutcomeStore(VerifiedDirectory directory, OutcomeRetentionPolicy policy) noexcept;

    OutcomeStore(const OutcomeStore &) = delete;
    auto operator=(const OutcomeStore &) -> OutcomeStore & = delete;
    OutcomeStore(OutcomeStore &&) = delete;
    auto operator=(OutcomeStore &&) -> OutcomeStore & = delete;
    ~OutcomeStore();

    // An instance belongs to the process that opened it. Only its own successful prepare() IDs
    // may transition state; inherited mutating calls return Error::denied.
    // The legacy overload creates an explicitly unowned v3 record for isolated executor tests.
    // It cannot satisfy a future authenticated status lookup.
    [[nodiscard]] auto record_prepared(const RequestId &id) -> Result<void>;
    [[nodiscard]] auto record_prepared(const RequestId &id, const VerifiedRequestOwner &owner)
        -> Result<void>;
    // Commitment records the held child identity before its startup barrier is released. A
    // later broker can reclaim an expired committed-only record only after it proves this exact
    // child cannot still run.
    [[nodiscard]] auto commit(const RequestId &id, const ProcessIdentity &child)
        -> Result<ExecutionResult>;
    // A cancellation error leaves the prior durable record unchanged or indeterminate to this
    // process. Callers must retain their held work and retry until this returns a terminal result.
    [[nodiscard]] auto cancel(const RequestId &id) -> Result<ExecutionResult>;
    [[nodiscard]] auto finish(const RequestId &id, const TerminalStatus &status)
        -> Result<ExecutionResult>;
    [[nodiscard]] auto query(const RequestId &id) -> Result<ExecutionResult>;
    // An absent value includes old v1, corrupt and intentionally unowned records. A status
    // service must still authenticate a requester against this value before revealing outcome.
    [[nodiscard]] auto request_owner(const RequestId &id) -> Result<std::optional<RequestOwner>>;
    // An absent value includes old v1, corrupt and intentionally unowned records. The owner and
    // execution result originate in one decoded OAPR v3 record while mutex_ is held.
    [[nodiscard]] auto read_owner_and_outcome(const RequestId &id)
        -> Result<std::optional<DurableOwnedOutcome>>;
    // Root lifecycle code scans every record under OutcomeStore's existing OFD lock. A prepared
    // record is unresolved. A dead or changed committed child is durably rewritten as unknown,
    // never as NotStarted; a matching live child contributes to the replacement block count.
    [[nodiscard]] auto settle_for_lifecycle() -> Result<LifecycleOutcomeSettlement>;
    // Lifecycle retirement validation never prunes or rewrites durable records. It scans while
    // holding this store's existing OFD lock and refuses unresolved or ambiguous work.
    [[nodiscard]] auto validate_terminal_for_lifecycle() -> Result<LifecycleOutcomeSettlement>;
    // Reads an exact owned, finished record under the store lock without pruning or rewriting it.
    [[nodiscard]] auto audit_finished_for_lifecycle(const RequestId &id)
        -> Result<FinishedOutcomeAudit>;
    // Counts every record, terminal or not, written under the current boot identity. Fresh-boot
    // establishment requires zero: a record proves privileged work ran since this boot began.
    [[nodiscard]] auto count_current_boot_records_for_lifecycle() -> Result<std::size_t>;
    // The identity is available only while this instance owns its validated OFD lock.
    [[nodiscard]] auto lifecycle_lock_identity() const -> Result<OutcomeStoreLockIdentity>;

  private:
    [[nodiscard]] auto owned_by_current_process() const noexcept -> bool;
    [[nodiscard]] auto prune_expired_locked(const std::array<std::byte, 16> &boot_identity,
                                            std::uint64_t monotonic_ns, std::uint64_t wall_ns)
        -> Result<void>;

    int directory_descriptor_;
    int lock_descriptor_;
    pid_t owner_pid_;
    OutcomeRetentionPolicy policy_;
    std::mutex mutex_;
    std::set<std::array<std::byte, 16>> owned_ids_;
    std::size_t retained_records_{};
};

// Reads an atomically published record without taking ownership. Missing, pending, or corrupt
// records yield Unknown so an observer cannot mistake an executor crash for nonexecution.
[[nodiscard]] auto query_outcome(const RequestId &id) -> Result<ExecutionResult>;

} // namespace omarchy::privilege

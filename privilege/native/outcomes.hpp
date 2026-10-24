#pragma once

#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sys/types.h>

namespace omarchy::privilege {

class VerifiedRequestOwner;

// This value is only returned after one decode of one OAPR v2 record under OutcomeStore's
// mutex. It prevents a status authority from pairing an owner from one record version with an
// outcome from another.
struct DurableOwnedOutcome final {
    RequestOwner owner;
    ExecutionResult execution;
};

class OutcomeStore final {
  private:
    struct VerifiedDirectory final {
        int descriptor;
    };

  public:
    [[nodiscard]] static auto open(const std::filesystem::path &root)
        -> Result<std::unique_ptr<OutcomeStore>>;

    // Only open() can construct the private proof token after validating the directory.
    explicit OutcomeStore(VerifiedDirectory directory) noexcept;

    OutcomeStore(const OutcomeStore &) = delete;
    auto operator=(const OutcomeStore &) -> OutcomeStore & = delete;
    OutcomeStore(OutcomeStore &&) = delete;
    auto operator=(OutcomeStore &&) -> OutcomeStore & = delete;
    ~OutcomeStore();

    // An instance belongs to the process that opened it. Only its own successful prepare() IDs
    // may transition state; inherited mutating calls return Error::denied.
    // The legacy overload creates an explicitly unowned v2 record for isolated executor tests.
    // It cannot satisfy a future authenticated status lookup.
    [[nodiscard]] auto record_prepared(const RequestId &id) -> Result<void>;
    [[nodiscard]] auto record_prepared(const RequestId &id, const VerifiedRequestOwner &owner)
        -> Result<void>;
    [[nodiscard]] auto commit(const RequestId &id) -> Result<ExecutionResult>;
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
    // execution result originate in one decoded OAPR v2 record while mutex_ is held.
    [[nodiscard]] auto read_owner_and_outcome(const RequestId &id)
        -> Result<std::optional<DurableOwnedOutcome>>;

  private:
    [[nodiscard]] auto owned_by_current_process() const noexcept -> bool;

    int directory_descriptor_;
    pid_t owner_pid_;
    std::mutex mutex_;
    std::set<std::array<std::byte, 16>> owned_ids_;
};

// Reads an atomically published record without taking ownership. Missing, pending, or corrupt
// records yield Unknown so an observer cannot mistake an executor crash for nonexecution.
[[nodiscard]] auto query_outcome(const RequestId &id) -> Result<ExecutionResult>;

} // namespace omarchy::privilege

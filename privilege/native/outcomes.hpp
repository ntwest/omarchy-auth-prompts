#pragma once

#include "types.hpp"

#include <filesystem>
#include <memory>
#include <mutex>
#include <sys/types.h>

namespace omarchy::privilege {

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

    // An instance belongs to the process that opened it; inherited calls return Error::denied.
    [[nodiscard]] auto record_prepared(const RequestId &id) -> Result<void>;
    [[nodiscard]] auto commit(const RequestId &id) -> Result<ExecutionResult>;
    [[nodiscard]] auto cancel(const RequestId &id) -> Result<ExecutionResult>;
    [[nodiscard]] auto finish(const RequestId &id, const TerminalStatus &status)
        -> Result<ExecutionResult>;
    [[nodiscard]] auto query(const RequestId &id) -> Result<ExecutionResult>;

  private:
    [[nodiscard]] auto owned_by_current_process() const noexcept -> bool;

    int directory_descriptor_;
    pid_t owner_pid_;
    std::mutex mutex_;
};

// Reads only after the exclusive store owner releases its lock; an active owner yields Unknown.
[[nodiscard]] auto query_outcome(const RequestId &id) -> Result<ExecutionResult>;

} // namespace omarchy::privilege

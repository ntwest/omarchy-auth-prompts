#pragma once

#include "types.hpp"

#include <filesystem>
#include <memory>
#include <mutex>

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

    [[nodiscard]] auto record_prepared(const RequestId &id) -> Result<void>;
    [[nodiscard]] auto commit(const RequestId &id) -> Result<ExecutionResult>;
    [[nodiscard]] auto cancel(const RequestId &id) -> Result<ExecutionResult>;
    [[nodiscard]] auto finish(const RequestId &id, const TerminalStatus &status)
        -> Result<ExecutionResult>;
    [[nodiscard]] auto query(const RequestId &id) -> Result<ExecutionResult>;

  private:
    int directory_descriptor_;
    std::mutex mutex_;
};

[[nodiscard]] auto query_outcome(const RequestId &id) -> Result<ExecutionResult>;

} // namespace omarchy::privilege
